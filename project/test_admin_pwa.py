from datetime import timedelta
from unittest import skipUnless

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.contrib.sessions.models import Session
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from accounts.models import LoginDevice, PWADevice, PWAEvent
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase

from . import pwa
from .admin_pwa import PAGE_SIZE, _percentage
from .test_admin import AdminLoginBase

PREVIOUS = "1a2b3c4d5e6f709182ab"


def _report(user, label, *, active_days=0, expired=False, **kwargs):
    now = timezone.now()
    session = Session.objects.create(
        session_key=f"test-activity-{user.pk}-{label}", session_data="private",
        expire_date=now + timedelta(days=-1 if expired else 1),
    )
    device = LoginDevice.objects.create(user=user, session=session, name=label, login_ip="192.0.2.50")
    return PWADevice.objects.create(user=user, device=device, last_seen_at=now - timedelta(days=active_days), **kwargs)


class PWAAdminTests(AdminLoginBase):
    def setUp(self):
        super().setUp()
        self.url = reverse("admin:pwa")
        self.current = pwa.version()
        self.member = get_user_model().objects.create_user("member_a", email="hidden@example.org")

    def test_protected_read_only_page_and_model_permission(self):
        self.assertEqual(self.url, self.index + "pwa/")
        self.assertRedirects(self.client.get(self.url), f"{self.login}?next={self.url}")
        self.client.force_login(self.user)
        self.assertRedirects(self.client.get(self.url), f"{self.login}?next={self.url}")
        self.user.is_superuser = False
        self.user.save()
        self.assertRedirects(self.submit(), self.index)
        self.assertNotContains(self.client.get(self.index), self.url)
        self.assertEqual(self.client.get(self.url).status_code, 403)
        self.user.user_permissions.add(Permission.objects.get(codename="view_pwadevice"))
        self.assertContains(self.client.get(self.index), self.url)
        response = self.client.get(self.url)
        self.assertContains(response, "暂无版本上报")
        self.assertIsNone(response.context["summary"]["coverage"])
        self.assertIsNone(response.context["summary"]["success_rate"])
        self.assertIn("no-store", response["Cache-Control"])
        self.assertEqual(self.client.post(self.url).status_code, 405)
        with self.settings(PWA_REPORTING_ENABLED=False):
            self.assertContains(self.client.get(self.url), "版本上报已关闭")

    def test_active_users_devices_distribution_and_exclusions(self):
        self.submit()
        item = _report(self.member, "Android · Chrome", version=PREVIOUS, status="waiting", reason="busy")
        _report(self.member, "Laptop", version=self.current)
        _report(self.member, "Tablet", version=self.current, status="failed", reason="timeout")
        _report(self.member, "Inactive", version=PREVIOUS, active_days=31)
        _report(self.member, "Too old", version=PREVIOUS, active_days=91)
        _report(self.member, "Expired", version=self.current, expired=True)
        response = self.client.get(self.url)
        stats = response.context["summary"]
        self.assertEqual((stats["users"], stats["active"], stats["latest"], stats["older"]), (1, 4, 3, 1))
        self.assertEqual((stats["waiting"], stats["failed"], stats["inactive"]), (1, 1, 1))
        self.assertContains(response, "75.0%")
        self.assertContains(response, "版本检测超时")
        self.assertContains(response, "Expired")
        for value in ("Inactive", "Too old", self.member.email, item.device.session_id, item.device.login_ip):
            self.assertNotContains(response, value)
        self.assertContains(self.client.get(self.url, {"scope": "inactive"}), "Inactive")
        self.assertNotContains(self.client.get(self.url, {"scope": "inactive"}), "Too old")
        self.assertEqual(self.client.get(self.url, {"version": self.current}).context["page"].paginator.count, 3)
        for params in ({"scope": "older"}, {"q": "android"}, {"q": PREVIOUS[:5]}, {"status": "waiting"}):
            result = self.client.get(self.url, params)
            self.assertContains(result, "等待操作结束")
            self.assertNotContains(result, "Laptop")
        versions = self.client.get(self.url, {"tab": "versions"})
        rows = list(versions.context["page"])
        self.assertEqual([(r["version"], r["users"], r["devices"]) for r in rows], [
            (self.current, 1, 3), (PREVIOUS, 1, 1),
        ])

    def test_retained_devices_keep_owner_filters_and_events_without_a_session(self):
        self.submit()
        mac = _report(
            self.member, "Old login name", version=self.current, install_hash="b" * 64,
            runtime_name="macOS · Chrome", device_kind="desktop", display_mode="standalone",
        )
        mac.events.create(version=PREVIOUS, target_version=self.current, status="success")
        legacy = _report(self.member, "Old phone", version=PREVIOUS)
        legacy.events.create(version=PREVIOUS, target_version=self.current, status="detected")
        _report(self.user, "Desktop", version=self.current)
        mac.device.session.delete()
        legacy.device.session.delete()

        result = self.client.get(self.url)
        stats = result.context["summary"]
        self.assertEqual((stats["users"], stats["active"], stats["succeeded"]), (2, 3, 1))
        self.assertContains(result, "包含已退出登录的设备")
        self.assertContains(result, f"device={mac.pk}#records")
        versions = list(self.client.get(self.url, {"tab": "versions"}).context["page"])
        self.assertEqual([(r["version"], r["users"], r["devices"]) for r in versions], [
            (self.current, 2, 2), (PREVIOUS, 1, 1),
        ])
        for tab in ("devices", "events"):
            with self.subTest(tab=tab):
                response = self.client.get(self.url, {"tab": tab, "q": self.member.username, "kind": "desktop"})
                self.assertEqual(response.context["page"].paginator.count, 1)
                self.assertContains(response, "macOS · Chrome")
                self.assertContains(response, "电脑 · 独立窗口")
                for private in (mac.install_hash, self.member.email, "Old login name", "192.0.2.50"):
                    self.assertNotContains(response, private)
                legacy_row = self.client.get(self.url, {"tab": tab, "q": "未知设备"})
                self.assertEqual(legacy_row.context["page"].paginator.count, 1)
                self.assertContains(legacy_row, self.member.username)
                self.assertNotContains(legacy_row, "未知设备（登录时）")
                self.assertNotContains(legacy_row, "Old phone")
        history = self.client.get(self.url, {"tab": "events", "device": mac.pk})
        self.assertEqual(history.context["page"].paginator.count, 1)
        self.assertContains(history, "macOS · Chrome")
        self.assertNotContains(history, "未知设备")

    def test_events_count_only_verified_successes_and_distinguish_check_errors(self):
        self.submit()
        first = _report(self.member, "Desktop", version=self.current)
        second = _report(self.user, "Mobile", version=PREVIOUS)
        expired = _report(self.member, "Expired", expired=True, version=self.current)
        for status, reason in (("waiting", "busy"), ("reloading", ""), ("failed", "timeout")):
            second.events.create(version=PREVIOUS, target_version=self.current, status=status, reason=reason)
        self.assertIsNone(self.client.get(self.url).context["summary"]["success_rate"])
        too_old = _report(self.member, "Outside retention", version=self.current, active_days=91)
        first.events.create(
            version="f" * 20, target_version=PREVIOUS, status="success", created_at=timezone.now() - timedelta(days=35),
        )
        for item, status, reason in (
            (first, "success", ""), (expired, "success", ""), (too_old, "success", ""),
            (second, "failed", "stale"), (second, "failed", "network"), (second, "detected", ""),
        ):
            PWAEvent.objects.create(
                pwa=item, version=PREVIOUS, target_version=self.current, status=status, reason=reason,
            )
        results = self.client.get(self.url, {"tab": "events"})
        counts = results.context["summary"]
        self.assertEqual((counts["succeeded"], counts["reload_failed"]), (2, 1))
        self.assertEqual(counts["success_rate"], "66.7%")
        self.assertContains(results, "自动升级成功率 <strong>66.7%</strong>")
        self.assertContains(results, "Expired")
        self.assertNotContains(results, "Outside retention")
        self.assertEqual(results.context["page"].paginator.count, 8)
        failed = self.client.get(self.url, {"tab": "events", "status": "reload_failed"})
        self.assertContains(failed, "重载后版本未更新")
        self.assertNotContains(failed, "网络连接异常")
        result = self.client.get(self.url, {"tab": "events", "device": first.pk, "q": self.current})
        self.assertContains(result, "Desktop")
        self.assertNotContains(result, "Mobile")
        self.assertContains(self.client.get(self.url, {"tab": "events", "device": "x"}), "暂无符合条件")

    def test_runtime_details_take_precedence_in_device_and_event_searches(self):
        self.submit()
        first_seen = timezone.now() - timedelta(days=2)
        tablet = _report(
            self.member, "macOS · Safari", version=self.current, runtime_name="iPadOS · WebKit",
            device_kind="tablet", display_mode="standalone", first_seen_at=first_seen,
        )
        legacy = _report(self.member, "Android · Chrome", version=PREVIOUS)
        for device in (tablet, legacy):
            device.events.create(version=PREVIOUS, target_version=self.current, status="detected")
        for tab in ("devices", "events"):
            with self.subTest(tab=tab):
                response = self.client.get(self.url, {"tab": tab, "kind": "tablet", "q": "webkit"})
                self.assertContains(response, "iPadOS · WebKit")
                self.assertContains(response, "平板 · 独立窗口")
                self.assertNotContains(response, "macOS")
                self.assertNotContains(response, "Android")
                self.assertContains(response, 'value="tablet" selected')
                self.assertEqual(response.context["summary"]["active"], 2)
                self.assertContains(self.client.get(self.url, {"tab": tab, "q": "macOS"}), "暂无符合条件")
                self.assertEqual(self.client.get(self.url, {"tab": tab, "q": "平板"}).context["page"].paginator.count, 1)
                fallback = self.client.get(self.url, {"tab": tab, "kind": "unknown"})
                self.assertContains(fallback, "Android · Chrome（登录时）")
                self.assertNotContains(fallback, "iPadOS")
                if tab == "devices":
                    self.assertContains(response, timezone.localtime(first_seen).strftime("首次 %Y-%m-%d %H:%M"))
                    self.assertContains(fallback, "首次 —")

    def test_small_nonzero_proportions_are_not_rounded_to_zero_or_full_coverage(self):
        self.assertEqual(_percentage(1, 10000), "<0.1%")
        self.assertEqual(_percentage(9999, 10000), ">99.9%")
        self.assertEqual(_percentage(10000, 10000), "100.0%")

    def test_bounded_queries_and_pagination(self):
        self.submit()
        for i in range(PAGE_SIZE + 1):
            item = _report(self.member, f"Mobile-{i}", version=PREVIOUS, device_kind="phone")
            PWAEvent.objects.create(pwa=item, version=PREVIOUS, target_version=self.current, status="waiting")
            if i % 2:
                item.device.session.delete()
        for tab in ("devices", "events", "versions"):
            with self.subTest(tab=tab), CaptureQueriesContext(connection) as sql:
                response = self.client.get(self.url, {"tab": tab, "kind": "phone", "q": "member"})
                self.assertEqual(response.status_code, 200)
                queries = [q["sql"] for q in sql if "accounts_pwa" in q["sql"]]
                self.assertLessEqual(len(queries), 4)
                for query in queries:
                    for private in ("install_hash", "login_ip", "session_id", "django_session"):
                        self.assertNotIn(private, query)
                self.assertLessEqual(len(sql), 12)
                if tab != "versions":
                    self.assertEqual(len(response.context["page"]), PAGE_SIZE)
                    self.assertContains(response, "kind=phone&amp;q=member&amp;page=2")
        self.assertEqual(len(self.client.get(self.url, {"page": 2}).context["page"]), 1)


@skipUnless(settings.ADMIN_PATH, "管理后台未挂载")
@override_settings(ADMIN_TOTP_ENABLED=False, PASSWORD_HASHERS=["django.contrib.auth.hashers.MD5PasswordHasher"])
class PWAAdminBrowserTests(BrowserLiveServerTestCase):
    def test_dashboard_navigation_filters_and_small_screens(self):
        self.user_model.objects.create_superuser("pwa_manager", password="Test-login-409!")
        member = self.user_model.objects.create_user("example_" + "x" * 140)
        _report(member, "Android · Chrome", version=pwa.version())
        waiting = _report(
            member, "macOS · Chrome", version=PREVIOUS, status="waiting", reason="busy",
            runtime_name="iPadOS · Safari", device_kind="tablet", display_mode="standalone",
            first_seen_at=timezone.now(),
        )
        PWAEvent.objects.create(
            pwa=waiting, version=PREVIOUS, target_version=pwa.version(), status="waiting", reason="busy",
        )
        waiting.device.session.delete()
        page = self.page
        page.goto(reverse("admin:login"))
        page.fill("#id_username", "pwa_manager")
        page.fill("#id_password", "Test-login-409!")
        page.click("#login-form [type=submit]")
        self._slide(page)
        page.wait_for_url(self._absolute_url(reverse("admin:index")))
        page.click('#user-tools a[href="' + reverse("admin:pwa") + '"]')
        page.locator(".pwa-data").wait_for()
        for width, mode in ((1440, "light"), (1024, "dark"), (768, "light"), (390, "dark"), (320, "light")):
            page.set_viewport_size({"width": width, "height": 820})
            page.evaluate("theme => document.documentElement.dataset.theme = theme", mode)
            self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (width, mode))
            self.assertTrue(page.locator("#records").evaluate("e => e.scrollWidth <= e.clientWidth"), (width, mode))
        page.fill('.pwa-filters [name="q"]', "Safari")
        page.get_by_label("设备类型").select_option("tablet")
        page.click(".pwa-filters button")
        self.assertEqual(page.locator(".pwa-data tbody tr").count(), 1)
        self.assertIn("平板 · 独立窗口", page.locator(".pwa-data tbody").inner_text())
        page.click(".pwa-data tbody a")
        page.get_by_text("仅查看此设备的升级记录", exact=False).wait_for()
        self.assertIn("等待操作结束", page.locator(".pwa-data tbody").inner_text())
        self.assertIn("iPadOS · Safari", page.locator(".pwa-data tbody").inner_text())
        page.get_by_role("link", name="版本分布").click()
        self.assertEqual(page.locator(".pwa-data tbody tr").count(), 2)
        page.locator(".pwa-data tbody a").first.click()
        self.assertEqual(page.locator(".pwa-data tbody tr").count(), 1)

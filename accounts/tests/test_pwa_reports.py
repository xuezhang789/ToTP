import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from io import StringIO
from threading import Barrier
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.contrib.sessions.models import Session
from django.core.management import call_command
from django.db import OperationalError, connection, connections
from django.test import Client, SimpleTestCase, TestCase, TransactionTestCase, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from accounts.devices import _activity
from accounts.models import LoginDevice, PWADevice, PWAEvent
from accounts.pwa_reports import EVENT_LIMIT, _bursts
from accounts.pwa_runtime import runtime_changes
from project import pwa


class RuntimeTests(SimpleTestCase):
    def test_device_families_use_fixed_labels(self):
        for agent, name, kind in (
            ("(iPhone; CPU iPhone OS 18) AppleWebKit/605 Mobile/15", "iPhone (iOS) · WebKit", "phone"),
            ("(iPhone) AppleWebKit/605 CriOS/137 Mobile/15 Safari/604", "iPhone (iOS) · Chrome", "phone"),
            ("(iPad) AppleWebKit/605 EdgiOS/131 Mobile/15 Safari/604", "iPadOS · Edge", "tablet"),
            ("(iPad) AppleWebKit/605 FxiOS/132 Mobile/15 Safari/604", "iPadOS · Firefox", "tablet"),
            ("(Macintosh; Intel Mac OS X) Version/17 Safari/605", "macOS · Safari", "desktop"),
            ("(Linux; Android 13) Chrome/122 Mobile Safari/537 EdgA/122", "Android · Edge", "phone"),
            ("(Linux; Android 12) SamsungBrowser/23 Chrome/115 Safari/537", "Android · Samsung Internet", "tablet"),
            ("(Android 13; Tablet) Firefox/121", "Android · Firefox", "tablet"),
            ("(HarmonyOS 4) Chrome/100 Mobile HuaweiBrowser/14", "HarmonyOS · 华为浏览器", "phone"),
            ("(X11; CrOS x86_64) Chrome/100 Safari/537", "ChromeOS · Chrome", "desktop"),
            ("(Windows NT 10.0) Chrome/120 Safari/537 OPR/100", "Windows · Opera", "desktop"),
            ("(X11; Linux x86_64) Firefox/128", "Linux · Firefox", "desktop"),
        ):
            with self.subTest(agent=agent):
                result = runtime_changes(None, {"HTTP_USER_AGENT": "Mozilla/5.0 " + agent})
                self.assertEqual(result, {"runtime_name": name, "device_kind": kind})

    def test_reduced_agent_client_hints_and_unrecognized_values(self):
        hints = {
            "HTTP_SEC_CH_UA_PLATFORM": '"Android"',
            "HTTP_SEC_CH_UA": '"Chromium";v="120", "Unknown";v="99", "Microsoft Edge";v="120"',
            "HTTP_SEC_CH_UA_MOBILE": "?1",
        }
        self.assertEqual(runtime_changes(None, hints), {"runtime_name": "Android · Edge", "device_kind": "phone"})
        hints["HTTP_SEC_CH_UA_MOBILE"] = "?0"
        self.assertEqual(runtime_changes(None, hints)["device_kind"], "tablet")
        del hints["HTTP_SEC_CH_UA"]
        self.assertEqual(runtime_changes(PWADevice(runtime_name="Android · Edge"), hints), {"device_kind": "tablet"})
        self.assertEqual(runtime_changes(None, {"HTTP_USER_AGENT": "Android"}), {"runtime_name": "Android"})
        self.assertEqual(runtime_changes(None, {
            "HTTP_USER_AGENT": "x" * 1000 + " iPhone",
            "HTTP_SEC_CH_UA_PLATFORM": '"Custom OS"',
            "HTTP_X_PWA_DEVICE": "ipad",
            "HTTP_X_PWA_MODE": "fullscreen",
        }), {})


@override_settings(PWA_REPORTING_ENABLED=True)
class VersionReportTests(TestCase):
    old = "b" * 20

    def setUp(self):
        self.user = get_user_model().objects.create_user("version_member")
        self.client.force_login(self.user)
        self.url = reverse("accounts:pwa_report")
        self.device = self.user.login_devices.get()
        self.current = pwa.version()
        self.scope = pwa.report_scope(self.client.get(reverse("help")).wsgi_request)
        self.data = dict(viewer=self.scope, version=self.current, status="current", target="", reason="", checked=False)

    def report(self, **values):
        return self.client.post(self.url, {**self.data, **values}, content_type="application/json")

    def transition(self, status, reason=""):
        return self.report(
            status=status, version=self.old, target=self.current,
            reason=reason, checked=reason != "stale",
        )

    def test_session_bound_and_csrf_protected(self):
        self.assertEqual(self.client.get(self.url).status_code, 405)
        self.assertEqual(Client().post(self.url, self.data, content_type="application/json").status_code, 403)
        for csrf in (True, False):
            other = Client(enforce_csrf_checks=csrf)
            other.force_login(self.user)
            scope = pwa.report_scope(other.get(reverse("help")).wsgi_request)
            self.assertNotEqual(self.scope, scope)
            data = dict(self.data, viewer=scope) if csrf else self.data
            self.assertEqual(other.post(self.url, data, content_type="application/json").status_code, 403)
        self.assertFalse(PWADevice.objects.exists())
        self.assertRegex(self.scope, r"^[a-f0-9]{16}$")
        self.assertEqual(self.report().status_code, 204)
        self.assertEqual(PWADevice.objects.get().device, self.device)

    def test_invalid_data_is_never_persisted(self):
        for payload in [
            {"user_id": self.user.pk}, {"url": "/help/"}, {"error": "private"}, {"status": []},
            {"status": "unknown"}, {"version": "1" * 21}, {"reason": "busy"},
            {"status": "failed", "reason": "network"}, {"checked": 1}, {"viewer": "\ud800"},
            {"status": "success", "target": self.current}, {"status": "success", "version": self.old, "target": self.current},
            {"status": "detected", "version": self.old, "target": "c" * 20, "checked": True},
        ]:
            with self.subTest(payload=payload):
                self.assertEqual(self.report(**payload).status_code, 400)
        self.assertEqual(self.client.post(self.url, self.data).status_code, 415)
        for body, code in [(b"{", 400), (b"\xff", 400), (b"[]", 400), (b" " * 513, 413)]:
            self.assertEqual(self.client.post(self.url, body, content_type="application/json").status_code, code)
        self.assertFalse(PWADevice.objects.exists())

    @override_settings(PWA_REPORTING_ENABLED=False)
    def test_switch_disables_writes_and_keeps_version_probe(self):
        self.assertFalse(pwa.report_scope(self.client.get(reverse("help")).wsgi_request))
        self.assertEqual(self.report().status_code, 204)
        self.assertFalse(PWADevice.objects.exists())
        self.assertEqual(self.client.head(reverse("pwa_worker"))["X-PWA-Version"], self.current)

    def test_session_and_login_activity_unchanged_no_heartbeat_event(self):
        _activity.clear()
        device = self.device
        active, interaction = device.last_active_at, self.client.session["interactive_at"]
        expiry = device.session.expire_date
        response = self.report()
        self.assertEqual(response.status_code, 204)
        self.assertIn("no-store", response["Cache-Control"])
        self.assertFalse(response.cookies)
        self.assertEqual(self.report(checked=True).status_code, 204)
        device.refresh_from_db()
        self.assertEqual(device.last_active_at, active)
        self.assertEqual(device.session.expire_date, expiry)
        self.assertEqual(self.client.session["interactive_at"], interaction)
        self.assertIsNotNone(device.pwa.last_checked_at)
        self.assertIsNone(device.pwa.last_success_at)
        self.assertFalse(PWAEvent.objects.exists())

    def test_repeat_is_read_only_and_later_heartbeat_is_one_write(self):
        self.report(checked=True)
        with CaptureQueriesContext(connection) as queries:
            self.report(checked=True)
        self.assertFalse(any(q["sql"].startswith(("BEGIN", "INSERT", "UPDATE", "DELETE")) for q in queries))
        self.assertEqual(sum("accounts_pwadevice" in q["sql"] for q in queries), 1)
        then = timezone.now() - timedelta(minutes=30)
        PWADevice.objects.update(last_seen_at=then, last_checked_at=then)
        with CaptureQueriesContext(connection) as queries:
            self.report(checked=True)
        self.assertEqual(sum(q["sql"].startswith("UPDATE") for q in queries), 1)
        self.assertGreater(PWADevice.objects.get().last_checked_at, then)
        self.assertFalse(PWAEvent.objects.exists())

    def test_runtime_belongs_to_the_reporting_session_not_login_or_account(self):
        self.client.defaults.update(
            HTTP_USER_AGENT="(Linux; Android 15; PrivateModel) Chrome/123 Mobile Safari/537",
            HTTP_X_PWA_MODE="standalone", HTTP_X_PWA_DEVICE="PrivateModel",
        )
        self.assertEqual(self.report().status_code, 204)
        row = PWADevice.objects.get()
        self.assertEqual(row.first_seen_at, row.last_seen_at)
        self.assertEqual(row.runtime_name, "Android · Chrome")
        self.assertEqual(row.device_kind, "phone")
        self.assertEqual(row.display_mode, "standalone")
        self.assertNotIn("PrivateModel", str(vars(row)))
        self.assertEqual(row.device.name, self.device.name)
        other = Client(HTTP_USER_AGENT="(Windows NT 10) Chrome/130 Edg/130")
        other.force_login(self.user)
        scope = pwa.report_scope(other.get(reverse("help")).wsgi_request)
        response = other.post(self.url, dict(self.data, viewer=scope), content_type="application/json")
        self.assertEqual(response.status_code, 204)
        self.assertEqual(set(PWADevice.objects.values_list("runtime_name", "display_mode")), {
            ("Windows · Edge", None), ("Android · Chrome", "standalone"),
        })
        self.client.logout()
        self.assertEqual(PWADevice.objects.get().runtime_name, "Windows · Edge")

    def test_legacy_device_enrichment_is_one_write_and_no_upgrade(self):
        row = PWADevice.objects.create(device=self.device, version=self.current)
        self.client.defaults.update(
            HTTP_USER_AGENT="(Macintosh; Intel Mac OS X) AppleWebKit/605",
            HTTP_X_PWA_DEVICE="ipad", HTTP_X_PWA_MODE="standalone",
        )
        with CaptureQueriesContext(connection) as queries:
            self.assertEqual(self.report().status_code, 204)
        self.assertEqual(sum(q["sql"].startswith("UPDATE") for q in queries), 1)
        after = PWADevice.objects.get()
        self.assertEqual((after.runtime_name, after.device_kind), ("iPadOS · WebKit", "tablet"))
        self.assertIsNone(after.first_seen_at)
        self.assertIsNone(after.last_checked_at)
        self.assertEqual(after.updated_at, row.updated_at)
        with CaptureQueriesContext(connection) as queries:
            self.report()
            del self.client.defaults["HTTP_X_PWA_DEVICE"]
            for mode in ("", "browser", "private-mode"):
                self.client.defaults["HTTP_X_PWA_MODE"] = mode
                self.report()
            del self.client.defaults["HTTP_X_PWA_MODE"]
            self.report()
        self.assertFalse(any(q["sql"].startswith(("BEGIN", "INSERT", "UPDATE", "DELETE")) for q in queries))
        self.assertFalse(PWAEvent.objects.exists())

    def test_mode_change_and_late_report_keep_upgrade_and_first_seen_time(self):
        self.transition("detected")
        before = PWADevice.objects.get().first_seen_at
        self.client.defaults.update(HTTP_USER_AGENT="(Windows NT 10) Chrome/120", HTTP_X_PWA_MODE="standalone")
        self.report(status="success", target=self.old)
        success = PWADevice.objects.get()
        self.client.defaults["HTTP_X_PWA_MODE"] = "window-controls-overlay"
        self.report()
        self.client.defaults.update(HTTP_USER_AGENT="(Linux; Android 14) Chrome/120 Mobile", HTTP_X_PWA_MODE="minimal-ui")
        self.transition("reloading")
        after = PWADevice.objects.get()
        self.assertEqual((after.status, after.first_seen_at, after.updated_at), ("success", before, success.updated_at))
        self.assertEqual(after.last_success_at, success.last_success_at)
        self.assertEqual(after.display_mode, "window-controls-overlay")
        self.assertEqual(after.runtime_name, "Windows · Chrome")
        self.assertEqual(after.events.count(), 2)

    def test_pending_transitions_success_and_out_of_order_events(self):
        self.transition("detected")
        self.transition("waiting", "busy")
        self.transition("detected")
        self.transition("waiting", "busy")
        self.transition("reloading")
        self.transition("waiting", "busy")
        row = PWADevice.objects.get()
        self.assertEqual((row.status, row.version), ("reloading", self.old))
        self.assertIsNone(row.last_success_at)
        self.report(status="success", target=self.old)
        self.report(status="success", target=self.old)
        self.transition("reloading")
        self.transition("failed", "stale")
        self.report(checked=True)
        row.refresh_from_db()
        self.assertEqual((row.status, row.version, row.target_version), ("success", self.current, ""))
        self.assertIsNotNone(row.last_success_at)
        self.assertEqual(list(row.events.order_by("pk").values_list("status", flat=True)),
                         ["detected", "waiting", "reloading", "success"])
        event = row.events.get(status="success")
        self.assertEqual((event.version, event.target_version), (self.old, self.current))
        self.client.logout()
        self.assertFalse(PWADevice.objects.exists())
        self.assertFalse(PWAEvent.objects.exists())

    def test_unobserved_upgrade_cannot_inflate_success_count(self):
        self.report(status="success", target=self.old)
        self.assertEqual(PWADevice.objects.get().status, "current")
        self.assertFalse(PWAEvent.objects.exists())

    def test_manual_navigation_and_failed_check_do_not_count_as_upgrades(self):
        self.transition("waiting", "navigation")
        self.report()
        self.report(checked=True, status="failed", reason="network")
        self.assertEqual(PWADevice.objects.get().reason, "network")
        self.report(checked=True)
        row = PWADevice.objects.get()
        self.assertEqual((row.status, row.reason, row.version), ("current", "", self.current))
        self.assertIsNone(row.last_success_at)
        self.assertEqual(row.events.count(), 2)

    def test_stale_after_rolling_release_and_late_reload(self):
        self.transition("detected")
        with patch("project.pwa.version", return_value=self.old):
            self.assertEqual(self.transition("failed", "stale").status_code, 204)
        self.transition("reloading")
        row = PWADevice.objects.get()
        self.assertEqual((row.status, row.reason), ("failed", "stale"))
        self.assertIsNone(row.last_success_at)

    def test_burst_limit_is_per_session_and_does_not_block_updates(self):
        self.report()
        _bursts.set(self.scope, 20)
        response = self.report()
        self.assertEqual(response.status_code, 429)
        self.assertEqual(response["Retry-After"], "60")
        self.assertEqual(self.client.head(reverse("pwa_worker")).status_code, 200)
        self.assertEqual(self.client.get(reverse("help")).status_code, 200)

    def test_busy_storage_never_retries_or_claims_success(self):
        busy = OperationalError()
        busy.__cause__ = sqlite3.OperationalError()
        busy.__cause__.sqlite_errorcode = sqlite3.SQLITE_BUSY
        with patch("accounts.pwa_reports._save", side_effect=busy) as save:
            self.assertEqual(self.report().status_code, 503)
            self.assertEqual(save.call_count, 1)
        self.assertFalse(PWADevice.objects.exists())
        self.assertEqual(self.report().status_code, 204)

    def test_history_is_bounded_and_old_data_pruned_in_batches(self):
        self.transition("detected")
        row = PWADevice.objects.get()
        now = timezone.now()
        PWAEvent.objects.bulk_create([
            PWAEvent(pwa=row, version=self.old, status="waiting", created_at=now - timedelta(minutes=i))
            for i in range(EVENT_LIMIT + 5)
        ])
        self.transition("waiting", "busy")
        self.assertEqual(row.events.count(), EVENT_LIMIT)
        row.events.update(created_at=now - timedelta(days=32))
        for label, expired in [("expired", True), ("inactive", False)]:
            session = Session.objects.create(
                session_key=label, session_data="", expire_date=now + timedelta(days=-1 if expired else 1),
            )
            device = LoginDevice.objects.create(user=self.user, session=session)
            PWADevice.objects.create(
                device=device, version=self.old, last_seen_at=now if expired else now - timedelta(days=91),
            )
        call_command("prune_pwa", stdout=StringIO())
        self.assertEqual(PWADevice.objects.get().pk, row.pk)
        self.assertFalse(PWAEvent.objects.exists())
        self.assertEqual(LoginDevice.objects.count(), 3)
        self.assertEqual(Session.objects.count(), 3)


@override_settings(PWA_REPORTING_ENABLED=True)
class ConcurrentVersionTests(TransactionTestCase):
    def test_multiple_windows_share_one_device_and_one_success(self):
        self.client.force_login(get_user_model().objects.create_user("two-windows"))
        scope = pwa.report_scope(self.client.get(reverse("help")).wsgi_request)
        url = reverse("accounts:pwa_report")
        before, latest = "a" * 20, pwa.version()
        pending = dict(viewer=scope, version=before, target=latest, status="detected", reason="", checked=True)
        loaded = dict(pending, version=latest, target=before, status="success", checked=False)
        barrier = Barrier(4)

        def send(payload):
            try:
                client = Client()
                client.cookies.update(self.client.cookies)
                barrier.wait(timeout=10)
                return client.post(url, payload, content_type="application/json").status_code
            finally:
                connections.close_all()

        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(list(pool.map(send, [pending] * 4)), [204] * 4)
            self.assertEqual(list(pool.map(send, [loaded, pending, loaded, loaded])), [204] * 4)
        self.assertEqual(PWADevice.objects.get().version, latest)
        self.assertEqual(list(PWAEvent.objects.order_by("pk").values_list("status", flat=True)), ["detected", "success"])

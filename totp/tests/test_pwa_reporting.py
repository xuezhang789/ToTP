from unittest.mock import patch

from django.test import override_settings
from django.urls import reverse

from accounts.models import PWADevice, PWAEvent
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase


@override_settings(CSP_ENABLED=True, CSP_REPORT_ONLY=False, PWA_REPORTING_ENABLED=True)
class AppReportingTests(BrowserLiveServerTestCase):
    """真实页面和独立测试库。重载测试保留真实的浏览器导航记录。"""

    period = 30 * 60 * 1000
    target = "0123456789abcdefabcd"

    def setUp(self):
        super().setUp()
        self.endpoint = self._absolute_url(reverse("accounts:pwa_report"))
        self.worker = self._absolute_url(reverse("pwa_worker"))
        self.reports = []
        self.page.on("request", self.capture)

    def capture(self, request):
        if request.url == self.endpoint:
            self.reports.append(request.post_data_json)

    def expect_report(self, status):
        return self.page.expect_response(
            lambda r: r.url == self.endpoint and r.request.post_data_json["status"] == status
        )

    def login(self):
        self.user = self.user_model.objects.create_user("pwa-report", password="SampleTest123!")
        self._login_via_form(self.page, self.user.username, "SampleTest123!")

    def installed(self):
        self.page.add_init_script("Object.defineProperty(navigator, 'standalone', {value: true})")

    def open_app(self, path="/help/?q=private-search"):
        self.login()
        self.installed()
        with self.expect_report("current") as first:
            self.page.goto(path)
        self.assertEqual(first.value.status, 204)
        self.version = self.page.locator("script[data-worker]").get_attribute("data-version")
        return first.value.request

    def resume(self):
        self.page.evaluate("window.dispatchEvent(new Event('online'))")

    def test_no_reporting_from_regular_tabs_or_anonymous_app(self):
        self.page.clock.install()
        self.login()
        self.page.goto("/help/")
        self.resume()
        self.page.clock.fast_forward(self.period + 1000)
        self.assertEqual(self.reports, [])
        self.context.clear_cookies()
        self.installed()
        self.page.goto("/help/")
        self.assertFalse(self.page.locator("script[data-report]").count())
        with self.page.expect_response(lambda r: r.url == self.worker and r.request.method == "HEAD"):
            self.page.clock.fast_forward(self.period + 1000)
        self.assertEqual(self.reports, [])
        self.assertFalse(PWADevice.objects.exists())

    def test_logout_and_account_switch_reuse_only_the_same_accounts_installation(self):
        self.open_app("/help/")
        original = PWADevice.objects.get(user=self.user)
        other = self.user_model.objects.create_user("pwa-other", password="SampleTest123!")
        cookie_name = "totp_pwa_install"
        cookie, = [c for c in self.context.cookies(self.endpoint) if c["name"] == cookie_name]
        self.assertTrue(cookie["httpOnly"])
        self.assertEqual(cookie["sameSite"], "Strict")
        self.assertEqual(cookie["path"], reverse("accounts:pwa_report"))
        self.assertTrue(original.install_hash)
        self.assertNotIn(original.install_hash, cookie["value"])

        with patch("project.pwa.version", new=lambda: self.target):
            with self.expect_report("success") as loaded, self.page.expect_navigation(wait_until="load"):
                self.resume()
            self.assertEqual(loaded.value.status, 204)
            success = original.events.get(status="success")
            self.assertEqual((success.version, success.target_version), (self.version, self.target))
            history = list(original.events.order_by("pk").values_list("pk", flat=True))

            # 同一浏览器按 A → B → A 操作，真实退出会结束登录，但不会清空站点存储。
            for account in (other, self.user):
                self.page.click("#navbarLogoutButton")
                with self.page.expect_request(self._absolute_url(reverse("accounts:logout"))) as logout:
                    self.page.click("#appConfirmOkBtn")
                self.page.wait_for_url(self._absolute_url(reverse("accounts:login")) + "**")
                self.assertNotIn(cookie_name, logout.value.all_headers().get("cookie", ""))
                self.assertFalse(self.page.locator("script[data-report]").count())
                self.assertIsNone(PWADevice.objects.get(pk=original.pk).device_id)
                self.assertEqual(list(original.events.order_by("pk").values_list("pk", flat=True)), history)

                with self.expect_report("current") as first:
                    self._login_via_form(self.page, account.username, "SampleTest123!")
                self.assertEqual(first.value.status, 204)
                self.assertIn(cookie_name, first.value.request.all_headers().get("cookie", ""))
                active = PWADevice.objects.get(user=account)
                self.assertEqual(active.device.user_id, account.pk)
                self.assertEqual(active.version, self.target)
                if account == other:
                    self.assertNotEqual(active.install_hash, original.install_hash)
                    self.assertFalse(active.events.exists())
                    self.assertIsNone(active.last_success_at)
                else:
                    self.assertEqual(active.pk, original.pk)
                    self.assertNotEqual(active.device_id, original.device_id)
                    self.assertEqual(active.first_seen_at, original.first_seen_at)
                    self.assertEqual(active.last_success_at, success.created_at)
        self.assertEqual(PWADevice.objects.count(), 2)
        self.assertEqual(list(PWAEvent.objects.order_by("pk").values_list("pk", flat=True)), history)
        self.assertEqual(sum(r["status"] == "success" for r in self.reports), 1)

    def test_mac_resume_without_focus_event_records_one_confirmed_upgrade(self):
        # 使用真正的重载导航。模拟时钟会替换浏览器提供的 PerformanceNavigationTiming。
        page = self.page
        self.context.new_cdp_session(page).send("Emulation.setUserAgentOverride", {
            "userAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/140.0 Safari/537.36",
        })
        self.login()
        page.add_init_script("""
            const match = window.matchMedia.bind(window);
            window.matchMedia = query => match(query.includes('(display-mode: standalone)') ? 'all' : query);
        """)
        probes = []
        page.on("request", lambda r: probes.append(r) if r.method == "HEAD" and r.url == self.worker else None)
        with self.expect_report("current") as first:
            page.goto("/help/")
        self.assertEqual(first.value.status, 204)
        device = PWADevice.objects.get(device__user=self.user)
        self.assertEqual((device.runtime_name, device.device_kind, device.display_mode),
                         ("macOS · Chrome", "desktop", "standalone"))
        previous = device.version
        # 恢复可见时尚未获焦，之后只收到缓存页面恢复事件。
        page.evaluate("""() => {
            document.hasFocus = () => false;
            window.dispatchEvent(new Event('blur'));
            document.dispatchEvent(new Event('visibilitychange'));
        }""")
        self.assertFalse(probes)
        with patch("project.pwa.version", new=lambda: self.target):
            with self.expect_report("detected") as detected:
                page.evaluate("""() => {
                    delete document.hasFocus;
                    window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }));
                }""")
            self.assertEqual(detected.value.status, 204)
            device.refresh_from_db()
            self.assertIsNotNone(device.last_checked_at)
            self.assertIsNone(device.last_success_at)
            with self.expect_report("success") as upgraded, page.expect_navigation(wait_until="load"):
                page.evaluate("document.dispatchEvent(new Event('resume'))")
            self.assertEqual(upgraded.value.status, 204)
            self.assertEqual(len(probes), 1)
            self.assertEqual(page.locator("script[data-worker]").get_attribute("data-version"), self.target)
        device.refresh_from_db()
        self.assertEqual(device.version, self.target)
        self.assertIsNotNone(device.last_success_at)
        event = device.events.get(status="success")
        self.assertEqual((event.version, event.target_version), (previous, self.target))

    @override_settings(PWA_REPORTING_ENABLED=False)
    def test_disabled_reporting_keeps_anonymous_update_checks(self):
        self.login()
        self.installed()
        self.page.goto("/help/")
        self.assertFalse(self.page.locator("script[data-report], script[data-worker][data-viewer]").count())
        with self.page.expect_response(lambda r: r.url == self.worker and r.request.method == "HEAD") as probe:
            self.resume()
        self.assertEqual(probe.value.status, 200)
        self.assertEqual(self.reports, [])

    def test_fullscreen_browser_is_not_an_app_and_window_modes_are_reported(self):
        self.login()
        self.page.add_init_script("""
            const match = window.matchMedia.bind(window);
            let mode = 'fullscreen';
            const queries = new Set();
            window.matchMedia = query => {
                if (!query.includes('display-mode')) return match(query);
                const media = new EventTarget();
                Object.defineProperty(media, 'matches', {
                    get: () => query.includes('(display-mode: ' + mode + ')'),
                });
                queries.add(media);
                return media;
            };
            window.launchApp = name => {
                mode = name;
                for (const media of [...queries]) media.dispatchEvent(new Event('change'));
            };
        """)
        for index, mode in enumerate(("standalone", "minimal-ui", "window-controls-overlay")):
            with self.subTest(mode=mode):
                self.page.goto("/help/")
                self.resume()
                self.assertEqual(len(self.reports), index)
                with self.expect_report("current") as active:
                    self.page.evaluate("mode => window.launchApp(mode)", mode)
                self.assertEqual(active.value.status, 204)
                self.assertEqual(active.value.request.headers["x-pwa-mode"], mode)
                self.assertNotIn("x-pwa-device", active.value.request.headers)
                self.assertEqual(PWADevice.objects.get().display_mode, mode)
                self.assertEqual(len(self.reports), index + 1)
                self.page.evaluate("sessionStorage.removeItem('totp:pwa:report')")

    def test_desktop_ipad_waits_for_visible_verified_session(self):
        self.login()
        self.installed()
        self.context.new_cdp_session(self.page).send("Emulation.setUserAgentOverride", {
            "userAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15) AppleWebKit/605.1.15",
        })
        self.page.add_init_script("""
            Object.defineProperty(navigator, 'maxTouchPoints', {value: 5});
            document.addEventListener('readystatechange', () => {
                if (document.readyState === 'interactive') document.body.hidden = true;
            });
        """)
        self.page.goto("/help/")
        self.assertEqual(self.reports, [])
        with self.expect_report("current") as active:
            self.page.evaluate("""() => {
                document.body.hidden = false;
                document.dispatchEvent(new Event('sessionverified'));
                document.dispatchEvent(new Event('sessionverified'));
            }""")
        self.assertEqual(active.value.status, 204)
        headers = active.value.request.headers
        self.assertEqual({k: v for k, v in headers.items() if k.startswith("x-pwa-")}, {
            "x-pwa-mode": "standalone", "x-pwa-device": "ipad",
        })
        self.assertEqual(len(self.reports), 1)
        self.assertEqual(set(self.reports[0]), {"viewer", "version", "target", "reason", "status", "checked"})
        device = PWADevice.objects.get()
        self.assertEqual((device.runtime_name, device.device_kind, device.display_mode),
                         ("iPadOS · WebKit", "tablet", "standalone"))

    def test_late_app_mode_is_detected_on_focus_without_media_change(self):
        self.login()
        page = self.page
        page.add_init_script("""
            const match = window.matchMedia.bind(window);
            window.matchMedia = query => {
                if (!query.includes('(display-mode: standalone)')) return match(query);
                const media = new EventTarget();
                Object.defineProperty(media, 'matches', {get: () => Boolean(window.isApp)});
                return media;
            };
        """)
        page.goto("/help/")
        page.evaluate("window.dispatchEvent(new Event('focus'))")
        self.assertFalse(self.reports)
        with self.expect_report("current") as checked:
            page.evaluate("window.isApp = true; window.dispatchEvent(new Event('focus'))")
        self.assertEqual(checked.value.status, 204)
        self.assertTrue(checked.value.request.post_data_json["checked"])
        self.assertEqual(len(self.reports), 1)
        self.assertEqual(PWADevice.objects.get().display_mode, "standalone")

    def test_reloaded_window_confirms_when_focus_finally_returns(self):
        self.open_app()
        page = self.page
        page.add_init_script("document.hasFocus = () => false")
        with patch("project.pwa.version", new=lambda: self.target):
            with page.expect_navigation(wait_until="load"):
                self.resume()
            self.assertEqual(self.reports[-1]["status"], "reloading")
            self.assertIsNone(PWADevice.objects.get().last_success_at)
            with self.expect_report("success") as loaded:
                page.evaluate("delete document.hasFocus; window.dispatchEvent(new Event('focus'))")
            self.assertEqual(loaded.value.status, 204)
        self.assertEqual(PWAEvent.objects.filter(status="success").count(), 1)

    def test_first_load_and_throttled_checks_do_not_include_page_details(self):
        self.page.clock.install()
        request = self.open_app()
        self.assertEqual(request.method, "POST")
        self.assertNotIn("referer", request.all_headers())
        self.assertIn("x-csrftoken", request.headers)
        self.assertEqual(request.headers["x-pwa-mode"], "standalone")
        self.assertNotIn("x-pwa-device", request.headers)
        viewer = self.page.locator("script[data-report]").get_attribute("data-viewer")
        self.assertRegex(viewer, r"^[a-f0-9]{16}$")
        first = dict(viewer=viewer, version=self.version, target="", reason="", status="current", checked=False)
        self.assertEqual(self.reports, [first])
        device = PWADevice.objects.get(device__user=self.user)
        self.assertEqual(device.version, self.version)
        self.assertIsNone(device.last_checked_at)
        self.page.reload()
        self.assertEqual(self.reports, [first])
        with self.expect_report("current") as checked:
            self.page.clock.fast_forward(self.period + 1000)
        self.assertEqual(checked.value.status, 204)
        device.refresh_from_db()
        self.assertIsNotNone(device.last_checked_at)
        self.assertIsNone(device.last_success_at)
        # 已超过版本探测的 60 秒间隔，同版上报仍然受半小时限频。
        self.page.clock.fast_forward(65000)
        with self.page.expect_response(lambda r: r.url == self.worker and r.request.method == "HEAD") as probe:
            self.resume()
        self.assertNotIn("cookie", probe.value.request.all_headers())
        self.assertNotIn("referer", probe.value.request.all_headers())
        self.assertFalse(any(k.startswith("x-pwa-") for k in probe.value.request.headers))
        self.page.reload()
        self.assertEqual(self.reports, [first, dict(first, checked=True)])

    def test_pending_search_waits_and_only_a_confirmed_reload_reports_success(self):
        self.open_app()
        search = self.page.locator("#helpSearch")
        search.fill("批量导入")
        search.blur()
        with patch("project.pwa.version", new=lambda: self.target):
            with self.expect_report("waiting") as waiting:
                self.resume()
            self.assertEqual(waiting.value.status, 204)
            self.assertEqual(search.input_value(), "批量导入")
            self.assertEqual([r["status"] for r in self.reports], ["current", "detected", "waiting"])
            device = PWADevice.objects.get(device__user=self.user)
            self.assertEqual((device.version, device.target_version, device.reason), (self.version, self.target, "busy"))
            self.assertIsNone(device.last_success_at)
            search.fill("")
            search.blur()
            with self.expect_report("success") as loaded, self.page.expect_navigation(wait_until="load"):
                self.page.evaluate("window.dispatchEvent(new Event('offline'))")
                self.resume()
            self.assertEqual(loaded.value.status, 204)
            self.assertEqual(self.page.locator("script[data-worker]").get_attribute("data-version"), self.target)
            self.page.reload()
        self.assertEqual([r["status"] for r in self.reports].count("success"), 1)
        device.refresh_from_db()
        self.assertEqual(device.version, self.target)
        self.assertIsNotNone(device.last_success_at)
        event = PWAEvent.objects.get(pwa=device, status="success")
        self.assertEqual((event.version, event.target_version), (self.version, self.target))

    def test_stale_reload_is_not_a_success(self):
        self.open_app()
        # 模拟滚动发布。探测和上报均请求新进程，重载的文档仍由旧进程生成。
        self.page.add_init_script(f"""
            document.addEventListener('readystatechange', () => {{
                if (document.readyState === 'interactive')
                    document.querySelector('script[data-worker]').dataset.version = '{self.version}';
            }});
        """)
        with patch("project.pwa.version", new=lambda: self.target):
            with self.expect_report("failed") as failed, self.page.expect_navigation(wait_until="load"):
                self.resume()
        self.assertEqual(failed.value.status, 204)
        self.assertEqual(failed.value.request.post_data_json["reason"], "stale")
        device = PWADevice.objects.get(device__user=self.user)
        self.assertEqual(device.version, self.version)
        self.assertIsNone(device.last_success_at)
        self.assertFalse(PWAEvent.objects.filter(status="success").exists())

    def test_normal_navigation_records_current_version_without_automatic_success(self):
        self.open_app(reverse("accounts:profile"))
        with patch("project.pwa.version", new=lambda: self.target):
            with self.expect_report("waiting") as waiting:
                self.resume()
            self.assertEqual(waiting.value.request.post_data_json["reason"], "navigation")
            with self.expect_report("current") as loaded:
                self.page.goto("/help/")
            self.assertEqual(loaded.value.status, 204)
        device = PWADevice.objects.get(device__user=self.user)
        self.assertEqual(device.version, self.target)
        self.assertIsNone(device.last_success_at)
        self.assertFalse(PWAEvent.objects.filter(status="success").exists())

    def test_invalid_probe_reports_only_a_reason_and_recovers_without_reloading(self):
        self.page.clock.install()
        self.open_app()
        self.page.fill("#helpSearch", "保留的内容")
        with patch("project.pwa.version", new=lambda: "invalid"):
            with self.expect_report("failed") as failed:
                self.resume()
        self.assertEqual(failed.value.status, 204)
        self.assertEqual(failed.value.request.post_data_json, {
            **self.reports[0], "status": "failed", "reason": "response", "checked": True,
        })
        with self.expect_report("current") as checked:
            self.page.clock.fast_forward(self.period + 1000)
        self.assertEqual(checked.value.status, 204)
        self.assertEqual(self.page.input_value("#helpSearch"), "保留的内容")
        device = PWADevice.objects.get(device__user=self.user)
        self.assertEqual((device.status, device.reason), ("current", ""))
        self.assertIsNone(device.last_success_at)

    def test_unavailable_reporting_does_not_prevent_an_update(self):
        self.open_app()
        errors = []
        self.page.on("pageerror", lambda error: errors.append(str(error)))
        self.page.route(self.endpoint, lambda route: route.abort())
        with patch("project.pwa.version", new=lambda: self.target):
            with self.page.expect_navigation(wait_until="load"):
                self.resume()
            self.assertEqual(self.page.locator("script[data-worker]").get_attribute("data-version"), self.target)
            self.page.fill("#helpSearch", "恢复码")
            self.assertEqual(self.page.input_value("#helpSearch"), "恢复码")
            self.page.unroute(self.endpoint)
            self.page.clock.install()
            self.page.clock.fast_forward(65000)
            with self.expect_report("success") as retry:
                self.resume()
            self.assertEqual(retry.value.status, 204)
            self.assertIsNotNone(PWADevice.objects.get(device__user=self.user).last_success_at)
        self.assertEqual(errors, [])

from unittest.mock import patch

from django.test import override_settings
from django.urls import reverse

from accounts.models import WorkspacePrivacy
from totp.models import TOTPEntry
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase
from totp.utils import encrypt_str


@override_settings(CSP_ENABLED=True, CSP_REPORT_ONLY=False)
class AppUpdateTests(BrowserLiveServerTestCase):
    new_version = "0123456789abcdefabcd"
    period_ms = 30 * 60 * 1000

    def setUp(self):
        super().setUp()
        self.probes = []
        self.page.on("request", lambda request: self.probes.append(request) if self.is_probe(request) else None)
        self.page.clock.install()

    def is_probe(self, request):
        return request.method == "HEAD" and request.url == self._absolute_url(reverse("pwa_worker"))

    def installed(self):
        self.page.add_init_script("Object.defineProperty(navigator, 'standalone', { value: true });")

    def desktop_mode(self):
        # Mac 独立窗口通过 display-mode 识别，不依赖 iOS 的 navigator.standalone。
        self.page.add_init_script("""
            const match = window.matchMedia.bind(window);
            window.matchMedia = query => match(query.includes('(display-mode: standalone)') ? 'all' : query);
        """)

    def open_desktop_app(self):
        self.desktop_mode()
        self.page.goto("/help/")
        self.page.evaluate("""() => new Promise((resolve, reject) => {
            if (navigator.serviceWorker.controller) return resolve(true);
            navigator.serviceWorker.addEventListener('controllerchange', () => resolve(true), {once: true});
            setTimeout(() => reject(Error('worker timeout')), 5000);
        })""")
        self.assertFalse(self.probes)

    def background(self):
        self.page.evaluate("""() => {
            Object.defineProperty(document, 'hidden', { configurable: true, value: true });
            document.dispatchEvent(new Event('visibilitychange'));
            delete document.hidden;
        }""")

    def set_paused(self, reason, paused):
        # 合成事件不会改变浏览器状态。单独控制各项状态，才能模拟恢复时事件缺失。
        self.page.evaluate("""([reason, paused]) => {
            if (reason === 'visibilitychange') {
                if (paused) Object.defineProperty(document, 'hidden', { configurable: true, value: true });
                else delete document.hidden;
            } else if (reason === 'blur') {
                if (paused) document.hasFocus = () => false;
                else delete document.hasFocus;
            } else if (reason === 'offline') {
                if (paused) Object.defineProperty(navigator, 'onLine', { configurable: true, value: false });
                else delete navigator.onLine;
            }
        }""", [reason, paused])

    def open_home(self):
        self.page.goto("/?source=installed#guide")
        self.page.evaluate("""() => Promise.race([navigator.serviceWorker.ready.then(() => true),
            new Promise((_, reject) => setTimeout(() => reject(Error('worker timeout')), 5000))])""")

    def resume(self, event="visibilitychange"):
        self.page.evaluate("""event => {
            if (event === 'pageshow') {
                window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }));
            } else if (event === 'controllerchange') {
                navigator.serviceWorker.dispatchEvent(new Event(event));
            } else if (['visibilitychange', 'freeze', 'resume', 'sessionverified'].includes(event)) {
                document.dispatchEvent(new Event(event));
            } else {
                window.dispatchEvent(new Event(event));
            }
        }""", event)

    def probe(self, event="visibilitychange", *, after_ms=None):
        with self.page.expect_response(lambda response: self.is_probe(response.request)) as response:
            if after_ms is None:
                self.resume(event)
            else:
                self.page.clock.fast_forward(after_ms)
        self.page.wait_for_timeout(50)
        return response.value

    def test_automatic_update_reloads_only_once_and_keeps_current_location(self):
        page = self.page
        self.installed()
        self.open_home()

        # 初次定位和重载后的锚点滚动可能晚于 load，等滚动事件处理完再模拟空闲恢复。
        def wait_for_anchor():
            page.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")

        wait_for_anchor()
        original = page.url
        self.assertEqual(self.probes, [])
        with patch("project.pwa.version", new=lambda: self.new_version):
            with page.expect_navigation(wait_until="load") as navigation:
                probe = self.probe()
                self.resume("online")
                self.resume("pageshow")
                self.assertEqual(probe.headers["x-pwa-version"], self.new_version)
                self.assertNotIn("cookie", probe.request.all_headers())
                self.assertNotIn("referer", probe.request.all_headers())
            self.assertEqual(navigation.value.status, 200)
            self.assertEqual(page.url, original)
            self.assertEqual(page.locator("script[data-worker]").get_attribute("data-version"), self.new_version)
            self.assertEqual(len(self.probes), 1)
            self.assertEqual(page.evaluate("caches.keys()"), [])

        # 模拟滚动发布时再次遇到旧进程，不能在短时间内来回重载。
        wait_for_anchor()
        self.probe("pageshow")
        page.clock.fast_forward(3500)
        self.assertEqual(page.locator("script[data-worker]").get_attribute("data-version"), self.new_version)

    def test_ordinary_browser_and_initial_activation_do_not_refresh(self):
        page = self.page
        self.open_home()
        self.resume()
        self.resume("pageshow")
        self.resume("online")
        self.resume("focus")
        self.resume("resume")
        self.resume("controllerchange")
        page.clock.fast_forward(2 * self.period_ms)
        self.assertFalse(self.probes)

    def test_desktop_app_recovers_when_wake_events_are_missing(self):
        self.open_desktop_app()
        page = self.page
        for pause, wake in (
            (None, "focus"), ("blur", "visibilitychange"), ("blur", "pageshow"),
            ("blur", "resume"), ("offline", "visibilitychange"),
        ):
            with self.subTest(pause=pause, wake=wake):
                page.clock.fast_forward(61000)
                before = len(self.probes)
                if pause:
                    self.set_paused(pause, True)
                    self.resume(pause)
                    self.set_paused(pause, False)
                self.probe(wake)
                self.resume("focus")
                self.resume()
                self.resume("pageshow")
                self.resume("resume")
                page.clock.fast_forward(4000)
                self.assertEqual(len(self.probes), before + 1)

    def test_desktop_wake_restores_list_polling_and_code_countdown_once(self):
        page = self.page
        self.desktop_mode()
        user = self.user_model.objects.create_user(username="pwa_poll", password="SampleTest123!")
        entry = TOTPEntry.objects.create(user=user, name="Sample", secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"))
        # 固定剩余时间，避免测试刚好跨过真实换码边界。
        page.route("**/api/tokens/**", lambda route: route.fulfill(json={
            "remaining_ms": 29000, "items": [{"id": entry.pk, "code": "123456"}],
        }))
        self._login_via_form(page, user.username, "SampleTest123!")
        page.wait_for_load_state()
        page.wait_for_selector(".copy-btn:enabled")
        requests = []

        def track(request):
            if "x-list-revision" in request.headers:
                requests.append("list")
            elif "/api/tokens/" in request.url:
                requests.append("tokens")

        page.on("request", track)
        for pause, wake in (
            ("visibilitychange", "focus"), ("offline", "resume"), ("offline", "online"),
            ("visibilitychange", None), ("offline", None),
        ):
            with self.subTest(pause=pause, wake=wake):
                requests.clear()
                before = len(self.probes)
                self.set_paused(pause, True)
                self.resume(pause)
                self.resume("focus")
                self.resume("resume")
                page.clock.fast_forward(61000)
                self.assertTrue(page.is_disabled(".copy-btn"))
                self.assertEqual(page.text_content(".token-life span"), "--")
                self.assertEqual(requests, [])
                self.assertEqual(len(self.probes), before)

                # 恢复真实状态，分别模拟正常、缺失部分和缺失所有唤醒信号。
                self.set_paused(pause, False)
                if wake:
                    self.probe(wake)
                else:
                    self.probe(after_ms=16000)
                page.wait_for_selector('.copy-btn:enabled[data-code="123456"]')
                seconds = int(page.text_content(".token-life span"))
                self.assertEqual(requests, ["list", "tokens"])
                self.resume("focus")
                self.resume("resume")
                page.clock.fast_forward(2000)
                self.assertLess(int(page.text_content(".token-life span")), seconds)
                self.assertEqual(requests, ["list", "tokens"])
                with page.expect_response(lambda r: "x-list-revision" in r.request.headers) as poll:
                    page.clock.fast_forward(14000)
                self.assertEqual(poll.value.status, 204)
                self.assertEqual(requests, ["list", "tokens", "list"])
                self.assertEqual(len(self.probes), before + 1)

    def test_desktop_app_recovers_even_without_any_wake_event(self):
        self.open_desktop_app()
        for count, reason in enumerate(("blur", "offline", "visibilitychange"), 1):
            with self.subTest(reason=reason):
                self.set_paused(reason, True)
                self.resume(reason)
                self.page.clock.fast_forward(61000)
                self.assertEqual(len(self.probes), count - 1)
                self.set_paused(reason, False)
                self.probe(after_ms=16000)
                self.page.clock.fast_forward(16000)
                self.assertEqual(len(self.probes), count)

    def test_frozen_window_recovers_without_resume_but_departed_page_stays_stopped(self):
        self.open_desktop_app()
        self.set_paused("visibilitychange", True)
        self.resume()
        self.resume("freeze")
        self.page.clock.fast_forward(61000)
        self.assertFalse(self.probes)
        # 浏览器解冻后只恢复计时器，没有发出 resume、focus 或 visibilitychange。
        self.set_paused("visibilitychange", False)
        self.probe(after_ms=16000)
        self.assertEqual(len(self.probes), 1)
        self.resume("pagehide")
        self.resume("freeze")
        self.resume("focus")
        self.page.clock.fast_forward(self.period_ms + 1000)
        self.assertEqual(len(self.probes), 1)
        self.probe("pageshow")

    def test_focus_lost_during_probe_rearms_local_check_without_a_blur_event(self):
        self.open_desktop_app()
        page = self.page

        def lose_focus(route):
            if self.is_probe(route.request):
                self.set_paused("blur", True)
            route.continue_()

        page.route("**/sw.js", lose_focus)
        self.probe("focus")
        page.unroute("**/sw.js")
        page.clock.fast_forward(61000)
        self.assertEqual(len(self.probes), 1)
        self.set_paused("blur", False)
        self.probe(after_ms=16000)
        self.assertEqual(len(self.probes), 2)

    def test_missed_wake_checks_idle_lock_before_restarting_version_and_list(self):
        page = self.page
        self.desktop_mode()
        user = self.user_model.objects.create_user(username="pwa_idle", password="SampleTest123!")
        WorkspacePrivacy.objects.update_or_create(user=user, defaults={"idle_minutes": 1})
        self._login_via_form(page, user.username, "SampleTest123!")
        page.wait_for_load_state()
        self.set_paused("visibilitychange", True)
        self.resume()
        page.clock.fast_forward(61000)
        self.assertTrue(page.evaluate("document.body.hidden"))
        # 浏览器时钟向前走，测试服务器上的会话仍有效。暂扣核验响应，观察请求顺序。
        pending = []
        lists = []
        page.route("**" + reverse("accounts:touch"), lambda route: pending.append(route))
        page.on("request", lambda request: lists.append(request) if "x-list-revision" in request.headers else None)
        self.set_paused("visibilitychange", False)
        with page.expect_request("**" + reverse("accounts:touch")):
            page.clock.fast_forward(16000)
        page.wait_for_timeout(100)
        self.assertEqual(len(pending), 1)
        self.assertFalse(self.probes or lists)
        self.assertTrue(page.evaluate("document.body.hidden"))
        with page.expect_response(lambda r: self.is_probe(r.request)), page.expect_response(
            lambda r: "x-list-revision" in r.request.headers
        ):
            pending[0].continue_()
        self.assertFalse(page.evaluate("document.body.hidden"))
        self.assertEqual(len(self.probes), 1)
        self.assertEqual(len(lists), 1)

    def test_desktop_wake_retries_a_temporary_network_failure_only_once(self):
        self.open_desktop_app()
        self.page.route("**/sw.js", lambda route: route.fulfill(status=503) if self.is_probe(route.request)
                        else route.continue_())
        self.assertEqual(self.probe("focus").status, 503)
        self.assertEqual(self.probe(after_ms=31000).status, 503)
        self.page.clock.fast_forward(120000)
        self.assertEqual(len(self.probes), 2)
        self.page.unroute("**/sw.js")
        self.assertEqual(self.probe("focus").status, 200)

    def test_desktop_wake_waits_for_session_verification(self):
        self.open_desktop_app()
        self.page.evaluate("document.body.hidden = true")
        self.resume()
        self.page.clock.fast_forward(16000)
        self.assertFalse(self.probes)
        self.page.evaluate("document.body.hidden = false")
        self.probe("sessionverified")
        self.resume("sessionverified")
        self.assertEqual(len(self.probes), 1)

    def test_desktop_rapid_return_rechecks_after_the_remaining_throttle(self):
        self.open_desktop_app()
        self.probe()
        # 失焦会取消周期定时器。20 秒后切回前台，应只等待剩余的 40 秒。
        self.set_paused("blur", True)
        self.resume("blur")
        self.page.clock.fast_forward(20000)
        self.set_paused("blur", False)
        self.resume("focus")
        self.resume()
        self.page.clock.fast_forward(30000)
        self.assertEqual(len(self.probes), 1)
        self.probe(after_ms=11000)
        self.page.clock.fast_forward(61000)
        self.assertEqual(len(self.probes), 2)

    def test_desktop_worker_change_preserves_a_busy_page(self):
        self.open_desktop_app()
        page = self.page
        search = page.locator("#helpSearch")
        search.fill("批量导入")
        search.blur()
        with patch("project.pwa.version", new=lambda: self.new_version):
            # 真正安装新版 Worker，验证自动接管后即使没有页面唤醒事件也会探测。
            with page.expect_response(lambda response: self.is_probe(response.request)) as probe:
                page.evaluate("navigator.serviceWorker.ready.then(registration => registration.update())")
            self.assertEqual(probe.value.headers["x-pwa-version"], self.new_version)
            page.clock.fast_forward(4000)
            self.assertEqual(len(self.probes), 1)
            self.assertEqual(search.input_value(), "批量导入")
            self.assertNotEqual(page.locator("script[data-worker]").get_attribute("data-version"), self.new_version)

    def test_periodic_checks_repeat_and_share_the_resume_throttle(self):
        page = self.page
        self.installed()
        self.open_home()
        page.evaluate("window.initialDocument = true")
        self.context.add_cookies([{"name": "test_cookie", "value": "present", "url": self.live_server_url}])
        for count in (1, 2):
            page.clock.fast_forward(self.period_ms - 10000)
            self.assertEqual(len(self.probes), count - 1)
            response = self.probe(after_ms=11000)
            self.assertEqual(response.status, 200)
            self.assertNotIn("cookie", response.request.all_headers())
            self.assertNotIn("referer", response.request.all_headers())
            self.resume("pageshow")
            self.resume("online")
            self.assertEqual(len(self.probes), count)
        page.clock.fast_forward(4000)
        self.assertTrue(page.evaluate("window.initialDocument"))

    def test_periodic_checks_pause_until_visible_online_and_focused(self):
        page = self.page
        self.installed()
        page.goto("/help/")
        page.evaluate("Object.defineProperty(document, 'hidden', {configurable: true, value: true})")
        self.resume()
        page.clock.fast_forward(2 * self.period_ms)
        self.assertFalse(self.probes)
        page.evaluate("delete document.hidden")
        self.probe()
        transitions = (("offline", "online"), ("blur", "focus"), ("pagehide", "pageshow"))
        for count, (pause, wake) in enumerate(transitions, 1):
            with self.subTest(pause=pause):
                self.set_paused(pause, True)
                self.resume(pause)
                page.clock.fast_forward(2 * self.period_ms)
                self.assertEqual(len(self.probes), count)
                self.set_paused(pause, False)
                self.probe(wake)
        self.probe(after_ms=self.period_ms + 1000)
        self.assertEqual(len(self.probes), len(transitions) + 2)

    def test_periodic_update_waits_for_search_to_clear_and_rechecks_before_reload(self):
        page = self.page
        self.installed()
        page.goto("/help/")
        search = page.locator("#helpSearch")
        search.fill("批量导入")
        search.blur()
        with patch("project.pwa.version", new=lambda: self.new_version):
            self.probe(after_ms=self.period_ms)
            page.clock.fast_forward(4000)
            # 仍在使用搜索时不反复探测，也不丢失已失焦的输入。
            page.clock.fast_forward(61000)
            self.assertEqual(search.input_value(), "批量导入")
            self.assertEqual(len(self.probes), 1)
            search.fill("")
            search.blur()
            self.probe(after_ms=32000)
            with page.expect_navigation(wait_until="load"):
                page.clock.fast_forward(4000)
            self.assertEqual(page.locator("script[data-worker]").get_attribute("data-version"), self.new_version)
            self.assertEqual(len(self.probes), 2)

    def test_periodic_checks_recover_from_an_invalid_version(self):
        self.installed()
        self.open_home()
        page = self.page
        page.evaluate("window.initialDocument = true")
        with patch("project.pwa.version", new=lambda: "invalid"):
            self.probe(after_ms=self.period_ms)
            page.clock.fast_forward(4000)
            self.assertTrue(page.evaluate("window.initialDocument"))
        self.probe(after_ms=self.period_ms)
        self.assertEqual(len(self.probes), 2)
        self.assertTrue(page.evaluate("window.initialDocument"))

    def test_focus_online_and_bfcache_are_deduplicated_and_hidden_pages_wait(self):
        page = self.page
        self.installed()
        page.goto("/help/")
        page.evaluate("Object.defineProperty(document, 'hidden', {configurable: true, value: true})")
        self.resume()
        self.resume("online")
        page.evaluate("delete document.hidden")
        self.resume("blur")
        self.probe("focus")
        self.resume()
        self.resume("pageshow")
        self.assertEqual(len(self.probes), 1)
        self.resume("offline")
        self.probe("online")
        page.clock.fast_forward(61000)
        self.probe("pageshow")
        self.assertEqual(len(self.probes), 3)

    def test_unavailable_release_and_denied_storage_keep_the_original_page(self):
        self.installed()
        page = self.page
        self.open_home()
        page.evaluate("window.initialDocument = true")
        with patch("project.pwa.version", new=lambda: "invalid"):
            self.probe()
            self.resume("pageshow")
            self.assertEqual(len(self.probes), 1)
            page.clock.fast_forward(4000)
            self.assertTrue(page.evaluate("window.initialDocument"))
        page.evaluate("""Object.defineProperty(window, 'sessionStorage', {
            get() {throw new DOMException('unavailable', 'SecurityError');}
        })""")
        with patch("project.pwa.version", new=lambda: self.new_version):
            self.probe()
            page.clock.fast_forward(4000)
            self.assertTrue(page.evaluate("window.initialDocument"))

    def test_help_preserves_search_terms_and_an_expanded_article(self):
        self.installed()
        page = self.page
        page.goto("/help/")
        with patch("project.pwa.version", new=lambda: self.new_version):
            page.fill("#helpSearch", "批量")
            page.locator("#helpSearch").blur()
            self.probe()
            page.clock.fast_forward(4000)
            self.assertEqual(page.input_value("#helpSearch"), "批量")
            page.fill("#helpSearch", "")
            page.locator("#helpSearch").blur()
            article = page.locator(".help-section").nth(1).locator("details").first
            article.evaluate("el => el.open = true")
            self.probe()
            page.clock.fast_forward(4000)
            self.assertTrue(article.evaluate("el => el.open"))

    def test_activity_or_leaving_again_cancels_the_scheduled_refresh(self):
        page = self.page
        self.installed()
        page.goto("/")
        page.evaluate("window.initialDocument = true")
        with patch("project.pwa.version", new=lambda: self.new_version):
            wake = "visibilitychange"
            for action in ("wheel", "keydown", "pointerdown", "submit", "pagehide", "offline"):
                with self.subTest(action=action):
                    self.probe(wake)
                    # 已离开的文档要先经 pageshow 从历史缓存恢复，才能进入下一轮。
                    wake = "pageshow" if action == "pagehide" else "visibilitychange"
                    page.evaluate("""name => {
                        const target = ['offline', 'pagehide'].includes(name) ? window : document;
                        target.dispatchEvent(new Event(name));
                    }""", action)
                    page.clock.fast_forward(4000)
                    self.assertTrue(page.evaluate("window.initialDocument"))

    def test_login_and_temporary_code_inputs_survive_a_deployment(self):
        self.installed()
        page = self.page
        for path, field in (("/login/", "#loginUsername"), ("/otp/", "#secret-input")):
            with self.subTest(path=path):
                page.goto(path)
                page.fill(field, "TESTDEMO")
                page.locator(field).blur()
                with patch("project.pwa.version", new=lambda: self.new_version):
                    self.probe("online")
                    page.clock.fast_forward(3500)
                    self.assertEqual(page.input_value(field), "TESTDEMO")

    def test_bulk_selection_and_open_dialog_survive_then_idle_list_updates(self):
        page = self.page
        self.installed()
        user = self.user_model.objects.create_user(username="pwa_update", password="SampleTest123!")
        TOTPEntry.objects.create(user=user, name="Sample", secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"))
        self._login_via_form(page, user.username, "SampleTest123!")
        page.goto(reverse("totp:list"))
        page.wait_for_selector(".copy-btn:enabled")
        page.locator("#bulkStart").evaluate("button => button.click()")
        page.check("#bulkPage")
        page.locator("#bulkPage").blur()
        with patch("project.pwa.version", new=lambda: self.new_version):
            self.background()
            self.probe()
            page.clock.fast_forward(4000)
            self.assertTrue(page.is_checked("#bulkPage"))
            page.click("#bulkExit")
            page.click("#openViews")
            page.fill("#viewName", "未保存的筛选")
            page.locator("#viewName").blur()
            self.background()
            self.probe()
            page.clock.fast_forward(4000)
            self.assertEqual(page.input_value("#viewName"), "未保存的筛选")
            page.click("#viewsModal [data-bs-dismiss=modal]")
            page.wait_for_selector("#viewsModal", state="hidden")
            # 等关闭弹窗导致的滚动和焦点恢复结束，再模拟下一次回到前台。
            page.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
            # 模拟慢网，列表的同步晚于两秒静默期。完成同步后应能继续更新。
            self.background()
            pending = []
            page.route("**/api/tokens/**", lambda route: pending.append(route), times=1)
            self.probe()
            page.wait_for_selector('#manualRefreshBtn[aria-busy="true"]')
            page.clock.fast_forward(2200)
            self.assertNotEqual(page.locator("script[data-worker]").get_attribute("data-version"), self.new_version)
            with page.expect_navigation(wait_until="domcontentloaded"):
                pending[0].continue_()
            self.assertEqual(page.locator(".entry-name").inner_text(), "Sample")
            self.assertEqual(page.locator("script[data-worker]").get_attribute("data-version"), self.new_version)

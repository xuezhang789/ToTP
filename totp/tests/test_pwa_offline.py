from contextlib import contextmanager
from unittest.mock import patch

from django.test import override_settings
from django.urls import reverse

from totp.models import Team, TeamAsset, TeamMembership, TOTPEntry
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase, PlaywrightError
from totp.utils import encrypt_str


@override_settings(CSP_ENABLED=True, CSP_REPORT_ONLY=False)
class OfflineNavigationTests(BrowserLiveServerTestCase):
    @contextmanager
    def offline(self):
        # 部分 Chromium 版本仍允许已启动的 Worker 访问本机。让测试服务器断开连接，
        # 使 fetch 真正失败，而不是直接模拟 Worker 的响应。
        def disconnect(handler):
            handler.close_connection = True
            return False

        self.context.set_offline(True)
        try:
            with patch.object(self.server_thread.httpd.RequestHandlerClass, "parse_request", disconnect):
                yield
        finally:
            self.context.set_offline(False)

    def open_home(self):
        self.page.goto(reverse("dashboard"))
        # 首次访问就应接管当前标签页，无须刷新或关闭其他页面。
        # 严格 CSP 下轮询字符串表达式可能触发 unsafe-eval，直接等待控制权变更。
        self.page.evaluate("""() => new Promise((resolve, reject) => {
            const worker = navigator.serviceWorker;
            if (worker.controller) return resolve();
            const timer = setTimeout(() => reject(new Error('Worker did not claim this page')), 10000);
            worker.addEventListener('controllerchange', () => {
                clearTimeout(timer);
                resolve();
            }, {once: true});
        })""")
        self.assertEqual(
            self.page.evaluate("navigator.serviceWorker.controller.scriptURL"),
            self._absolute_url(reverse("pwa_worker")),
        )

    def test_guest_redirect_and_offline_launch(self):
        page = self.page
        page.set_viewport_size({"width": 320, "height": 640})
        page.emulate_media(color_scheme="dark")
        self.open_home()
        codes = reverse("totp:list")
        page.goto(codes)
        self.assertEqual(page.url, self._absolute_url(reverse("accounts:login") + "?next=" + codes))
        self.assertTrue(page.is_visible("#loginUsername"))

        with self.offline():
            response = page.goto(reverse("dashboard"))
            self.assertTrue(response.from_service_worker)
            self.assertEqual(response.status, 503)
            self.assertIn("暂时无法连接", page.title())
            self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
            self.assertEqual(
                page.get_by_role("link", name="返回首页", exact=True).get_attribute("href"),
                reverse("dashboard"),
            )

    def test_team_navigation_and_retry_preserve_the_original_destination(self):
        user = self.user_model.objects.create_user(username="pwa_owner", password="StrongPass123!")
        team = Team.objects.create(owner=user, name="PrivateTeam")
        TeamMembership.objects.create(team=team, user=user, role=TeamMembership.Role.OWNER)
        asset = TeamAsset.objects.create(team=team, name="PrivateAsset")
        page = self.page
        self.open_home()
        self._login_via_form(page, user.username, "StrongPass123!")
        detail = reverse("totp:team_asset_detail", args=[team.pk, asset.pk], query={"q": "private-search"})
        with self.offline():
            for path in (
                reverse("totp:team_home", args=[123]),
                reverse("totp:team_policy", args=[123]),
                reverse("totp:member_access", args=[123, 77]),
                reverse("totp:team_groups", args=[123]),
                reverse("totp:team_requests", args=[123]),
                reverse("totp:saved_views"),
                reverse("totp:team_assets", args=[123]),
                reverse("totp:team_audit", args=[123]),
                reverse("totp:one_time_team_audit", args=[123]),
                detail,
            ):
                with self.subTest(path=path):
                    response = page.goto(path)
                    self.assertTrue(response.from_service_worker)
                    self.assertEqual(response.status, 503)
                    self.assertEqual(page.inner_text("h1"), "暂时无法连接")
            for text in (team.name, asset.name, "private-search"):
                self.assertNotIn(text, page.content())

        page.get_by_role("link", name="重新连接").click()
        self.assertEqual(page.url, self._absolute_url(detail))
        self.assertIn(asset.name, page.inner_text("main"))

    def test_team_fragments_exports_and_actions_bypass_worker(self):
        self.open_home()
        with self.offline():
            for name in (
                "team_actions_panel", "team_asset_options", "team_audit_export",
                "one_time_team_audit_export", "team_rename",
            ):
                path = reverse("totp:" + name, args=[123])
                # 浏览器应保留网络错误，不应收到 Worker 的 503 页面。
                with self.subTest(name=name), self.assertRaisesRegex(PlaywrightError, "net::ERR_"):
                    self.page.goto(path)

    def test_offline_list_has_no_private_content_and_retry_reloads_from_network(self):
        user = self.user_model.objects.create_user(username="pwa_demo", password="StrongPass123!")
        entry = TOTPEntry.objects.create(
            user=user, name="PrivateEntry", secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP")
        )
        page = self.page
        self.open_home()
        self._login_via_form(page, user.username, "StrongPass123!")
        codes = reverse("totp:list")
        tokens = reverse("totp:api_tokens")
        # 服务器返回的页面错误不能被替换成断网提示。
        missing = page.goto(codes + "?space=team:invalid")
        self.assertEqual(missing.status, 404)
        response = page.goto(codes)
        self.assertIn("no-store", response.headers["cache-control"])
        self.assertEqual(page.locator(".entry-name").inner_text(), entry.name)
        self.assertEqual(
            page.evaluate("url => fetch(url).then(r => r.json()).then(data => data.items.length)", tokens),
            1,
        )
        with self.offline():
            # 接口和列表局部请求必须保留网络错误，不能收到导航用的 HTML。
            for url in (tokens, codes):
                with self.subTest(url=url):
                    self.assertTrue(page.evaluate("url => fetch(url).then(() => false, () => true)", url))
            offline = page.goto(codes)
            self.assertEqual(offline.status, 503)
            self.assertIn("no-store", offline.headers["cache-control"])
            self.assertEqual(page.inner_text("h1"), "暂时无法连接")
            self.assertNotIn(user.username, page.content())
            self.assertNotIn(entry.name, page.content())
            self.assertEqual(page.evaluate("caches.keys()"), [])

        page.get_by_role("link", name="重新连接").click()
        self.assertEqual(page.locator(".entry-name").inner_text(), entry.name)
        self.assertEqual(page.url, self._absolute_url(codes))

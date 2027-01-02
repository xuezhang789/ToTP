from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse

from totp.models import Team, TeamMembership, TOTPEntry
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase
from totp.utils import encrypt_str


class TransitionProtocolTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("list-update")
        self.client.force_login(self.user)
        self.url = reverse("totp:list")

    def previous_headers(self, page):
        return {
            "HTTP_X_REQUESTED_WITH": "entry-search",
            "HTTP_X_LIST_VIEWER": str(self.user.pk),
            "HTTP_X_LIST_PAGE": page.context["pagination_key"],
            "HTTP_X_LIST_ROWS": ",".join(row.row_revision for row in page.context["entries"]),
            "HTTP_X_LIST_REVISION": page.context["list_revision"].removeprefix("2."),
        }

    def test_transition_is_sent_once_and_keeps_rows_and_permissions(self):
        team = Team.objects.create(owner=self.user, name="TestTeam")
        TeamMembership.objects.create(user=self.user, team=team, role=TeamMembership.Role.OWNER)
        for space, owner_team in [("personal", None), (f"team:{team.pk}", team)]:
            with self.subTest(space=space):
                TOTPEntry.objects.create(user=self.user, name="Demo", team=owner_team)
                params = {"space": space}
                page = self.client.get(self.url, params)
                self.assertNotContains(page, "data-list-transition")
                headers = self.previous_headers(page)
                first = self.client.get(self.url, params, **headers)
                self.assertContains(first, "data-list-transition", count=1)
                self.assertContains(first, 'referrerpolicy="no-referrer"')
                self.assertContains(first, 'data-keep="' + headers["HTTP_X_LIST_ROWS"] + '"')
                self.assertEqual(first.context["list_options"], page.context["list_options"])
                self.assertEqual(first.context["list_revision"], page.context["list_revision"])
                headers["HTTP_X_LIST_REVISION"] = first.context["list_revision"]
                self.assertEqual(self.client.get(self.url, params, **headers).status_code, 204)
                TOTPEntry.objects.create(user=self.user, name="Second", team=owner_team)
                changed = self.client.get(self.url, params, **headers)
                self.assertContains(changed, "data-list-transition", count=1)
                self.assertContains(changed, "Second")
                headers["HTTP_X_LIST_CLIENT"] = "2"
                self.assertNotContains(self.client.get(self.url, params, **headers), "data-list-transition")
                headers["HTTP_X_LIST_REVISION"] = changed.context["list_revision"]
                self.assertEqual(self.client.get(self.url, params, **headers).status_code, 204)

        headers = self.previous_headers(page)
        headers["HTTP_X_LIST_VIEWER"] = "other"
        self.assertEqual(self.client.get(self.url, params, **headers).status_code, 403)
        TeamMembership.objects.filter(team=team).delete()
        self.assertEqual(self.client.get(self.url, params, **self.previous_headers(page)).status_code, 404)

    def test_empty_list_defers_until_normal_sync(self):
        headers = self.previous_headers(self.client.get(self.url))
        old = headers.pop("HTTP_X_LIST_REVISION")
        search = self.client.get(self.url, **headers)
        self.assertNotContains(search, "data-list-transition")
        self.assertEqual(search.context["list_revision"], old)
        headers["HTTP_X_LIST_REVISION"] = old
        headers.pop("HTTP_X_LIST_ROWS")
        self.assertEqual(self.client.get(self.url, **headers).status_code, 204)
        reply = self.client.get(self.url, HTTP_X_LIST_ROWS="", **headers)
        self.assertContains(reply, "data-list-transition", count=1)
        self.assertContains(reply, "<tr ", count=1)
        self.assertNotContains(reply, 'data-id=')


@override_settings(CSP_ENABLED=True, CSP_REPORT_ONLY=False)
class TransitionBrowserTests(BrowserLiveServerTestCase):
    def open_old_list(self, installed=True):
        page = self.page
        page.clock.install()
        if installed:
            page.add_init_script("Object.defineProperty(navigator, 'standalone', {value: true})")
        user = self.user_model.objects.create_user(username="pwa_old", password="SampleTest123!")
        TOTPEntry.objects.create(user=user, name="Demo", secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"))
        self._login_via_form(page, user.username, "SampleTest123!")
        # 还原首次文档的旧版能力。旧窗口没有版本检查器，列表仅发送原有的行及整页摘要。
        page.route("**/static/js/pwa.js", lambda route: route.fulfill(
            content_type="application/javascript",
            body="""const marker = document.currentScript;
                for (const key of ['periodic', 'version', 'autoRefresh']) delete marker.dataset[key];
                const rows = document.getElementById('tbody');
                rows.dataset.revision = rows.dataset.revision.split('.').pop();""",
        ), times=1)
        page.goto("/codes/?space=personal#items")
        page.wait_for_selector(".copy-btn:enabled")
        self.assertIsNone(page.locator("script[data-worker]").get_attribute("data-version"))
        self.probes = []
        page.on("request", lambda r: self.probes.append(r) if r.method == "HEAD" and r.url.endswith("/sw.js") else None)

        def legacy_sync(route):
            headers = route.request.headers
            headers.pop("x-list-client", None)
            route.continue_(headers=headers)

        page.route("**/codes/?space=personal", legacy_sync, times=1)
        page.evaluate("window.oldDocument = true")

    def sync(self):
        with self.page.expect_response(lambda r: "x-list-revision" in r.request.headers) as reply:
            self.page.clock.fast_forward(15500)
        self.assertEqual(reply.value.status, 200)
        self.page.wait_for_selector("iframe[data-list-transition]", state="attached")

    def test_old_app_keeps_selection_then_updates_once(self):
        self.open_old_list()
        page = self.page
        original = page.url
        page.click("#bulkStart")
        page.check("#bulkPage")
        page.locator("#bulkPage").blur()
        with page.expect_response(lambda r: r.request.method == "HEAD" and r.url.endswith("/sw.js")) as probe:
            self.sync()
        self.assertNotIn("cookie", probe.value.request.all_headers())
        self.assertNotIn("referer", probe.value.request.all_headers())
        page.wait_for_timeout(100)
        page.clock.fast_forward(6000)
        self.assertTrue(page.is_checked("#bulkPage"))
        page.click("#bulkExit")
        # 等退出批量后的焦点滚动结束，再模拟用户恢复联网。
        page.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
        page.clock.fast_forward(11000)
        page.wait_for_selector('#refreshStatus[data-state="ok"]')
        with page.expect_response(lambda r: r.request.method == "HEAD" and r.url.endswith("/sw.js")):
            page.evaluate("window.dispatchEvent(new Event('online'))")
        page.wait_for_timeout(100)
        with page.expect_navigation(wait_until="load"):
            page.clock.run_for(5500)
        self.assertEqual(page.url, original)
        self.assertIsNotNone(page.locator("script[data-periodic]").get_attribute("data-version"))
        self.assertFalse(page.locator("iframe[data-list-transition]").count())
        self.assertEqual(page.locator(".entry-name").inner_text(), "Demo")
        with page.expect_response(lambda r: "x-list-revision" in r.request.headers) as sync:
            page.clock.fast_forward(16000)
        self.assertEqual(sync.value.status, 204)
        self.assertEqual(len(self.probes), 2)

    def test_old_browser_tab_stays_on_the_original_document(self):
        self.open_old_list(installed=False)
        self.sync()
        self.page.wait_for_timeout(150)
        self.page.clock.fast_forward(6000)
        self.assertTrue(self.page.evaluate("window.oldDocument"))
        self.assertFalse(self.probes)
        self.assertEqual(self.page.locator("#tbody tr[data-id]").count(), 1)

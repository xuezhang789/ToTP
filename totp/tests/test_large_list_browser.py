"""大列表翻页和跨页搜索只更新发生变化的内容。"""

from urllib.parse import parse_qs, urlsplit

from django.urls import reverse

from totp.models import Team, TeamAsset, TeamMembership, TOTPEntry
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase
from totp.utils import encrypt_str


class LargeListBrowserTests(BrowserLiveServerTestCase):
    def setUp(self):
        super().setUp()
        self.owner = self.user_model.objects.create_user(username="large_list", password="StrongPass123!")
        self.secret = encrypt_str("JBSWY3DPEHPK3PXP")
        self.page.route("**/api/tokens/**", self._codes)
        self._login_via_form(self.page, self.owner.username, "StrongPass123!")

    def _codes(self, route):
        ids = parse_qs(urlsplit(route.request.url).query)["ids"][0].split(",")
        route.fulfill(json={
            "remaining_ms": 29000, "items": [{"id": int(key), "code": "123456"} for key in ids],
        })

    def _open(self, query):
        self.page.goto(self._absolute_url(reverse("totp:list")) + "?" + query)
        self.page.wait_for_function("document.querySelectorAll('.copy-btn:enabled').length === 10")

    def _search(self, text):
        with self.page.expect_response(lambda r: r.request.headers.get("x-requested-with") == "entry-search"):
            self.page.fill("#q", text)
        self.page.wait_for_selector(".token-panel[aria-busy]", state="detached")

    def _mail_entries(self, count):
        TOTPEntry.objects.bulk_create([
            TOTPEntry(user=self.owner, name=f"Mail {n:02}", secret_encrypted=self.secret)
            for n in range(count)
        ])

    def _stall_next_request(self, kind):
        self.page.evaluate("""kind => {
            const fetch = window.fetch;
            window.fetch = (url, options) => {
                if (options?.headers?.['X-Requested-With'] !== kind) return fetch(url, options);
                window.fetch = fetch;
                window.slowSignal = options.signal;
                return new Promise((resolve, reject) => {
                    options.signal.addEventListener('abort', () => reject(options.signal.reason));
                });
            };
        }""", kind)

    def test_same_page_requested_once_and_focus_moves_to_results(self):
        self._mail_entries(100)
        self._open("space=personal")
        page = self.page
        page.evaluate("""() => {
            const fetch = window.fetch;
            window.pages = 0;
            window.fetch = (url, options) => {
                if (options?.headers?.['X-Requested-With'] === 'entry-search') window.pages++;
                return fetch(url, options);
            };
            const next = document.querySelector('#entryListPagination a[aria-label="下一页"]');
            next.focus();
            next.click();
            next.click();
        }""")
        page.wait_for_selector('#tbody[data-page="2/10"] .copy-btn:enabled')
        self.assertEqual(page.evaluate("window.pages"), 1)
        self.assertTrue(page.locator(".token-heading h2:focus").is_visible())

    def test_team_asset_change_confirms_permissions_and_persists(self):
        team = Team.objects.create(owner=self.owner, name="North")
        TeamMembership.objects.create(user=self.owner, team=team, role=TeamMembership.Role.OWNER)
        asset = TeamAsset.objects.create(team=team, name="Finance", access=TeamAsset.Access.MANAGERS)
        entry = TOTPEntry.objects.create(user=self.owner, team=team, name="Mail", secret_encrypted=self.secret)
        page = self.page
        page.goto(self._absolute_url(reverse("totp:list")) + f"?space=team:{team.pk}")
        page.click(".token-toggle")
        page.select_option(".asset-select", str(asset.pk))
        page.click("#appConfirmCancelBtn", timeout=3000)
        page.wait_for_selector(".asset-select:enabled:focus")
        self.assertEqual(page.input_value(".asset-select"), "")
        entry.refresh_from_db()
        self.assertIsNone(entry.asset_id)

        page.select_option(".asset-select", str(asset.pk))
        page.click("#appConfirmOkBtn")
        page.wait_for_selector(f'.asset-select[data-current="{asset.pk}"]:enabled')
        self.assertEqual(page.inner_text(".token-category"), asset.name)
        entry.refresh_from_db()
        self.assertEqual(entry.asset_id, asset.pk)

        # 反向调整同样要确认，并沿用上次保存返回的版本。
        page.select_option(".asset-select", "")
        page.click("#appConfirmOkBtn")
        page.wait_for_selector('.asset-select[data-current=""]:enabled')
        entry.refresh_from_db()
        self.assertIsNone(entry.asset_id)

    def test_typing_updates_links_without_serializing_filters_on_each_keystroke(self):
        self._mail_entries(20)
        self._open("space=personal&sort=name&page=2")
        result = self.page.evaluate("""() => {
            const form = document.querySelector('#searchForm');
            const input = form.elements.q;
            let serializations = 0;
            form.addEventListener('formdata', () => serializations++);
            for (const text of ['M', 'Mail', 'Mail + 团队']) {
                input.value = text;
                input.dispatchEvent(new InputEvent('input', {isComposing: true}));
            }
            const params = link => Object.fromEntries(new URL(link.href).searchParams);
            return [serializations, params(document.querySelector('#favoritesFilter')),
                    params(form.querySelector('.space-picker a[href]'))];
        }""")
        self.assertEqual(result[0], 0)
        self.assertEqual(result[1], {"space": "personal", "sort": "name", "favorites": "1", "q": "Mail + 团队"})
        self.assertEqual(result[2]["q"], "Mail + 团队")

    def test_delete_returns_focus_to_next_account_then_heading(self):
        self._mail_entries(2)
        page = self.page
        page.goto(self._absolute_url(reverse("totp:list")) + "?space=personal")
        for target in (".token-toggle:focus", ".token-heading h2:focus"):
            page.locator(".token-toggle").first.click()
            page.locator("[data-delete-entry]").first.click()
            page.fill("#deletePassword", "StrongPass123!")
            page.click("#deleteSubmit")
            page.wait_for_selector(target)
            page.wait_for_selector(".token-panel[aria-busy]", state="detached")
            self.assertTrue(page.is_visible(target))
        page.wait_for_selector("tr.no-data")

    def test_top_controls_keep_focus_until_the_page_disappears(self):
        self._mail_entries(31)
        self._open("space=personal&sort=name")
        page = self.page
        forward = page.locator('.entry-pager [data-shift-page="1"]')
        self.assertTrue(page.locator('.entry-pager [data-shift-page="-1"]').is_disabled())
        forward.press("Enter")
        page.wait_for_selector('#tbody[data-page="2/4"] .copy-btn:enabled')
        self.assertTrue(forward.evaluate("button => document.activeElement === button"))
        self.assertEqual(page.input_value("#entryPageTop"), "2")
        self.assertEqual(page.input_value("#entryPage"), "2")

        # 服务端有新内容时，后台同步不打断选择。手动切换到末页后禁用下一页。
        page.focus("#entryPageTop")
        TOTPEntry.objects.filter(user=self.owner, name="Mail 11").update(name="Mail 11 updated")
        page.evaluate("document.querySelector('#manualRefreshBtn').click()")
        page.wait_for_selector('.entry-name:has-text("updated")')
        self.assertTrue(page.locator("#entryPageTop:focus").is_visible())
        page.select_option("#entryPageTop", "4")
        page.wait_for_selector('#tbody[data-page="4/4"] .copy-btn:enabled')
        self.assertTrue(forward.is_disabled())
        self.assertEqual(page.input_value("#entryPage"), "4")
        page.focus("#entryPageTop")
        TOTPEntry.objects.filter(user=self.owner, name__gt="Mail 09").delete()
        page.evaluate("document.querySelector('#manualRefreshBtn').click()")
        page.wait_for_selector('#tbody[data-page="1/1"] .copy-btn:enabled')
        self.assertTrue(page.locator(".entry-pager").is_hidden())
        self.assertTrue(page.locator(".token-heading h2:focus").is_visible())

    def test_slow_request_no_longer_needed_does_not_block_new_rows(self):
        # 搜索条件连续改变时，每次都保留五行，另外五行完全不同。
        tags = ["old east west", "old", "east", "west"]
        TOTPEntry.objects.bulk_create([
            TOTPEntry(user=self.owner, name=f"Mail {n}", tags=tags[n // 5], secret_encrypted=self.secret)
            for n in range(20)
        ])
        self._open("space=personal&q=old")
        page = self.page
        self._stall_next_request("fetch")
        self._search("east")
        self.assertEqual(page.locator(".copy-btn:enabled").count(), 5)
        self._search("west")
        self.assertTrue(page.evaluate("window.slowSignal.aborted"))
        page.wait_for_function("document.querySelectorAll('.copy-btn:enabled').length === 10")

    def test_interrupted_back_restores_query_with_the_page(self):
        self._mail_entries(30)
        self._open("space=personal&q=Mail&page=2")
        page = self.page
        page.select_option("#entryPageTop", "3")
        page.wait_for_selector('#tbody[data-page="3/3"] .copy-btn:enabled')
        self._search("Mail 1")
        self._stall_next_request("entry-search")
        page.go_back()
        page.wait_for_function("!!window.slowSignal")
        page.evaluate("""() => {
            Object.defineProperty(document, 'hidden', {configurable: true, value: true});
            document.dispatchEvent(new Event('visibilitychange'));
            delete document.hidden;
            document.dispatchEvent(new Event('visibilitychange'));
        }""")
        page.wait_for_selector('#tbody[data-page="2/3"] .copy-btn:enabled')
        self.assertEqual(page.input_value("#q"), "Mail")
        self.assertEqual(page.input_value("#entryPageTop"), "2")
        download = page.get_attribute("#exportPlainBtn", "href")
        self.assertIn("page=2", parse_qs(urlsplit(download).query)["return"][0])

    def test_failed_search_after_resume_offers_retry_for_paused_codes(self):
        self._mail_entries(10)
        self._open("space=personal")
        page = self.page
        page.evaluate("""() => {
            const fetch = window.fetch;
            window.fetch = (url, options) => {
                if (options?.headers?.['X-Requested-With'] !== 'entry-search') return fetch(url, options);
                window.fetch = fetch;
                return Promise.resolve(new Response('', {status: 503}));
            };
            const q = document.querySelector('#q');
            q.value = 'Mail 00';
            q.dispatchEvent(new Event('input'));
            Object.defineProperty(document, 'hidden', {configurable: true, value: true});
            document.dispatchEvent(new Event('visibilitychange'));
            delete document.hidden;
            document.dispatchEvent(new Event('visibilitychange'));
        }""")
        page.wait_for_selector('#refreshStatus[data-state="error"]:enabled')
        self.assertEqual(page.locator(".copy-btn:enabled").count(), 0)
        page.click("#refreshStatus")
        page.wait_for_selector(".copy-btn:enabled")
        self.assertEqual(page.locator(".entry-name").all_text_contents(), ["Mail 00"])

    def test_all_teams_reuses_rows_and_matching_source_links(self):
        teams = Team.objects.bulk_create([Team(owner=self.owner, name=f"North {n}") for n in range(10)])
        TeamMembership.objects.bulk_create([
            TeamMembership(user=self.owner, team=team, role=TeamMembership.Role.OWNER) for team in teams
        ])
        TOTPEntry.objects.bulk_create([
            TOTPEntry(user=self.owner, team=team, name=f"Mail + 区域 {index:02} {n:02}",
                      secret_encrypted=self.secret)
            for index, team in enumerate(teams) for n in range(30)
        ])
        shared = TOTPEntry.objects.create(user=self.owner, name="A Mail + 区域", secret_encrypted=self.secret)
        shared.shared_teams.add(*teams[:2])
        self._open("space=teams&sort=name")
        page = self.page
        page.evaluate("""() => {
            window.oldRows = [...document.querySelectorAll('tr[data-id]')];
            window.revealChanges = 0;
            const observer = new MutationObserver(records => { window.revealChanges += records.length; });
            for (const row of oldRows) observer.observe(row.querySelector('.reveal-code'), {attributes: true});
            const fetch = window.fetch;
            window.tokenRequests = 0;
            window.fetch = (url, options) => {
                if (String(url).includes('/api/tokens/')) window.tokenRequests++;
                return fetch(url, options);
            };
        }""")
        for keyword, expected in [("Mail + 区域", "Mail + 区域"), ("North", None), ("", None)]:
            with self.subTest(keyword=keyword):
                self._search(keyword)
                self.assertTrue(page.evaluate("window.oldRows.every(row => row.isConnected)"))
                self.assertEqual(page.evaluate("window.revealChanges"), 0)
                links = page.locator("a.token-source, .token-source a")
                self.assertEqual(links.count(), 11)
                self.assertTrue(links.evaluate_all("""(links, expected) =>
                    links.every(link => new URL(link.href).searchParams.get('q') === expected)
                """, expected))
                self.assertEqual(page.evaluate("window.tokenRequests"), 0)

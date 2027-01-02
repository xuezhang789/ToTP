from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from totp.models import EntryPreference, Group, OneTimeLink, Team, TeamAudit, TOTPEntry, TOTPEntryAudit
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase
from totp.utils import encrypt_str


class BulkTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("owner", password="SampleTest123!")
        self.client.force_login(self.user)
        self.rows = TOTPEntry.objects.bulk_create([TOTPEntry(user=self.user, name=f"Dev {i}") for i in range(18)])
        self.url = reverse("totp:bulk")
        self.ids = ",".join(str(e.pk) for e in self.rows)

    def plan(self, op, value="", **kwargs):
        data = {"operation": op, "value": value, "ids": self.ids, **kwargs}
        resp = self.client.post(self.url, data)
        self.assertEqual(resp.status_code, 200, resp.content)
        return {**data, "preview": resp.json()["preview"]}

    def test_groups_services_tags_and_favorites(self):
        group = Group.objects.create(name="Dev", user=self.user)
        first = self.rows[0]
        EntryPreference.objects.create(user=self.user, entry=first, pinned=True, rank=21)
        for op, value in [("group", group.pk), ("tag_add", "测试,Mail"), ("tag_add", "mail、新"),
                          ("tag_remove", "测试"), ("service", "Gmail"), ("favorite", ""), ("unfavorite", "")]:
            data = self.plan(op, value)
            self.assertEqual(self.client.post(self.url, data).json()["count"], 18)
        first.refresh_from_db()
        self.assertEqual((first.service, first.tags, first.group), ("Gmail", "Mail、新", group))
        pref = EntryPreference.objects.get(user=self.user)
        self.assertTrue(pref.pinned)
        self.assertEqual(pref.rank, 21)
        self.assertEqual(TOTPEntryAudit.objects.filter(action="group_changed").count(), 18)

    def test_scope_filters_exclusions_and_stale_confirmation(self):
        self.url += "?q=Dev&space=personal"
        TOTPEntry.objects.create(user=self.user, name="Other")
        data = self.plan("pin", ids=self.rows[0].pk, all=1)
        self.assertEqual(self.client.post(self.url, data).json()["count"], 17)
        self.assertFalse(EntryPreference.objects.filter(entry=self.rows[0]).exists())
        data = self.plan("favorite")
        self.rows[3].save()
        self.assertEqual(self.client.post(self.url, data).status_code, 409)
        self.assertFalse(EntryPreference.objects.filter(favorite=True).exists())

    def test_refuses_foreign_rows_and_groups_invalid_request_and_action_changes(self):
        other = get_user_model().objects.create_user("outsider")
        foreign = TOTPEntry.objects.create(user=other, name="Other")
        team = Team.objects.create(owner=self.user, name="Team")
        entry = TOTPEntry.objects.create(user=self.user, name="Team", team=team)
        for pk in (foreign.pk, entry.pk, "0", "3.0", 2**63):
            self.assertEqual(self.client.post(self.url, {"operation": "pin", "ids": pk}).status_code, 400)
        other_group = Group.objects.create(name="Other", user=other)
        self.assertEqual(self.client.post(self.url, {"ids": self.ids, "operation": "group", "value": other_group.pk}).status_code, 400)
        data = self.plan("pin")
        self.assertEqual(self.client.post(self.url, {**data, "operation": "favorite"}).status_code, 409)
        self.assertEqual(self.client.post(self.url, {**data, "preview": "invalid"}).status_code, 409)

    def test_trash_requires_verification_and_revokes_sharing(self):
        team = Team.objects.create(owner=self.user, name="Team")
        first = self.rows[0]
        first.shared_teams.add(team)
        link = OneTimeLink.objects.create(entry=first, created_by=self.user, token_hash="0"*64,
                                          expires_at=timezone.now()+timezone.timedelta(minutes=30))
        data = self.plan("trash")
        self.assertEqual(self.client.post(self.url, data).status_code, 403)
        self.assertEqual(self.client.post(self.url, {**data, "password": "SampleTest123!"}).status_code, 200)
        self.assertEqual(TOTPEntry.all_objects.filter(is_deleted=True).count(), 18)
        link.refresh_from_db()
        self.assertIsNotNone(link.revoked_at)
        self.assertFalse(first.shared_teams.exists())
        self.assertTrue(TeamAudit.objects.filter(team=team, action="account_unshared").exists())

    def test_limit_and_overflow_rollback(self):
        TOTPEntry.objects.bulk_create([TOTPEntry(user=self.user, name=f"More{i}") for i in range(483)])
        self.assertEqual(self.client.post(self.url, {"operation": "pin", "all": 1}).status_code, 400)
        self.rows[-1].tags = "A"*128
        self.rows[-1].save()
        self.assertEqual(self.client.post(self.url, {"operation": "tag_add", "ids": self.ids, "value": "B"}).status_code, 400)
        self.assertFalse(TOTPEntry.objects.filter(tags="B").exists())

    def test_full_batch_keeps_other_search_results_and_bounds_query_count(self):
        from django.db import connection
        from django.test.utils import CaptureQueriesContext

        group = Group.objects.create(user=self.user, name="Work")
        TOTPEntry.objects.bulk_create([
            TOTPEntry(user=self.user, name=f"Mail {i}", service="Mail" if i < 500 else "Other", tags="home")
            for i in range(2000)
        ])
        self.url += "?space=personal&service=Mail&tag=home"
        for action, value in [("tag_add", "Work"), ("group", group.pk), ("favorite", "")]:
            with self.subTest(action=action), CaptureQueriesContext(connection) as queries:
                data = self.plan(action, value, ids="", all=1)
                self.assertEqual(self.client.post(self.url, data).json()["count"], 500)
                self.assertLess(len(queries), 40)
        self.assertEqual(EntryPreference.objects.filter(
            entry__group=group, favorite=True, entry__tags="home、Work", entry__service="Mail",
        ).count(), 500)
        self.assertEqual(TOTPEntry.objects.filter(service="Other", group=None, tags="home").count(), 1500)
        self.assertEqual(TOTPEntryAudit.objects.count(), 1000)


class BulkBrowserTests(BrowserLiveServerTestCase):
    def test_slow_preview_cannot_override_selection_and_total_tracks_search(self):
        user = self.user_model.objects.create_user("bulk_race", password="SampleTest123!")
        TOTPEntry.objects.bulk_create([
            TOTPEntry(user=user, name=f"Mail {i}", secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"))
            for i in range(13)
        ])
        page = self.page
        self._login_via_form(page, user.username, "SampleTest123!")
        page.locator('#bulkStart').evaluate("button => button.click()")
        page.click("#bulkAll")
        self.assertIn("13 条", page.inner_text("#bulkCount"))
        page.locator(".bulk-choice input").first.uncheck()
        self.assertEqual(page.inner_text("#bulkCount"), "已选 12 条")
        page.select_option('#bulkForm select[name=operation]', 'favorite')
        page.evaluate("""() => {
            const original = window.fetch;
            window.fetch = async (...args) => {
                const response = await original(...args);
                if (args[0] === document.querySelector('#bulkForm').action + location.search) {
                    await new Promise(resolve => window.resumeBulk = resolve);
                }
                return response;
            };
        }""")
        page.click("#bulkPreview")
        page.wait_for_function("!!window.resumeBulk")
        page.locator(".bulk-choice input").last.uncheck()
        page.evaluate("window.resumeBulk()")
        page.wait_for_selector("#bulkPreview:enabled")
        self.assertFalse(page.is_visible("#bulkModal"))
        self.assertIn("重新预览", page.inner_text("#bulkError"))
        page.fill("#q", "Mail 1")
        page.wait_for_selector('#tbody[data-total="4"]')
        self.assertEqual(page.inner_text("#bulkCount"), "已选 0 条")
        page.click("#bulkAll")
        self.assertIn("4 条", page.inner_text("#bulkCount"))
        page.uncheck("#bulkPage")
        self.assertTrue(page.is_disabled("#bulkPreview"))
        self.assertFalse(EntryPreference.objects.exists())

    def test_bulk_select_across_pages_and_apply(self):
        user = self.user_model.objects.create_user("test_bulk", password="SampleTest123!")
        TOTPEntry.objects.bulk_create([TOTPEntry(user=user, name=f"Mail {i}", secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP")) for i in range(13)])
        page = self.page
        self._login_via_form(page, user.username, "SampleTest123!")
        # 测试夹具不加载 Bootstrap Dropdown，直接触发菜单项。
        page.locator('#bulkStart').evaluate("button => button.click()")
        page.check('#bulkPage')
        self.assertEqual(page.inner_text('#bulkCount'), "已选 10 条")
        # 从首页进入时没有 space 参数，刷新补齐个人空间后仍保留勾选。
        TOTPEntry.objects.filter(user=user, name='Mail 12').update(name='Renamed', updated_at=timezone.now())
        page.click('#manualRefreshBtn')
        page.wait_for_selector('.entry-name:text-is("Renamed")')
        self.assertEqual(page.locator('.bulk-choice input:checked').count(), 10)
        page.click('[data-shift-page="1"]')
        page.wait_for_function("document.querySelectorAll('.bulk-choice').length === 3")
        self.assertEqual(page.inner_text('#bulkCount'), "已选 10 条")
        page.locator('.bulk-choice input').first.check()
        self.assertEqual(page.inner_text('#bulkCount'), "已选 11 条")
        page.select_option('#bulkForm select[name=operation]', 'favorite')
        page.click('#bulkPreview')
        page.wait_for_selector("#bulkModal.show")
        self.assertIn("11", page.inner_text('#bulkSummary'))
        with page.expect_navigation():
            page.click('#bulkApply')
        self.assertEqual(EntryPreference.objects.filter(favorite=True).count(), 11)
        page.set_viewport_size({"width": 375, "height": 750})
        # 测试夹具不加载 Bootstrap Dropdown，直接触发菜单项。
        page.locator('#bulkStart').evaluate("button => button.click()")
        page.check('#bulkPage')
        page.select_option('#bulkForm select[name=operation]', 'trash')
        page.click('#bulkPreview')
        page.click('#bulkApply')
        page.fill('#deletePassword', "SampleTest123!")
        with page.expect_navigation():
            page.click('#deleteSubmit')
        self.assertEqual(TOTPEntry.objects.count(), 10)

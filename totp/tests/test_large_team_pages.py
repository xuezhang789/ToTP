from datetime import timedelta

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from totp.models import OneTimeLink, Team, TeamAsset, TeamMembership, TOTPEntry
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase


class DirectoryTests(TestCase):
    def test_team_sync_and_asset_search_keep_filtered_page_counts(self):
        users = get_user_model().objects
        owner, viewer = users.create_user("owner"), users.create_user("reader")
        teams = Team.objects.bulk_create([Team(owner=owner, name=f"Ops-{i:02}") for i in range(21)])
        TeamMembership.objects.bulk_create([TeamMembership(team=team, user=viewer) for team in teams])
        self.client.force_login(viewer)
        url = reverse("totp:teams")
        params = {"q": "Ops", "page": "2"}
        page = self.client.get(url, params)
        self.assertEqual(page.context["page_obj"].paginator.count, 21)
        self.assertContains(page, "Ops-20")
        self.assertNotContains(page, "Ops-19")
        self.assertContains(page, "q=Ops&amp;page=1")
        sync = self.client.get(url, params, HTTP_X_REQUESTED_WITH="team-sync")
        self.assertEqual(sync["X-Team-Revision"], page.context["revision"])

        team = teams[0]
        assets = TeamAsset.objects.bulk_create([
            TeamAsset(team=team, name=f"Store-{i:02}") for i in range(22)
        ])
        assets[-1].owners.add(viewer)
        TeamAsset.objects.create(team=team, name="Store-private", access="managers")
        url = reverse("totp:team_assets", args=[team.pk])
        filtered = self.client.get(url, {"q": "Store", "page": 2})
        self.assertContains(filtered, "找到 22 个资产")
        self.assertContains(filtered, "q=Store&amp;page=1")
        self.assertEqual(len(filtered.context["assets"]), 2)
        self.assertNotContains(filtered, "Store-private")
        by_user = self.client.get(url, {"q": viewer.username})
        self.assertEqual(by_user.context["assets"], [assets[-1]])
        self.assertEqual(by_user.context["asset_summary"]["asset_total"], 22)


class LargeTeamBrowserTests(BrowserLiveServerTestCase):
    def setUp(self):
        super().setUp()
        password = "StrongPass123!"
        self.owner = self.user_model.objects.create_user("lead", password=password)
        self.team = Team.objects.create(owner=self.owner, name="研发组")
        self.team.memberships.create(user=self.owner, role="owner")
        self._login_via_form(self.page, self.owner.username, password)

    def test_small_team_long_member_names_can_be_distinguished_on_mobile(self):
        prefix = "same-prefix-" * 4
        people = self.user_model.objects.bulk_create([self.user_model(username=prefix + tail) for tail in ("aa", "bb")])
        TeamMembership.objects.bulk_create([TeamMembership(team=self.team, user=u) for u in people])
        page = self.page
        page.set_viewport_size({"width": 320, "height": 680})
        page.goto(reverse("totp:team_asset_create", args=[self.team.pk]))
        page.fill("#assetOwnersSearch", "bb")
        options = page.locator(".asset-picker:has(#assetOwnersSearch) .asset-picker-list")
        self.assertEqual(options.locator("input").count(), 1)
        self.assertIn(people[-1].username, options.inner_text())
        self.assertTrue(options.evaluate("list => list.scrollWidth <= list.clientWidth"))
        options.locator("input").check()
        self.assertEqual(page.locator("#assetOwners").input_value(), str(people[-1].pk))

    def test_member_search_and_filtered_assignment_preserve_other_choices(self):
        people = self.user_model.objects.bulk_create([self.user_model(username=f"member{i:02}") for i in range(20)])
        TeamMembership.objects.bulk_create([TeamMembership(team=self.team, user=u) for u in people])
        asset = TeamAsset.objects.create(name="Support", team=self.team)
        asset.owners.add(people[0])
        TOTPEntry.objects.bulk_create([
            TOTPEntry(name=f"Mail-{i:02}", team=self.team, user=self.owner) for i in range(30)
        ])
        page = self.page
        page.set_viewport_size({"width": 375, "height": 800})
        args = [self.team.pk, asset.pk]
        page.goto(reverse("totp:team_asset_edit", args=args))
        page.fill("#assetOwnersSearch", "member19")
        page.locator(".asset-picker:has(#assetOwnersSearch) .asset-picker-list input").check()
        with page.expect_navigation():
            page.click('.team-form-actions button[type="submit"]')
        self.assertCountEqual(asset.owners.all(), [people[0], people[-1]])
        page.goto(reverse("totp:team_asset_detail", args=args))
        panel = page.locator('[data-side="available"]')
        panel.locator('[name="entry_ids"]').first.check()
        panel.locator('input[type="search"]').fill("Mail-2")
        panel.locator(".asset-filter button").click()
        self.assertEqual(panel.locator('[name="entry_ids"]:checked').count(), 11)
        page.click('button[form="asset-assign"]')
        page.wait_for_selector("#asset-remove")
        self.assertEqual(asset.entries.count(), 11)
        self.assertEqual(panel.locator('input[type="search"]').input_value(), "Mail-2")

    def test_mobile_asset_paging_and_cross_page_search(self):
        asset = TeamAsset.objects.create(name="Cloud", team=self.team)
        TOTPEntry.objects.bulk_create([
            TOTPEntry(user=self.owner, team=self.team, name=f"Mail-{n:03}") for n in range(205)
        ])
        page = self.page
        page.set_viewport_size({"width": 320, "height": 680})
        page.goto(reverse("totp:team_asset_detail", args=[self.team.pk, asset.pk]))
        self.assertEqual(page.locator("#available .asset-filter button").inner_text(), "全选本页")
        page.click("#available .asset-pages a")
        page.wait_for_selector("#available .asset-entry-card:has-text('Mail-204')")
        self.assertEqual(page.locator("#asset-assign li").count(), 5)
        page.fill("#assetSearchAll", "Mail-123")
        page.press("#assetSearchAll", "Enter")
        page.wait_for_selector("#available .asset-entry-card:has-text('Mail-123')")
        self.assertEqual(page.locator("#asset-assign li").count(), 1)
        self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        page.locator("#asset-assign input[type=checkbox]").check()
        page.click('button[form="asset-assign"]')
        page.wait_for_selector("#asset-remove")
        self.assertEqual(asset.entries.get().name, "Mail-123")

    def test_asset_sync_preserves_search_caret_and_list_scroll(self):
        asset = TeamAsset.objects.create(name="Cloud", team=self.team)
        TOTPEntry.objects.bulk_create([
            TOTPEntry(name=f"Mail-{i:02}", team=self.team, user=self.owner) for i in range(32)
        ])
        page = self.page
        page.set_viewport_size({"width": 375, "height": 740})
        page.goto(reverse("totp:team_asset_detail", args=[self.team.pk, asset.pk]))
        panel = page.locator('[data-side="available"]')
        search = panel.locator('.asset-filter input')
        search.fill("Mail")
        search.evaluate("el => el.setSelectionRange(1, 3)")
        listing = panel.locator(".asset-entry-list")
        listing.evaluate("el => el.scrollTop = 120")
        TOTPEntry.objects.create(name="Mail-99", team=self.team, user=self.owner)
        page.evaluate("window.dispatchEvent(new Event('online'))")
        page.wait_for_selector('#asset-assign li:has-text("Mail-99")', state="attached")
        self.assertTrue(search.evaluate("el => el === document.activeElement"))
        self.assertEqual(search.evaluate("el => [el.selectionStart, el.selectionEnd]"), [1, 3])
        self.assertEqual(listing.evaluate("el => el.scrollTop"), 120)
        search.fill("Mail-99")
        self.assertEqual(listing.locator("li:not([hidden])").count(), 1)

    def test_more_selected_members_after_removing_a_choice(self):
        people = self.user_model.objects.bulk_create([self.user_model(username=f"user{i:02}") for i in range(42)])
        TeamMembership.objects.bulk_create([TeamMembership(team=self.team, user=u) for u in people])
        asset = TeamAsset.objects.create(name="Backend", team=self.team)
        asset.owners.add(*people)
        page = self.page
        page.goto(reverse("totp:team_asset_edit", args=[self.team.pk, asset.pk]))
        panel = page.locator(".asset-picker:has(#assetOwnersSearch)")
        panel.locator("button[aria-pressed]").click()
        rows = panel.locator(".asset-picker-list input")
        self.assertEqual(rows.count(), 40)
        rows.first.click()
        self.assertEqual(rows.count(), 39)
        panel.locator(".asset-picker-list button").click()
        self.assertEqual(rows.count(), 41)
        self.assertTrue(rows.nth(39).evaluate("item => document.activeElement === item"))
        with page.expect_navigation():
            page.click('.team-form-actions button[type="submit"]')
        self.assertCountEqual(asset.owners.all(), people[1:])

    def test_sharing_uses_one_control_per_record_across_breakpoints(self):
        entry = TOTPEntry.objects.create(user=self.owner, team=self.team, name="Demo")
        now = timezone.now()
        OneTimeLink.objects.bulk_create([
            OneTimeLink(entry=entry, created_by=self.owner, token_hash=f"demo{i}",
                        expires_at=now + timedelta(hours=1)) for i in range(21)
        ])
        page = self.page
        page.goto(reverse("totp:one_time_team_audit", args=[self.team.pk]))
        rows = page.locator("[data-link-select]")
        self.assertEqual(rows.count(), 20)
        rows.first.check()
        page.set_viewport_size({"width": 375, "height": 810})
        self.assertTrue(rows.first.is_checked())
        page.check("#selectAllLinksMobile")
        self.assertEqual(page.inner_text("#selectedCount"), "20")
        page.set_viewport_size({"width": 1366, "height": 900})
        self.assertTrue(page.is_checked("#selectAllLinks"))
        page.click("#clearShareSelection")
        self.assertEqual(page.locator("[data-link-select]:checked").count(), 0)
        self.assertTrue(page.is_disabled("#batchInvalidateBtn"))
        self.assertTrue(page.is_disabled("#clearShareSelection"))
        copy = page.locator(".copy-link-id-btn").first
        copy.click()
        self.assertEqual(page.evaluate("window.__copiedText"), rows.first.input_value())
        self.assertEqual(copy.locator(".bi-check-lg").count(), 1)
        self.assertEqual(page.inner_text("#selectedCount"), "0")

    def test_cancel_partial_trash_selection_keeps_records(self):
        TOTPEntry.all_objects.bulk_create([
            TOTPEntry(name=f"Mail {i}", team=self.team, user=self.owner, is_deleted=True, deleted_at=timezone.now())
            for i in range(3)
        ])
        page = self.page
        page.set_viewport_size({"width": 320, "height": 700})
        page.goto(reverse("totp:trash") + "?space=team")
        page.locator(".trash-checkbox").first.check()
        self.assertTrue(page.locator("#trashSelectAll").evaluate("el => el.indeterminate"))
        page.click("#clearTrashSelection")
        self.assertEqual(page.locator(".trash-checkbox:checked").count(), 0)
        self.assertEqual(page.locator(".trash-action-btn:disabled").count(), 2)
        self.assertTrue(page.is_visible("#trashSelectAll:focus"))
        self.assertEqual(TOTPEntry.all_objects.filter(team=self.team, is_deleted=True).count(), 3)

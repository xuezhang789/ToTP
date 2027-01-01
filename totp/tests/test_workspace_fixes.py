from django.urls import reverse

from totp.models import Team, TeamAsset, TOTPEntry
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase
from totp.utils import encrypt_str


class WorkspaceReviewTests(BrowserLiveServerTestCase):
    def setUp(self):
        super().setUp()
        self.user = self.user_model.objects.create_user(username="workspace_editor", password="StrongPass123!")
        self.secret = "JBSWY3DPEHPK3PXP"
        self.entry = TOTPEntry.objects.create(user=self.user, name="Alpha", secret_encrypted=encrypt_str(self.secret))
        self._login_via_form(self.page, self.user.username, "StrongPass123!")
        self.page.wait_for_selector(".copy-btn:enabled")

    def test_new_details_rebuild_display_name_after_failed_save(self):
        page = self.page
        page.click('#searchForm button[data-bs-target="#addModal"]')
        page.fill("#secretInput", self.secret)
        page.click("#addEntryForm summary")
        page.fill('#addEntryForm [name=service]', "Alpha")
        page.click("#addEntrySubmitBtn")
        page.wait_for_selector("#addEntryAlert:not(.d-none)")
        self.assertIn("同名", page.inner_text("#addEntryAlert"))
        page.fill('#addEntryForm [name=service]', "GitHub")
        page.fill('#addEntryForm [name=account]', "Ops")
        page.fill('#addEntryForm [name=website]', "ftp://example.org")
        page.click("#addEntryForm summary")
        page.click("#addEntrySubmitBtn")
        page.wait_for_selector('#addEntryForm details[open] [name=website]:focus')
        page.fill('#addEntryForm [name=website]', "https://example.org")
        page.click("#addEntrySubmitBtn")
        page.locator(".entry-name").filter(has_text="GitHub").wait_for()
        self.assertEqual(TOTPEntry.objects.get(service="GitHub").name, "GitHub Ops")
        page.locator(".token-toggle").first.click()
        page.locator(".rename-btn").first.click()
        page.fill('#renameForm [name=website]', "ftp://example.org")
        page.click("#renameForm summary")
        page.click("#renameSubmitBtn")
        page.wait_for_selector('#renameForm details[open] [name=website]:focus')

    def test_two_tabs_keep_the_latest_preference(self):
        page = self.page
        other = self.context.new_page()
        other.goto(self._absolute_url(reverse("totp:list")))
        page.click(".entry-pref")
        other.click(".entry-pref")
        other.check('[name="pinned"]')
        with other.expect_navigation():
            other.click('#preferenceDialog [type=submit]')
        page.check('[name="favorite"]')
        with page.expect_navigation():
            page.click('#preferenceDialog [type=submit]')
        page.wait_for_selector('.entry-pref[data-favorite="0"][data-pinned="1"]')
        self.assertTrue(self.entry.preferences.get().pinned)

    def test_stale_destination_reselect_then_confirm_access_scope(self):
        team = Team.objects.create(owner=self.user, name="Development")
        team.memberships.create(user=self.user, role="owner")
        asset = TeamAsset.objects.create(team=team, name="Mail", access="managers")
        page = self.page
        path = reverse("totp:list") + f"?space=team:{team.pk}&asset={asset.pk}"
        page.goto(self._absolute_url(path))
        page.click('#searchForm button[data-bs-target="#addModal"]')
        page.wait_for_selector("#entryAssetSelect:enabled")
        self.assertIn("仅拥有者和管理员", page.text_content("#entryAssetSelect option:checked"))
        asset.access = "all"
        asset.save()
        page.fill("#secretInput", self.secret)
        page.fill("#addEntryName", "Original")
        page.click("#addEntrySubmitBtn")
        page.wait_for_selector('#entryAssetSelect:enabled:has(option:checked:disabled)')
        self.assertFalse(TOTPEntry.objects.filter(team=team).exists())
        page.select_option("#entryAssetSelect", str(asset.pk))
        self.assertIn("全员可用", page.text_content("#entryAssetSelect option:checked"))
        with page.expect_navigation():
            page.click("#addEntrySubmitBtn")
        self.assertEqual(TOTPEntry.objects.get(team=team).asset_id, asset.pk)
        page.goto(self._absolute_url(path + "&modal=import"))
        page.fill("#reauthPassword", "StrongPass123!")
        page.click(".auth-submit-btn")
        page.wait_for_selector("#importAssetSelect:enabled")
        page.fill("#importManualText", self.secret + "|Second")
        page.click("#importPreviewBtn")
        page.wait_for_selector("#importApplyBtn:visible")
        self.assertIn("全员可用", page.inner_text("#importPreviewSummary"))
        asset.access = "managers"
        asset.save()
        page.click("#importApplyBtn")
        page.wait_for_selector('#importAssetSelect:enabled:has(option:checked:disabled)')
        self.assertFalse(TOTPEntry.objects.filter(name="Second").exists())
        page.select_option("#importAssetSelect", str(asset.pk))
        page.click("#importPreviewBtn")
        page.wait_for_selector("#importApplyBtn:visible")
        self.assertIn("仅拥有者和管理员", page.inner_text("#importPreviewSummary"))
        with page.expect_navigation():
            page.click("#importApplyBtn")
        self.assertEqual(TOTPEntry.objects.get(name="Second").asset_id, asset.pk)

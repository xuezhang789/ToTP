from unittest import skipUnless
from urllib.parse import parse_qs, urlsplit

from django.conf import settings
from django.test import override_settings
from django.urls import reverse

from totp.models import Group
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase


@skipUnless(settings.ADMIN_PATH, "管理后台未挂载")
@override_settings(ADMIN_TOTP_ENABLED=False, PASSWORD_HASHERS=["django.contrib.auth.hashers.MD5PasswordHasher"])
class AdminRouteBrowserTests(BrowserLiveServerTestCase):
    def setUp(self):
        super().setUp()
        self.manager = self.user_model.objects.create_superuser("site_manager", password="Admin-test-123!")
        page = self.page
        page.goto(reverse("admin:login"))
        page.fill("#id_username", "site_manager")
        page.fill("#id_password", "Admin-test-123!")
        page.click("#login-form [type=submit]")
        self._slide(page)
        page.wait_for_url(self._absolute_url(reverse("admin:index")))

    def change_password(self, page):
        page.locator('.field-password a.button').wait_for()
        original = urlsplit(page.url)
        page.click('.field-password a.button')
        page.locator('[name="set-password"]').wait_for()
        self.assertEqual(parse_qs(urlsplit(page.url).query), parse_qs(original.query))
        for field in ("password1", "password2"):
            page.fill("#id_" + field, "Account-test-409!")
        page.click('[name="set-password"]')
        page.locator('.field-password a.button').wait_for()
        updated = urlsplit(page.url)
        self.assertEqual(updated.path, original.path)
        self.assertEqual(parse_qs(updated.query), parse_qs(original.query))

    def test_filtered_user_list_survives_password_change_and_save(self):
        self.user_model.objects.create_user("filtered_account", password="Account-test-367!")
        page = self.page
        users = reverse("admin:auth_user_changelist")
        page.goto(users + "?q=filtered_account")
        page.click('#result_list .field-username a')
        self.change_password(page)
        page.click('[name="_save"]')
        page.wait_for_url(self._absolute_url(users + "?q=filtered_account"))

    def test_related_group_deletion_clears_selection(self):
        group = Group.objects.create(user=self.manager, name="Test Group")
        page = self.page
        page.goto(reverse("admin:totp_totpentry_add"))
        page.select_option("#id_group", str(group.pk))
        with page.expect_popup() as opened:
            page.click("#delete_id_group")
        popup = opened.value
        confirm = popup.locator('form:has(input[name="post"]) [type=submit]')
        confirm.wait_for(timeout=5000)
        self.assertEqual(urlsplit(popup.url).path, reverse("admin:totp_group_delete", args=[group.pk]))
        confirm.click()
        page.wait_for_function("document.querySelector('#id_group').value === ''")
        self.assertEqual(page.locator(f'#id_group option[value="{group.pk}"]').count(), 0)
        self.assertIsNone(page.get_attribute("#delete_id_group", "href"))

    def test_invitation_related_user_popups_update_both_selects(self):
        page = self.page
        page.goto(reverse("admin:totp_teaminvitation_add"))
        active = page.locator('#nav-sidebar .current-model a[aria-current="page"]')
        self.assertEqual(active.get_attribute("href"), reverse("admin:totp_teaminvitation_changelist"))
        with page.expect_popup() as opened:
            page.click("#add_id_inviter")
        popup = opened.value
        popup.fill("#id_username", "invite_source")
        for field in ("password1", "password2"):
            popup.fill("#id_" + field, "Account-test-367!")
        popup.click('[name="_save"]')
        page.wait_for_function("document.querySelector('#id_inviter').value !== ''")
        user_id = page.input_value("#id_inviter")
        target = page.locator(f'#id_invitee option[value="{user_id}"]')
        self.assertEqual(target.text_content(), "invite_source")
        self.assertEqual(page.input_value("#id_invitee"), "")

        with page.expect_popup() as opened:
            page.click("#change_id_inviter")
        popup = opened.value
        self.change_password(popup)
        popup.fill("#id_username", "renamed_source")
        popup.click('[name="_save"]')
        page.wait_for_function("document.querySelector('#id_inviter').selectedOptions[0].text === 'renamed_source'")
        self.assertEqual(target.text_content(), "renamed_source")

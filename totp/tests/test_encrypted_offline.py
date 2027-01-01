from pathlib import Path
from tempfile import TemporaryDirectory

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from totp.models import Group, Team, TOTPEntry
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase
from totp.utils import encrypt_str, totp_code_base32

SECRET = "JBSWY3DPEHPK3PXP"
PHRASE = "只用于离线-PrivatePass"


class EncryptedOfflineTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("offline_test_owner")
        self.client.force_login(self.user)
        self.url = reverse("totp:export_offline")
        self.fields = {"passphrase": PHRASE, "passphrase2": PHRASE}
        self.entry = TOTPEntry.objects.create(
            user=self.user, name="PrivateCloud", secret_encrypted=encrypt_str(SECRET),
            group=Group.objects.create(user=self.user, name="DepartmentOnly"),
        )

    def verify(self):
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()

    def test_post_requires_confirmation_and_independent_passphrase(self):
        center = reverse("totp:backup_center")
        self.assertRedirects(self.client.post(self.url, self.fields), center)
        self.verify()
        for phrase, repeat in [("", ""), ("12345678901", "12345678901"), (" " * 14, " " * 14), (PHRASE, "other")]:
            response = self.client.post(self.url, {"passphrase": phrase, "passphrase2": repeat})
            self.assertRedirects(response, center)
        self.assertFalse(self.entry.audits.exists())

    def test_no_plaintext_in_attachment_and_no_access_to_team_or_trashed(self):
        self.verify()
        team = Team.objects.create(owner=self.user, name="Team")
        team.memberships.create(user=self.user, role="owner")
        for kwargs in [{"team": team}, {"is_deleted": True}]:
            TOTPEntry.objects.create(user=self.user, name="Excluded", secret_encrypted=encrypt_str(SECRET), **kwargs)
        response = self.client.post(self.url, self.fields)
        self.assertEqual(response.status_code, 200)
        self.assertIn("no-store", response["Cache-Control"])
        self.assertIn("totp-offline-encrypted-", response["Content-Disposition"])
        self.assertEqual(response["X-Exported-Entries"], "1")
        for text in [PHRASE, SECRET, self.entry.name, self.entry.group.name, self.user.username]:
            self.assertNotContains(response, text)
        self.assertTrue(self.entry.audits.filter(action="offline_exported").exists())
        self.assertFalse(self.user.backup_receipts.exists())


class EncryptedOfflineBrowserTests(BrowserLiveServerTestCase):
    def test_large_package_filters_and_clears_paging_state_on_lock(self):
        user = get_user_model().objects.create_user("offline_page_owner")
        group = Group.objects.create(user=user, name="研发小组")
        TOTPEntry.objects.bulk_create([
            TOTPEntry(user=user, name=f"Office {i:03d}", group=group if i < 4 else None,
                      secret_encrypted=encrypt_str(SECRET))
            for i in range(100)
        ])
        self.client.force_login(user)
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()
        response = self.client.post(reverse("totp:export_offline"), {"passphrase": PHRASE, "passphrase2": PHRASE})
        self.assertEqual(response["X-Exported-Entries"], "100")
        with TemporaryDirectory() as folder:
            file = Path(folder) / "offline.html"
            file.write_bytes(response.content)
            offline = self._browser.new_context(offline=True, viewport={"width": 320, "height": 740})
            self.addCleanup(offline.close)
            viewer = offline.new_page()
            viewer.set_default_timeout(6000)
            viewer.goto(file.as_uri())
            viewer.fill("#unlockPassword", PHRASE)
            viewer.click("#unlockButton")
            viewer.wait_for_selector('[data-role="copy"]:enabled')
            self.assertEqual(viewer.locator(".offline-code").count(), 20)
            first = viewer.locator(".entry-name").first.inner_text()
            viewer.select_option("#offlinePage", "5")
            self.assertNotEqual(first, viewer.locator(".entry-name").first.inner_text())
            viewer.select_option("#offlinePage", "all")
            self.assertEqual(viewer.locator(".offline-code").count(), 100)
            viewer.evaluate("""() => {
                window.scrollTo(0, 2000);
                const query = document.getElementById('offlineQuery');
                query.value = '研发';
                query.dispatchEvent(new Event('input'));
                const page = document.getElementById('offlinePage');
                page.value = '5';
                page.dispatchEvent(new Event('change'));
            }""")
            self.assertEqual(viewer.locator(".offline-code").count(), 4)
            self.assertTrue(viewer.locator(".entry-name").first.evaluate(
                "el => el.getBoundingClientRect().top >= document.getElementById('offlineTools').getBoundingClientRect().bottom"
            ))
            viewer.evaluate("""() => {
                const field = document.getElementById("offlineQuery");
                field.value = "yan";
                field.dispatchEvent(new InputEvent("input", { isComposing: true }));
            }""")
            viewer.wait_for_timeout(180)
            self.assertEqual(viewer.locator(".offline-code").count(), 4)
            viewer.evaluate("""() => {
                const field = document.getElementById("offlineQuery");
                field.value = "不存在的组";
                field.dispatchEvent(new CompositionEvent("compositionend"));
            }""")
            viewer.wait_for_selector("#offlineEmpty")
            self.assertEqual(viewer.locator(".offline-code").count(), 0)
            viewer.fill("#offlineQuery", "研发")
            viewer.wait_for_selector('[data-role="copy"]:enabled')
            self.assertEqual(viewer.locator(".offline-code").count(), 4)
            self.assertTrue(viewer.is_hidden("#offlinePage"))
            viewer.click("#destroyBtn")
            self.assertEqual(viewer.locator(".offline-code").count(), 0)
            self.assertEqual(viewer.input_value("#offlineQuery"), "")
            self.assertNotIn("研发小组", viewer.content())

    def test_download_open_offline_unlock_and_lock(self):
        user = self.user_model.objects.create_user(username="offline_user", password="StrongPass123!")
        TOTPEntry.objects.create(user=user, name="PersonalMail", secret_encrypted=encrypt_str(SECRET))
        page = self.page
        self._login_via_form(page, user.username, "StrongPass123!")
        page.goto(self._absolute_url(reverse("totp:backup_center")))
        page.click(f'a[href^="{reverse("accounts:reauth")}"]')
        page.fill("#reauthPassword", "StrongPass123!")
        page.click(".auth-submit-btn")
        page.wait_for_selector("#offlinePassphrase")
        self.assertEqual(page.get_by_role("heading", name="加密离线包", exact=True).count(), 1)
        page.fill("#offlinePassphrase", PHRASE)
        page.click('[aria-controls="offlinePassphrase"]')
        self.assertEqual(page.get_attribute("#offlinePassphrase", "type"), "text")
        self.assertEqual(page.get_attribute("#offlinePassphrase2", "type"), "password")
        self.assertEqual(page.get_attribute("#backupPassphrase", "type"), "password")
        page.fill("#offlinePassphrase2", "DifferentPassword!")
        page.click("#encryptedOfflineForm button[type=submit]")
        self.assertEqual(page.get_attribute("#offlinePassphrase", "type"), "password")
        self.assertTrue(page.locator("#offlinePassphrase2").evaluate("el => el.validity.customError"))
        self.assertEqual(page.input_value("#offlinePassphrase"), PHRASE)
        page.fill("#offlinePassphrase2", PHRASE)
        with page.expect_download() as download:
            page.click("#encryptedOfflineForm button[type=submit]")
        self.assertEqual(page.input_value("#offlinePassphrase"), "")
        with TemporaryDirectory() as folder:
            file = Path(folder) / "offline.html"
            download.value.save_as(file)
            offline = self._browser.new_context(offline=True, viewport={"width": 375, "height": 812})
            self.addCleanup(offline.close)
            viewer = offline.new_page()
            viewer.set_default_timeout(6000)
            viewer.clock.install(time="2026-01-01T00:00:01Z")
            viewer.goto(file.as_uri())
            self.assertTrue(viewer.is_visible("#unlockPassword"))
            viewer.fill("#unlockPassword", "incorrect phrase")
            viewer.click("#unlockButton")
            viewer.wait_for_selector("#unlockStatus:not(:empty)")
            self.assertEqual(viewer.locator("#entryTbody tr").count(), 0)
            self.assertNotIn("PersonalMail", viewer.content())
            # 慢设备上单次生成可能跨越多个倒计时刻度，期间不应并行生成同一轮验证码。
            viewer.evaluate("""() => {
                const sign = crypto.subtle.sign.bind(crypto.subtle);
                const waiting = new Promise(resolve => { window.release = resolve; });
                window.calls = 0;
                crypto.subtle.sign = async (...args) => {
                    window.calls++;
                    document.documentElement.dataset.generating = '1';
                    await waiting;
                    return sign(...args);
                };
            }""")
            for lock in ("button", "timeout"):
                viewer.fill("#unlockPassword", PHRASE)
                viewer.click("#unlockButton")
                if lock == "button":
                    viewer.wait_for_selector("html[data-generating]", state="attached")
                    viewer.clock.fast_forward(2200)
                    viewer.evaluate("window.release()")
                viewer.wait_for_selector('[data-role="copy"]:enabled')
                now = viewer.evaluate("Math.floor(Date.now()/1000)")
                expected, _ = totp_code_base32(SECRET, timestamp=now)
                self.assertEqual(viewer.locator(".offline-code").text_content(), expected)
                self.assertEqual(viewer.locator(".entry-name").text_content(), "PersonalMail")
                if lock == "button":
                    self.assertEqual(viewer.evaluate("window.calls"), 1)
                    # 模拟剪贴板权限对话框跨过换码时间，不接触系统剪贴板。
                    viewer.evaluate("""Object.defineProperty(navigator, 'clipboard', {
                        value: {writeText: () => new Promise(resolve => { window.finishCopy = resolve; })}
                    })""")
                    copy = viewer.locator('[data-role="copy"]')
                    copy.click()
                    self.assertTrue(copy.is_disabled())
                    viewer.clock.fast_forward(30000)
                    viewer.wait_for_selector('[data-role="copy"]:enabled')
                    viewer.evaluate("window.finishCopy()")
                    self.assertEqual(copy.inner_text(), "复制")
                    self.assertTrue(copy.is_enabled())
                    viewer.click("#destroyBtn")
                else:
                    viewer.clock.fast_forward(301000)
                viewer.wait_for_selector("#unlockPassword:visible")
                self.assertEqual(viewer.input_value("#unlockPassword"), "")
                self.assertNotIn("PersonalMail", viewer.content())
                self.assertEqual(viewer.locator(".offline-code").count(), 0)

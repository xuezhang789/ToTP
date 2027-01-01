import re

from django.core import mail
from django.urls import reverse

from totp.models import Team, TeamAsset, TOTPEntry
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase
from totp.utils import encrypt_str


class WorkspaceBrowserTests(BrowserLiveServerTestCase):
    def setUp(self):
        super().setUp()
        self.user = self.user_model.objects.create_user(username="workspace_user", password="StrongPass123!")
        self.entry = TOTPEntry.objects.create(
            user=self.user, name="GitHub 研发", secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP")
        )
        self._login_via_form(self.page, self.user.username, "StrongPass123!")
        self.page.wait_for_selector(".copy-btn:enabled")

    def test_mobile_theme_button_does_not_hide_codes_or_reset_search(self):
        page = self.page
        page.set_viewport_size({"width": 320, "height": 680})
        page.emulate_media(color_scheme="light")
        page.wait_for_selector('#themeToggle[aria-pressed="false"]')
        page.fill("#q", "GitHub")
        page.click("#themeToggle")
        self.assertEqual(page.locator("html").get_attribute("data-bs-theme"), "dark")
        self.assertFalse(page.evaluate("""() => ['.app-navbar', '.space-picker a'].some(selector =>
            document.querySelector(selector).getAnimations().some(animation =>
                animation.transitionProperty === 'background-color'))"""))
        page.wait_for_function("!document.documentElement.hasAttribute('data-theme-sync')")
        self.assertEqual(page.input_value("#q"), "GitHub")
        self.assertTrue(page.is_hidden("#nav"))
        self.assertTrue(page.is_visible(".copy-btn"))
        page.goto(self._absolute_url(reverse("accounts:profile")))
        self.assertEqual(page.locator("#themeToggle").get_attribute("aria-pressed"), "true")

    def test_mobile_workspace_navigation_returns_focus_and_closes_outside(self):
        page = self.page
        page.set_viewport_size({"width": 390, "height": 660})
        toggle = page.locator(".app-navbar-toggler")
        toggle.press("ArrowDown")
        self.assertTrue(page.locator("#nav a").first.evaluate("el => el === document.activeElement"))
        page.keyboard.press("Escape")
        self.assertTrue(page.is_hidden("#nav"))
        self.assertTrue(toggle.evaluate("el => el === document.activeElement"))
        toggle.click()
        self.assertTrue(page.is_visible("#nav"))
        page.locator("main").dispatch_event("click")
        self.assertTrue(page.is_hidden("#nav"))

    def test_export_return_can_be_cancelled_without_repeating_the_download(self):
        page = self.page
        page.goto(self._absolute_url(reverse("accounts:reauth")))
        page.fill("#reauthPassword", "StrongPass123!")
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.click(".auth-submit-btn")
        page.set_viewport_size({"width": 320, "height": 640})
        page.clock.install()
        requests = []

        def record_download(route):
            requests.append(route.request.url)
            route.fulfill(status=204)

        page.route(self._absolute_url(reverse("totp:export")), record_download)
        target = self._absolute_url(reverse("totp:export_download") + "?kind=plain")
        page.goto(target)
        page.click("#stayHere")
        self.assertTrue(page.locator(".download-card .btn-primary").evaluate("el => el === document.activeElement"))
        page.clock.fast_forward(6000)
        self.assertTrue(page.is_hidden("#downloadReturn"))
        self.assertEqual(page.url, target)
        self.assertEqual(len(requests), 1)

        page.reload()
        page.clock.fast_forward(6000)
        page.wait_for_url(self._absolute_url(reverse("totp:list")))
        self.assertEqual(len(requests), 2)

    def test_end_another_device_session(self):
        phone = self._new_context(viewport={"width": 375, "height": 812})
        self.addCleanup(phone.close)
        other = phone.new_page()
        self._login_via_form(other, self.user.username, "StrongPass123!")
        other.wait_for_selector(".copy-btn:enabled")
        page = self.page
        page.goto(self._absolute_url(reverse("accounts:profile")))
        page.click(f'a[href="{reverse("accounts:devices")}"]')
        page.wait_for_selector('#loginHistory')
        self.assertEqual(page.locator('.device-row[data-current="1"]').count(), 1)
        page.click('.device-row[data-current="0"] .revoke-device')
        with page.expect_navigation():
            page.click("#appConfirmOkBtn")
        self.assertEqual(page.locator('.device-row[data-current="0"]').count(), 0)
        other.goto(self._absolute_url(reverse("totp:list")))
        self.assertIn(reverse("accounts:login"), other.url)
        page.goto(self._absolute_url(reverse("totp:list")))
        page.wait_for_selector(".copy-btn:enabled")

    def test_privacy_copy_reveal_and_lock(self):
        page = self.page
        page.click("#maskCodes")
        self.assertEqual(page.inner_text(".code-text > span"), "••••••")
        page.click(".copy-btn")
        self.assertEqual(len(page.evaluate("window.__copiedText")), 6)
        for width in (320, 375, 720, 1280):
            page.set_viewport_size({"width": width, "height": 800})
            self.assertTrue(page.evaluate("""() => {
                const right = document.querySelector('.reveal-code').getBoundingClientRect().right;
                return right <= document.querySelector('.code-text > span > span').getBoundingClientRect().left;
            }"""))
        page.click(".reveal-code")
        self.assertNotIn("•", page.inner_text(".code-text > span"))
        page.wait_for_function("document.querySelector('.reveal-code').getAttribute('aria-pressed') === 'false'")
        self.assertIn("•", page.inner_text(".code-text > span"))
        page.click("#lockNow")
        page.wait_for_url(self._absolute_url(reverse("accounts:login")) + "**")
        page.goto(self._absolute_url(reverse("totp:list")))
        self.assertIn(reverse("accounts:login"), page.url)

    def test_stale_tab_respects_disabled_idle_timeout(self):
        page = self.page
        page.goto(self._absolute_url(reverse("accounts:profile")))
        page.fill("#idleMinutes", "1")
        with page.expect_navigation():
            page.click("#privacySettings button")
        other = page.context.new_page()
        self.addCleanup(other.close)
        other.goto(self._absolute_url(reverse("accounts:devices")))
        other.wait_for_selector("#loginHistory")
        self.assertEqual(other.get_attribute("script[data-touch]", "data-minutes"), "1")
        # 先让设备页进入后台，暂停轮询。单独派发一次 visibilitychange
        # 无法保证可见性发生变化，也无法模拟后台经过旧的空闲期限。
        other.evaluate("""() => {
            Object.defineProperty(document, 'hidden', {configurable: true, value: true});
            document.dispatchEvent(new Event('visibilitychange'));
        }""")
        page.fill("#idleMinutes", "0")
        with page.expect_navigation():
            page.click("#privacySettings button")
        self.assertEqual(page.get_attribute("script[data-touch]", "data-minutes"), "0")
        other.bring_to_front()
        with other.expect_response(lambda r: r.url.endswith(reverse("accounts:touch")), timeout=5000) as response:
            other.evaluate("""() => {
                const now = Date.now;
                Date.now = () => now() + 61000;
                delete document.hidden;
                document.dispatchEvent(new Event('visibilitychange'));
            }""")
        self.assertEqual(response.value.status, 204)
        self.assertEqual(response.value.headers["x-idle-timeout"], "0")
        self.assertIn("check=1", response.value.request.post_data)
        other.wait_for_selector("#loginHistory", timeout=5000)
        page.reload()
        page.wait_for_selector("#privacySettings", timeout=5000)
        self.assertEqual(page.input_value("#idleMinutes"), "0")

    def test_personal_preferences(self):
        page = self.page
        page.click(".entry-pref")
        page.check("#preferenceDialog [name=favorite]")
        page.check("#preferenceDialog [name=pinned]")
        page.fill("#preferenceDialog [name=rank]", "3")
        with page.expect_navigation():
            page.click("#preferenceDialog button[type=submit]")
        page.wait_for_selector('.entry-pref[data-pinned="1"][data-favorite="1"]')
        with page.expect_navigation():
            page.select_option("#sortForm select", "custom")
        page.click("#favoritesFilter")
        page.wait_for_selector('.entry-pref[data-rank="3"]')
        self.assertEqual(page.input_value("#sortForm select"), "custom")
        self.assertIn("favorites=1", page.url)

    def test_edit_account_details(self):
        page = self.page
        page.click(".token-toggle")
        page.click(".rename-btn")
        page.click("#renameForm summary")
        page.fill('#renameForm [name=service]', "Claude")
        page.fill('#renameForm [name=account]', "finance@example.org")
        page.fill('#renameForm [name=tags]', "账务")
        page.click("#renameSubmitBtn")
        page.wait_for_selector('.token-initial use[href$="#claude"]')
        page.goto(self._absolute_url("/?q=账务"))
        page.click(".token-toggle")
        page.click(".rename-btn")
        self.assertEqual(page.input_value('#renameForm [name=account]'), "finance@example.org")

    def test_email_restricted_link(self):
        page = self.page
        page.click(".token-toggle")
        page.click(".share-link-btn")
        page.select_option("#shareAudience", "email")
        page.fill("#shareRecipient", "visitor@example.org")
        page.select_option("#shareLinkMaxViews", "1")
        page.click("#shareLinkSubmitBtn")
        page.wait_for_selector("#shareLinkResult:not(.d-none)")
        self.assertIn("v***@example.org", page.inner_text("#shareLinkSummary"))
        url = page.input_value("#shareLinkUrl")
        visitor = self._new_context()
        self.addCleanup(visitor.close)
        other = visitor.new_page()
        other.set_default_timeout(8000)
        other.goto(url)
        self.assertNotIn(self.entry.name, other.inner_text("body"))
        with other.expect_navigation():
            other.click('form:has(input[value=send]) button')
        self.assertEqual(mail.outbox[-1].to, ["visitor@example.org"])
        code = re.search(r"\d{8}", mail.outbox[-1].body).group()
        other.fill("[name=code]", code)
        other.click('form:has(input[value=verify]) button')
        other.wait_for_selector("#oneTimeCode")
        self.assertEqual(other.reload().status, 410)

    def test_backup_file_display_and_verification_error(self):
        page = self.page
        page.set_viewport_size({"width": 320, "height": 680})
        page.goto(self._absolute_url(reverse("totp:backup_center")))
        page.click(f'a[href^="{reverse("accounts:reauth")}"]')
        page.fill("#reauthPassword", "StrongPass123!")
        page.click(".auth-submit-btn")
        page.wait_for_selector(".backup-file-label:visible")
        filename = "测试备份" * 12 + ".json"
        page.set_input_files("#backupFile", {
            "name": filename, "mimeType": "application/json", "buffer": b"{}",
        })
        self.assertEqual(page.inner_text(".backup-file-label span"), filename)
        page.fill("#backupPassphrase", "synthetic-test-only")
        page.click('[aria-controls="backupPassphrase"]')
        self.assertEqual(page.get_attribute("#backupPassphrase", "type"), "text")
        with page.expect_navigation():
            page.click("#verifyBackup button[type=submit]")
        page.wait_for_selector("#verification [role=alert]")
        self.assertEqual(page.input_value("#backupPassphrase"), "")
        self.assertEqual(page.input_value("#backupFile"), "")
        self.assertEqual(page.get_attribute("#backupPassphrase", "type"), "password")
        self.assertEqual(page.evaluate("location.hash"), "#verification")
        self.assertEqual(TOTPEntry.objects.filter(user=self.user).count(), 1)

    def test_recovery_login_flow(self):
        page = self.page
        page.goto(self._absolute_url(reverse("accounts:recovery")))
        page.click(f'a[href^="{reverse("accounts:reauth")}"]')
        page.fill("#reauthPassword", "StrongPass123!")
        page.click(".auth-submit-btn")
        page.click('button[value="generate"]')
        code = page.locator("#recoveryCodes code").first.text_content()
        page.emulate_media(media="print")
        self.assertEqual(page.locator("#recoveryCodes code:visible").count(), 8)
        self.assertFalse(page.is_visible("#printRecovery"))
        self.assertFalse(page.is_visible(".app-navbar"))
        page.emulate_media(media="screen")
        page.evaluate("window.dispatchEvent(new Event('pagehide'))")
        self.assertEqual(page.locator("#recoveryCodes code").count(), 0)
        context = self._new_context()
        self.addCleanup(context.close)
        other = context.new_page()
        other.goto(self._absolute_url(reverse("accounts:recovery_login")))
        other.fill('[name=username]', self.user.username)
        other.fill('[name=code]', code)
        other.click(".auth-submit-btn")
        self._slide(other)
        other.wait_for_url(self._absolute_url(reverse("accounts:profile")))


class PasskeyBrowserTests(BrowserLiveServerTestCase):
    def _absolute_url(self, path):
        return super()._absolute_url(path).replace("127.0.0.1", "localhost")

    def test_virtual_authenticator_registration_login_and_reauth(self):
        from accounts.models import Passkey

        page = self.page
        client = self.context.new_cdp_session(page)
        client.send("WebAuthn.enable")
        client.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
            "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True,
        }})
        user = self.user_model.objects.create_user(username="passkey_demo", password="StrongPass123!")
        self._login_via_form(page, user.username, "StrongPass123!")
        url = self._absolute_url(reverse("accounts:passkeys"))
        page.goto(url)
        page.fill("#reauthPassword", "StrongPass123!")
        page.click(".auth-submit-btn")
        page.fill("#passkeyName", "工作电脑")
        page.click("#passkeyRegister")
        page.wait_for_selector(".passkey-row")
        self.assertTrue(Passkey.objects.filter(user=user, name="工作电脑").exists())
        page.set_viewport_size({"width": 320, "height": 680})
        page.click(".passkey-row summary")
        page.fill(".passkey-row [name=name]", "备用电脑")
        with page.expect_navigation():
            page.click('.passkey-row button[value="rename"]')
        self.assertEqual(page.locator(".passkey-row strong").inner_text(), "备用电脑")
        page.set_viewport_size({"width": 1280, "height": 900})
        page.click("#navbarLogoutButton")
        page.click("#appConfirmOkBtn")
        page.click("#passkeyLogin")
        page.wait_for_url(self._absolute_url("/"))
        page.goto(url)
        page.click("#passkeyReauth")
        page.wait_for_selector(".passkey-row")
        self.assertEqual(page.url, url)
        self.assertIsNotNone(Passkey.objects.get(user=user).last_used_at)


class AssetAccessBrowserTests(BrowserLiveServerTestCase):
    def test_team_navigation_and_invites_on_narrow_screen(self):
        password = "StrongPass123!"
        owner = self.user_model.objects.create_user(username="lead", password=password)
        invitee = self.user_model.objects.create_user(username="teammate")
        team = Team.objects.create(owner=owner, name="研发团队")
        team.memberships.create(user=owner, role="owner")
        self._login_via_form(self.page, owner.username, password)
        page = self.page
        page.set_viewport_size({"width": 320, "height": 740})
        page.goto(self._absolute_url(reverse("totp:teams")))
        page.click('a[aria-label="研发团队 的成员"]')
        page.wait_for_selector("#inviteAccount", state="attached")
        page.click('a[href="#invite"]')
        page.fill("#inviteAccount", invitee.username)
        with page.expect_navigation():
            page.click(".invite-line button[type=submit]")
        page.wait_for_selector("[data-invite]")
        self.assertEqual(team.invitations.get().invitee, invitee)
        for route in ("team_assets", "one_time_team_audit", "team_audit", "list"):
            url = reverse("totp:list") + f"?space=team:{team.pk}" if route == "list" else reverse(
                f"totp:{route}", args=[team.pk]
            )
            with page.expect_navigation():
                page.click(f'.team-nav a[href="{url}"]')
            self.assertEqual(page.get_attribute('.team-nav a[aria-current="page"]', "href"), url)
            self.assertEqual(page.inner_text(".team-identity strong"), team.name)

    def test_member_loses_asset_without_losing_unrelated_rows(self):
        password = "StrongPass123!"
        owner = self.user_model.objects.create_user(username="owner", password=password)
        member = self.user_model.objects.create_user(username="operator", password=password)
        team = Team.objects.create(owner=owner, name="运维组")
        team.memberships.create(user=owner, role="owner")
        membership = team.memberships.create(user=member, role="member")
        asset = TeamAsset.objects.create(team=team, name="生产系统")
        secret = encrypt_str("JBSWY3DPEHPK3PXP")
        private = TOTPEntry.objects.create(user=owner, team=team, name="独立条目", asset=asset, secret_encrypted=secret)
        shared = TOTPEntry.objects.create(user=owner, team=team, name="通用条目", secret_encrypted=secret)
        self._login_via_form(self.page, owner.username, password)
        page = self.page
        edit = self._absolute_url(reverse("totp:team_asset_edit", args=[team.pk, asset.pk]))
        page.goto(edit)
        page.select_option("#assetAccess", "selected")
        page.select_option("#assetEditors", str(membership.pk))
        self.assertEqual(page.inner_text('label[for=assetEditors] .account-count'), "已选 1")
        with page.expect_navigation():
            page.click(".team-form-actions button[type=submit]")

        phone = self._new_context(viewport={"width": 390, "height": 844})
        self.addCleanup(phone.close)
        operator = phone.new_page()
        operator.set_default_timeout(10000)
        self._login_via_form(operator, member.username, password)
        details = reverse("totp:team_asset_entry_edit", args=[team.pk, asset.pk, private.pk])
        operator.goto(self._absolute_url(details))
        operator.fill('#assetEntryDetails [name=tags]', "值班")
        with operator.expect_navigation():
            operator.click('#assetEntryDetails button[type=submit]')
        private.refresh_from_db()
        self.assertEqual(private.tags, "值班")
        operator.goto(self._absolute_url(f"/?space=team:{team.pk}"))
        restricted = f'tr[data-id="{private.pk}"]'
        operator.wait_for_selector(restricted + " .copy-btn:enabled")
        self.assertEqual(operator.locator(".team-nav a").count(), 3)
        page.goto(edit)
        page.select_option("#assetAccess", "managers")
        self.assertTrue(page.is_disabled("#assetEditors"))
        self.assertFalse(page.is_visible('label[for=assetEditors] .account-count'))
        with page.expect_navigation():
            page.click(".team-form-actions button[type=submit]")
        operator.click("#manualRefreshBtn")
        operator.wait_for_selector(restricted, state="detached")
        operator.wait_for_selector(f'tr[data-id="{shared.pk}"] .copy-btn:enabled')
        self.assertEqual(operator.goto(self._absolute_url(details)).status, 404)

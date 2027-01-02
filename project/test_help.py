from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse

from totp.models import Team
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase

from .help_center import SECTIONS


class HelpPageTests(TestCase):
    @override_settings(EXTERNAL_TOOL_ENABLED=True)
    def test_public_index_has_unique_anchors_and_valid_destinations(self):
        url = reverse("help")
        self.assertEqual(url, "/help/")
        with self.assertNumQueries(0):
            page = self.client.get(url)
        self.assertEqual(page.status_code, 200)
        self.assertIn("no-store", page["Cache-Control"])
        self.assertEqual(self.client.head(url).status_code, 200)
        self.assertEqual(self.client.post(url).status_code, 405)
        ids = set()
        for slug, title, _, articles in SECTIONS:
            self.assertNotIn(slug, ids)
            ids.add(slug)
            self.assertContains(page, f'href="#{slug}"')
            for article, heading, summary, steps, tip, keywords, route, label in articles:
                with self.subTest(section=title, article=article):
                    self.assertRegex(article, r"^[a-z0-9-]+$")
                    self.assertNotIn(article, ids)
                    ids.add(article)
                    self.assertContains(page, f'id="{article}"', count=1)
                    self.assertContains(page, heading)
                    self.assertGreaterEqual(len(steps), 3)
                    if route:
                        self.assertTrue(label)
                        self.assertContains(page, f'href="{reverse(route)}')
        self.assertContains(page, 'href="/codes/?space=personal&amp;modal=add"')
        self.assertContains(self.client.get("/"), 'class="guide-actions"')
        self.assertContains(self.client.get(reverse("accounts:login")), 'class="footer-help"')
        self.assertContains(self.client.get(reverse("totp:external_totp_tool")), 'href="/help/#temporary-code"')

    @override_settings(EXTERNAL_TOOL_ENABLED=False)
    def test_disabled_generator_and_non_actionable_guest_links(self):
        url = reverse("help")
        page = self.client.get(url, {"q": "do-not-display-search-value"})
        self.assertNotContains(page, "do-not-display-search-value")
        self.assertNotContains(page, 'id="temporary-code"')
        self.assertNotContains(page, 'href="/otp/')
        self.assertContains(page, 'href="/login/"')
        self.assertContains(page, 'href="/recover/"')
        user = get_user_model().objects.create_user("guide_owner")
        self.client.force_login(user)
        page = self.client.get(url)
        self.assertNotContains(page, 'href="/login/"')
        self.assertNotContains(page, 'href="/recover/"')
        self.assertContains(page, 'href="/profile/#privacySettings"')
        self.assertContains(self.client.get(reverse("accounts:profile")), 'href="/help/#security"')
        self.assertContains(self.client.get(reverse("totp:list")), 'href="/help/#codes"')
        team = Team.objects.create(owner=user, name="帮助文档")
        team.memberships.create(user=user, role="owner")
        self.assertContains(self.client.get(reverse("totp:team_home", args=[team.pk])), 'href="/help/#teams"')


class HelpBrowserTests(BrowserLiveServerTestCase):
    def test_local_search_keyboard_links_and_empty_result(self):
        page = self.page
        page.goto("/help/?utm_source=test")
        page.keyboard.press("/")
        self.assertTrue(page.locator("#helpSearch").evaluate("el => el === document.activeElement"))
        page.keyboard.type("Google Authenticator")
        self.assertTrue(page.is_visible("#google-migration"))
        self.assertFalse(page.is_visible("#team-create"))
        self.assertNotIn("Authenticator", page.url)
        page.fill("#helpSearch", "Google 迁移码")
        page.keyboard.press("Enter")
        page.wait_for_selector("#google-migration[open]")
        page.click("#google-migration [data-copy-guide]")
        page.wait_for_function("window.__copiedText.endsWith('#google-migration')")
        self.assertEqual(page.evaluate("window.__copiedText"), self.live_server_url + "/help/#google-migration")
        page.fill("#helpSearch", "never-matches-a-guide")
        self.assertTrue(page.is_visible(".help-empty"))
        self.assertEqual(page.locator(".help-article:visible").count(), 0)
        page.click("#showAllHelp")
        self.assertTrue(page.is_visible("#team-create"))
        page.fill("#helpSearch", "恢复码")
        page.keyboard.press("Escape")
        self.assertEqual(page.input_value("#helpSearch"), "")

    def test_mobile_deep_link_and_category_navigation(self):
        page = self.page
        page.set_viewport_size({"width": 390, "height": 820})
        page.goto("/help/#team-groups")
        page.wait_for_selector("#team-groups[open]")
        page.wait_for_function("document.getElementById('helpJump').value === 'teams'")
        page.select_option("#helpJump", "backups")
        page.wait_for_url("**/help/#backups")
        page.locator("#google-migration summary").click()
        page.wait_for_selector("#google-migration[open]")
        page.click(".help-mobile a")
        page.locator(".help-popular a[href='#reset-password']").click()
        page.wait_for_selector("#reset-password[open]")
        page.click("#reset-password .help-actions a")
        page.wait_for_url("**/forgot/")

    def test_signed_in_reader_can_open_add_dialog(self):
        user = self.user_model.objects.create_user("guide_reader", password="SampleTest123!")
        page = self.page
        self._login_via_form(page, user.username, "SampleTest123!")
        page.goto("/help/#add-account")
        page.click("#add-account .help-actions a")
        page.wait_for_selector("#addModal.show")

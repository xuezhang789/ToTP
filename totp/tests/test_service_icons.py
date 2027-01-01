from django.urls import reverse
from django.utils import timezone

from totp.models import Team, TeamMembership, TOTPEntry
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase
from totp.utils import encrypt_str


class ServiceIconTests(BrowserLiveServerTestCase):
    def open_entries(self, services):
        user = self.user_model.objects.create_user(username="icon_demo", password="StrongPass123!")
        rows = {}
        for name, service in services.items():
            entry = TOTPEntry.objects.create(
                user=user, name=name, service=service, secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP")
            )
            rows[name] = self.page.locator(f'tr[data-id="{entry.pk}"] .token-identity')
        self._login_via_form(self.page, user.username, "StrongPass123!")
        self.page.wait_for_selector(".entry-name[title]")
        return rows

    def test_aliases_and_longest_service_name_preserve_original_label(self):
        cases = [
            ("gMaIl", "　", ".bi-google"),
            ("Google Mail", " ", ".bi-google"),
            ("谷歌邮箱", "：", ".bi-google"),
            ("Hotmail", " · ", ".bi-microsoft"),
            ("Office 365", "   ", ".bi-microsoft"),
            ("Amazon", " ", ".bi-amazon"),
            ("Amazon Web Services", " ", 'use[href$="#amazonwebservices"]'),
            ("Google Cloud", " ", 'use[href$="#googlecloud"]'),
            ("Twitter", " ", ".bi-twitter-x"),
            ("Notion", " ", 'use[href$="#notion"]'),
        ]
        rows = self.open_entries({name + sep + "工作账号": "" for name, sep, _ in cases})
        for service, separator, selector in cases:
            name = service + separator + "工作账号"
            with self.subTest(name=name):
                row = rows[name]
                label = row.locator(".entry-name")
                self.assertEqual(label.text_content(), name)
                self.assertEqual(label.inner_text(), f"{service}\n工作账号")
                icon = row.locator(selector)
                self.assertEqual(icon.count(), 1)
                if selector.startswith("use"):
                    self.page.wait_for_function("el => el.getBBox().width > 0", arg=icon.element_handle())

    def test_explicit_service_takes_priority_without_guessing_from_account(self):
        rows = self.open_entries({
            "Gmail 备用": "Outlook",
            "工作邮箱": "Gmail",
            "ＧＭａｉｌ：备用": "",
            "GitHub Copilot · 项目": "",
            "Google Cloud Platform 生产": "",
            "google.com.invalid 账号": "",
            "X": "",
            "Google Cloud": "",
            "gmailfake 账号": "",
            "alice@gmail.com": "",
        })
        self.assertEqual(rows["Gmail 备用"].locator(".bi-microsoft").count(), 1)
        self.assertEqual(rows["工作邮箱"].locator(".bi-google").count(), 1)
        self.assertEqual(rows["ＧＭａｉｌ：备用"].locator(".bi-google").count(), 1)
        self.assertEqual(rows["GitHub Copilot · 项目"].locator('use[href$="#githubcopilot"]').count(), 1)
        self.assertEqual(
            rows["Google Cloud Platform 生产"].locator(".entry-name b").inner_text(), "Google Cloud Platform",
        )
        self.assertEqual(rows["X"].locator(".bi-twitter-x").count(), 1)
        cloud = rows["Google Cloud"]
        self.assertEqual(cloud.locator('use[href$="#googlecloud"]').count(), 1)
        self.assertEqual(cloud.locator(".entry-name").inner_text(), "Google Cloud")
        for name in ("gmailfake 账号", "alice@gmail.com", "google.com.invalid 账号"):
            with self.subTest(name=name):
                self.assertEqual(rows[name].locator(".token-initial").text_content(), name[0].upper())

    def test_editing_replaces_svg_font_and_fallback_without_reload(self):
        row = self.open_entries({"工作邮箱": "Notion"})["工作邮箱"]
        page = self.page
        self.assertEqual(row.locator('use[href$="#notion"]').count(), 1)
        page.click(".token-toggle")
        for service in ("Gmail", "未知服务"):
            page.click(".rename-btn")
            page.fill('#renameForm [name="service"]', service)
            page.click("#renameSubmitBtn")
            row.locator(f'.entry-name[data-service="{service}"]').wait_for()
            page.wait_for_selector(".rename-btn:focus")
            self.assertEqual(row.locator("svg").count(), 0)
            self.assertEqual(row.locator(".bi-google").count(), int(service == "Gmail"))
        badge = row.locator(".token-initial")
        self.assertEqual(badge.text_content(), "工")
        self.assertIsNone(badge.get_attribute("data-service-tone"))

    def test_team_service_is_used_in_list_and_trash(self):
        user = self.user_model.objects.create_user(username="icon_owner", password="StrongPass123!")
        team = Team.objects.create(owner=user, name="Ops")
        TeamMembership.objects.create(team=team, user=user, role=TeamMembership.Role.OWNER)
        entry = TOTPEntry.objects.create(
            user=user, team=team, name="Google Cloud", service="Google", account="Cloud",
            secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )
        self._login_via_form(self.page, user.username, "StrongPass123!")
        self.page.goto(reverse("totp:list") + f"?space=team:{team.pk}")
        self.page.wait_for_selector(".token-initial.bi-google")
        self.assertEqual(self.page.locator(".entry-name").inner_text(), "Google\nCloud")
        TOTPEntry.all_objects.filter(pk=entry.pk).update(is_deleted=True, deleted_at=timezone.now())
        self.page.goto(reverse("totp:trash") + f"?space=team&team={team.pk}")
        self.page.wait_for_selector(".trash-name .token-initial.bi-google")
        self.assertEqual(self.page.locator(".entry-name").text_content(), "Google Cloud")

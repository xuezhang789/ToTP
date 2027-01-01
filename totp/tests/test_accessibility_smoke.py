from django.contrib.auth import get_user_model
from django.template.loader import render_to_string
from django.templatetags.static import static
from django.test import TestCase
from django.urls import reverse

from totp.models import TOTPEntry, Team, TeamMembership
from totp.utils import encrypt_str
from django.utils import timezone


class AccessibilitySmokeTests(TestCase):
    def setUp(self):
        user_model = get_user_model()
        self.user = user_model.objects.create_user(
            username="access",
            password="StrongPassword123!",
        )

    def test_anonymous_dashboard_has_primary_cta(self):
        response = self.client.get(reverse("dashboard"))
        self.assertEqual(response.status_code, 200)
        html = response.content.decode("utf-8")
        self.assertIn(f'href="{reverse("accounts:login")}"', html)
        self.assertIn(f'href="{reverse("accounts:signup")}"', html)
        self.assertIn('viewport-fit=cover', html)
        self.assertIn('name="theme-color"', html)
        self.assertIn('name="format-detection"', html)

    def test_only_load_styles_for_the_current_workspace(self):
        self.client.force_login(self.user)
        styles = {"codes", "account-sharing", "standalone"}
        for view, expected in (
            ("totp:list", {"codes"}),
            ("totp:one_time_audit", {"account-sharing"}),
            ("totp:trash", set()),
            ("accounts:profile", set()),
        ):
            with self.subTest(view=view):
                response = self.client.get(reverse(view))
                for name in styles:
                    href = static(f"css/{name}.css")
                    self.assertContains(response, f'href="{href}"', count=int(name in expected))

    def assert_page_brand(self, response):
        if response.wsgi_request.path == "/" and not response.wsgi_request.user.is_authenticated:
            self.assertContains(response, '<title>TOTP 在线动态验证码生成器 - 2FA 双重身份验证工具 | totp.pro</title>', count=1)
        else:
            self.assertContains(response, ' · totp.pro</title>', count=1)
        self.assertContains(response, 'rel="icon" type="image/svg+xml"', count=1)
        self.assertContains(response, 'class="navbar-brand app-navbar-brand"', count=1)
        self.assertContains(response, 'class="app-wordmark"', count=1)
        self.assertContains(response, 'aria-label="totp.pro，返回首页"', count=2)
        self.assertContains(response, 'totp<span>.pro</span>', count=2)
        self.assertContains(response, render_to_string("_wordmark.html"), count=1, html=True)
        self.assertContains(response, f'© {timezone.localdate().year} <span>TOTP 管理平台</span>')
        self.assertContains(response, '<a class="footer-home" href="/">返回首页</a>', count=1, html=True)

    def test_public_pages_share_brand_footer(self):
        for name in ("dashboard", "accounts:login", "accounts:signup", "accounts:password_reset"):
            with self.subTest(page=name):
                self.assert_page_brand(self.client.get(reverse(name)))

    def test_account_and_workspace_brand(self):
        self.client.force_login(self.user)
        team = Team.objects.create(owner=self.user, name="Alpha")
        TeamMembership.objects.create(team=team, user=self.user, role=TeamMembership.Role.OWNER)
        for url in (
            reverse("accounts:profile"),
            reverse("accounts:reauth"),
            reverse("totp:list") + "?space=personal",
            reverse("totp:list") + f"?space=team:{team.pk}",
            reverse("totp:teams"),
            reverse("totp:team_home", args=[team.pk]),
            reverse("totp:team_assets", args=[team.pk]),
            reverse("totp:team_audit", args=[team.pk]),
            reverse("totp:trash"),
        ):
            with self.subTest(url=url):
                self.assert_page_brand(self.client.get(url))

    def test_brand_variants(self):
        icon = render_to_string("_brand.html", {"variant": "icon"}).strip()
        name = render_to_string("_brand.html", {"variant": "wordmark"}).strip()
        self.assertTrue(icon.startswith("<svg"))
        self.assertTrue(icon.endswith("</svg>"))
        self.assertHTMLEqual(name, '<span class="brand-name">totp<span>.pro</span></span>')
        self.assertHTMLEqual(render_to_string("_brand.html"), icon + name)

    def test_list_page_modals_have_aria_labels(self):
        self.client.force_login(self.user)
        TOTPEntry.objects.create(
            user=self.user,
            name="GitHub",
            secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )
        response = self.client.get(reverse("totp:list"))
        self.assertEqual(response.status_code, 200)
        html = response.content.decode("utf-8")

        self.assertIn('id="shareLinkModal"', html)
        self.assertIn('aria-labelledby="shareLinkModalLabel"', html)
        self.assertIn('id="shareLinkModalLabel"', html)
        self.assertIn('id="shareLinkResult"', html)
        self.assertIn('id="shareLinkUrl"', html)
        self.assertIn('id="shareLinkCopyBtn"', html)

        self.assertIn('id="exportEncryptedModal"', html)
        self.assertIn('aria-labelledby="exportEncryptedModalLabel"', html)
        self.assertIn('id="exportEncryptedModalLabel"', html)

        self.assertIn('id="renameModal"', html)
        self.assertIn('aria-labelledby="renameModalLabel"', html)
        self.assertIn('aria-label="复制验证码"', html)
        self.assertIn('aria-label="生成限时分享链接"', html)
        self.assertIn("筛选与切换", html)

    def test_add_and_group_modals_have_aria_labels(self):
        self.client.force_login(self.user)
        response = self.client.get(reverse("dashboard"))
        self.assertEqual(response.status_code, 200)
        html = response.content.decode("utf-8")
        self.assertIn('id="searchForm"', html)
        self.assertIn('id="totpTable"', html)
        self.assertIn(reverse("totp:teams"), html)
        self.assertIn(reverse("totp:trash"), html)
        self.assertIn(reverse("totp:one_time_audit"), html)
        self.assertIn('id="addModal"', html)
        self.assertIn('aria-labelledby="addModalLabel"', html)
        self.assertIn('id="addModalLabel"', html)

        response = self.client.get(reverse("totp:list"))
        html = response.content.decode("utf-8")
        self.assertIn('id="addGroupModal"', html)
        self.assertIn('aria-labelledby="addGroupModalLabel"', html)
        self.assertIn('id="addGroupModalLabel"', html)

    def test_team_page_has_single_rename_modal(self):
        self.client.force_login(self.user)
        team = Team.objects.create(owner=self.user, name="Alpha Team")
        TeamMembership.objects.create(team=team, user=self.user, role=TeamMembership.Role.OWNER)

        response = self.client.get(reverse("totp:team_home", args=[team.id]))
        self.assertEqual(response.status_code, 200)
        html = response.content.decode("utf-8")
        self.assertIn('id="renameTeamModal"', html)
        self.assertIn('aria-labelledby="renameTeamModalLabel"', html)
        self.assertIn('id="teamActionsOffcanvas"', html)
        self.assertIn(reverse("totp:team_rename", args=[team.id]), html)

    def test_download_links_opt_out_of_nav_busy_feedback(self):
        self.client.force_login(self.user)
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()

        export_response = self.client.get(
            reverse("totp:export_download") + f"?kind=plain&return={reverse('totp:list')}"
        )
        self.assertEqual(export_response.status_code, 200)
        export_html = export_response.content.decode("utf-8")
        self.assertContains(export_response, static("css/standalone.css"), count=1)
        self.assertIn('data-app-no-nav="1"', export_html)
        self.assertIn('hidden aria-hidden="true"', export_html)

        audit_response = self.client.get(reverse("totp:one_time_audit"))
        self.assertEqual(audit_response.status_code, 200)
        self.assertIn('data-app-no-nav="1"', audit_response.content.decode("utf-8"))

        team = Team.objects.create(owner=self.user, name="Export Team")
        TeamMembership.objects.create(team=team, user=self.user, role=TeamMembership.Role.OWNER)
        team_audit_response = self.client.get(reverse("totp:team_audit", args=[team.id]))
        self.assertEqual(team_audit_response.status_code, 200)
        self.assertIn('data-app-no-nav="1"', team_audit_response.content.decode("utf-8"))

import base64
import json
import re
import secrets
from urllib.parse import urlsplit

from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import resolve, reverse


class PublicSearchTests(TestCase):
    def assert_private(self, response, html=False):
        self.assertIn("noindex", response["X-Robots-Tag"])
        self.assertIn("no-store", response["Cache-Control"])
        if html:
            head = response.content.decode().partition("</head>")[0]
            self.assertIn('name="robots" content="noindex', head)
            for tag in (
                'rel="canonical"',
                'property="og:',
                "application/ld+json",
                'name="description"',
            ):
                self.assertNotIn(tag, head)

    @override_settings(ALLOWED_HOSTS=["www.totp.pro", "totp.pro"])
    def test_public_metadata_uses_clean_main_domain(self):
        page = self.client.get("/?utm_source=campaign", HTTP_HOST="www.totp.pro", secure=True)
        self.assertNotIn("X-Robots-Tag", page)
        self.assertContains(page, 'rel="canonical" href="https://totp.pro/"', count=1)
        self.assertContains(page, 'property="og:url" content="https://totp.pro/"')
        self.assertContains(page, '<h1 id="welcome-title">TOTP 动态验证码</h1>', count=1)
        self.assertContains(page, "<title>", count=1)
        self.assertContains(
            page, '<meta name="robots" content="index, follow, max-image-preview:large">'
        )
        self.assertContains(page, "<h2>个人空间</h2>")
        self.assertContains(page, "<h2>团队空间</h2>")
        self.assertNotContains(page, "bootstrap-icons.min.css")
        self.assertContains(page, 'name="description"', count=1)
        self.assertNotContains(page, "campaign")
        self.assertNotContains(page, "noindex")
        self.assertNotContains(page, "password_toggle.")
        data = re.search(
            r'<script type="application/ld\+json"[^>]*>(.*?)</script>', page.content.decode(), re.S
        )
        website = json.loads(data[1])
        self.assertEqual(website["@type"], "WebSite")
        self.assertEqual(website["url"], "https://totp.pro/")
        self.assertEqual(website["name"], "totp.pro")
        self.assertIn("Cookie", page["Vary"])
        app = website["mainEntity"]
        self.assertEqual(app["@type"], "WebApplication")
        self.assertEqual(app["url"], website["url"])
        self.assertEqual(app["name"], website["name"])
        self.assertNotIn("offers", app)
        self.assertNotIn("aggregateRating", app)

    def test_homepage_is_readable_without_script_or_crawler_specific_content(self):
        browser = self.client.get("/")
        html = browser.content.decode()
        head, body = html.split("</head>")
        title = re.search(r"<title>([^<]+)</title>", head)[1]
        tags = dict(re.findall(r'<meta (?:property|name)="([^"]+)" content="([^"]+)"', head))
        for platform in ("og", "twitter"):
            self.assertEqual(tags[platform + ":title"], title)
            self.assertEqual(tags[platform + ":description"], tags["description"])
        self.assertEqual(tags["og:image"], tags["twitter:image"])
        for word in ("TOTP", "2FA", "双重身份验证", "totp.pro"):
            self.assertIn(word, title)
            self.assertIn(word, tags["description"])
        self.assertNotRegex(head, r"\d{3} \d{3}")
        self.assertIn("多设备同步", body)
        self.assertIn("共享动态验证码", body)
        for agent in ("Googlebot", "bingbot"):
            page = self.client.get("/", HTTP_USER_AGENT=agent)
            self.assertEqual(page.status_code, 200)
            self.assertEqual(
                re.sub(r'nonce="[^"]*"', "", html),
                re.sub(r'nonce="[^"]*"', "", page.content.decode()),
            )

    def test_sitemap_only_advertises_available_guest_pages(self):
        for enabled in (False, True):
            with self.subTest(enabled=enabled), override_settings(EXTERNAL_TOOL_ENABLED=enabled):
                response = self.client.get("/sitemap.xml")
                self.assertTrue(response["Content-Type"].startswith("application/xml"))
                expected = ["https://totp.pro/"]
                if enabled:
                    expected.append("https://totp.pro/totp/generator/")
                entries = "".join(f"<url><loc>{url}</loc></url>" for url in expected)
                self.assertXMLEqual(
                    response.content.decode(),
                    f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{entries}</urlset>',
                )
                for url in expected:
                    page = self.client.get(urlsplit(url).path)
                    self.assertContains(page, f'rel="canonical" href="{url}"')
                    self.assertNotIn("X-Robots-Tag", page)
                self.assertEqual(
                    self.client.head("/totp/generator/").status_code, 200 if enabled else 404
                )
                if not enabled:
                    self.assertNotContains(self.client.get("/"), "/totp/generator/")
                    self.assertEqual(self.client.get("/totp/external/tool/").status_code, 404)

    @override_settings(EXTERNAL_TOOL_ENABLED=True)
    def test_home_and_navigation_link_to_teams_and_temporary_codes(self):
        teams = reverse("totp:teams")
        tool = reverse("totp:external_totp_tool")
        login = reverse("accounts:login") + "?next=" + teams
        home = self.client.get("/")
        # 单独检查顶部导航，避免首页下方的快捷入口掩盖导航缺失。
        nav = home.content.decode().partition("</nav>")[0]
        self.assertIn(f'href="{login}"', nav)
        self.assertContains(home, f'href="{login}"', count=2)
        self.assertContains(home, f'href="{tool}"', count=2)
        self.assertRedirects(self.client.get(teams), login)
        self.assertContains(self.client.get(login), f'name="next" value="{teams}"')
        self.assertContains(self.client.get(tool), f'href="{tool}" aria-current="page"')
        with override_settings(EXTERNAL_TOOL_ENABLED=False):
            nav = self.client.get("/").content.decode().partition("</nav>")[0]
            self.assertIn(f'href="{login}"', nav)
            self.assertNotIn(tool, nav)

        # 尚未加入团队也应能从工作台创建团队或查看邀请。
        self.client.force_login(get_user_model().objects.create_user(username="new-member"))
        for path in ("/", teams, tool):
            page = self.client.get(path)
            nav = page.content.decode().partition("</nav>")[0]
            self.assertIn(f'href="{teams}"', nav.partition('id="nav"')[0])
            self.assertContains(page, f'href="{tool}"')
        self.assertRedirects(self.client.get(login), teams)
        with override_settings(EXTERNAL_TOOL_ENABLED=False):
            self.assertNotContains(self.client.get("/"), tool)
            self.assertNotContains(self.client.get(teams), tool)

    def test_robots_and_icon(self):
        rules = self.client.get("/robots.txt")
        self.assertContains(rules, "Sitemap: https://totp.pro/sitemap.xml")
        self.assertContains(rules, "Disallow: /totp/link/")
        self.assertNotContains(rules, "Disallow: /auth/\n")
        self.assertRedirects(self.client.get("/favicon.ico"), "/favicon.svg", status_code=301)
        icon = self.client.get("/favicon.svg")
        self.assertEqual(icon["Content-Type"], "image/svg+xml")
        self.assertContains(icon, '<svg class="brand-icon" xmlns="http://www.w3.org/2000/svg"')

    @override_settings(EXTERNAL_TOOL_ENABLED=True, EXTERNAL_TOOL_ALLOW_SECRET_PREFILL=False)
    def test_legacy_links_only_forward_valid_options(self):
        for path in ("/totp/external/tool", "/totp/external/tool/", "/totp/generator"):
            response = self.client.get(path + "?digits=8&period=45&secret=private&otp=private")
            self.assertRedirects(response, "/totp/generator/?digits=8&period=45", status_code=301)
            self.assertEqual(response["Referrer-Policy"], "strict-origin")
        response = self.client.get("/totp/generator/?secret=private")
        self.assert_private(response, html=True)
        self.assertNotContains(response, 'value="private"')
        self.assertRedirects(
            self.client.get("/totp/external/tool/?digits=123456"),
            "/totp/generator/",
            status_code=301,
        )

    def test_post_aliases_keep_original_view_and_method(self):
        for old, new in (
            ("/auth/reauth/api", "/auth/api/reauth/"),
            ("/auth/reauth/google", "/auth/api/reauth/google/"),
            ("/auth/google/onetap", "/auth/api/google/one-tap/"),
            ("/auth/captcha/", "/auth/api/captcha/"),
            ("/totp/external/otp/", "/totp/api/generate/"),
        ):
            with self.subTest(old=old):
                self.assertIs(resolve(old).func, resolve(new).func)
                self.assertEqual(reverse(resolve(new).view_name), new)
        self.assertEqual(
            self.client.post("/auth/captcha/", {}).json(), {"error": "invalid_request"}
        )
        with override_settings(EXTERNAL_TOOL_ENABLED=True):
            key = base64.b32encode(secrets.token_bytes(10)).decode()
            self.assertEqual(
                self.client.post("/totp/external/otp/", {"secret": key}).status_code, 200
            )

    def test_private_pages_and_errors_do_not_advertise_content(self):
        for path in (
            "/auth/login/",
            "/auth/signup/",
            "/auth/password-reset/",
            "/?q=personal",
            "/totp/link/invalid/",
            "/totp/teams/",
            "/missing/",
            reverse("admin:login") if settings.ADMIN_PATH else "/admin/login/",
        ):
            with self.subTest(path=path):
                self.assert_private(
                    self.client.get(path), html=path.startswith("/auth/") or path.startswith("/?")
                )
        self.client.force_login(get_user_model().objects.create_user(username="seo-check"))
        for path in (
            "/",
            "/totp/list/",
            "/totp/teams/",
            "/totp/trash/",
            "/auth/profile/",
            "/totp/share/one-time/audit/",
        ):
            with self.subTest(path=path):
                page = self.client.get(path)
                self.assertEqual(page.status_code, 200)
                self.assert_private(page, html=True)
                if path == "/":
                    self.assertContains(page, "添加第一个 TOTP 动态验证码")
                    self.assertNotContains(page, 'name="twitter:')
                    self.assertNotIn("seo-check", page.content.decode().partition("</head>")[0])
        self.assert_private(self.client.get("/totp/api/tokens/"))
        self.assert_private(self.client.get("/", HTTP_X_REQUESTED_WITH="entry-search"))

    def test_login_returns_to_safe_workspace(self):
        self.client.force_login(get_user_model().objects.create_user(username="return-test"))
        for target in (
            "/auth/login",
            "/auth/signup/",
            "/auth/logout/",
            "/totp/link/private/",
            "/totp/generator/?secret=private",
            "https://example.org",
        ):
            self.assertEqual(self.client.get("/auth/login/", {"next": target}).url, "/")
        path = "/totp/list/?space=teams&page=2"
        self.assertEqual(self.client.get("/auth/login/", {"next": path}).url, path)

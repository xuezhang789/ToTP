import base64
import json
import re
import secrets
from urllib.parse import urlsplit

from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse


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
                    expected.append("https://totp.pro/otp/")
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
                    self.client.head("/otp/").status_code, 200 if enabled else 404
                )
                if not enabled:
                    self.assertNotContains(self.client.get("/"), "/otp/")
                    self.assertEqual(self.client.get("/otp").status_code, 404)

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
        for prefix in ("/s/", "/reset/", "/api/"):
            self.assertContains(rules, f"Disallow: {prefix}")
        self.assertNotContains(rules, "Disallow: /login/")
        self.assertRedirects(self.client.get("/favicon.ico"), "/favicon.svg", status_code=301)
        icon = self.client.get("/favicon.svg")
        self.assertEqual(icon["Content-Type"], "image/svg+xml")
        self.assertContains(icon, '<svg class="brand-icon" xmlns="http://www.w3.org/2000/svg"')

    @override_settings(EXTERNAL_TOOL_ENABLED=True, EXTERNAL_TOOL_ALLOW_SECRET_PREFILL=False)
    def test_generator_without_final_slash_only_forwards_valid_options(self):
        response = self.client.get("/otp?digits=8&period=45&secret=private&otp=private")
        self.assertRedirects(response, "/otp/?digits=8&period=45", status_code=301)
        self.assertEqual(response["Referrer-Policy"], "strict-origin")
        response = self.client.get("/otp/?secret=private")
        self.assert_private(response, html=True)
        self.assertNotContains(response, 'value="private"')
        self.assertRedirects(self.client.get("/otp?digits=123456"), "/otp/", status_code=301)

    @override_settings(EXTERNAL_TOOL_ENABLED=True)
    def test_short_api_paths(self):
        self.assertEqual(
            self.client.post("/api/captcha/", {}).json(), {"error": "invalid_request"}
        )
        key = base64.b32encode(secrets.token_bytes(10)).decode()
        self.assertEqual(self.client.post("/api/generate/", {"secret": key}).status_code, 200)

    def test_private_pages_and_errors_do_not_advertise_content(self):
        for path in (
            "/login/",
            "/signup/",
            "/forgot/",
            "/?q=personal",
            "/s/invalid/",
            "/teams/",
            "/missing/",
            reverse("admin:login") if settings.ADMIN_PATH else "/admin/login/",
        ):
            with self.subTest(path=path):
                self.assert_private(
                    self.client.get(path), html=path in {"/login/", "/signup/", "/forgot/", "/?q=personal"}
                )
        self.client.force_login(get_user_model().objects.create_user(username="seo-check"))
        for path in (
            "/",
            "/codes/",
            "/teams/",
            "/trash/",
            "/profile/",
            "/links/",
        ):
            with self.subTest(path=path):
                page = self.client.get(path)
                self.assertEqual(page.status_code, 200)
                self.assert_private(page, html=True)
                if path == "/":
                    self.assertContains(page, "添加第一个 TOTP 动态验证码")
                    self.assertNotContains(page, 'name="twitter:')
                    self.assertNotIn("seo-check", page.content.decode().partition("</head>")[0])
        self.assert_private(self.client.get("/api/tokens/"))
        self.assert_private(self.client.get("/", HTTP_X_REQUESTED_WITH="entry-search"))

    def test_login_returns_to_safe_workspace(self):
        self.client.force_login(get_user_model().objects.create_user(username="return-test"))
        for target in (
            "/login",
            "/signup/",
            "/logout/",
            "/s/private/",
            "/otp/?secret=private",
            "https://example.org",
        ):
            self.assertEqual(self.client.get("/login/", {"next": target}).url, "/")
        path = "/codes/?space=teams&page=2"
        self.assertEqual(self.client.get("/login/", {"next": path}).url, path)

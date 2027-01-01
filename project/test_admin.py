from datetime import timedelta
from io import StringIO
from unittest import skipUnless
from unittest.mock import patch

from django.conf import settings
from django.contrib import admin
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import Client, TestCase, override_settings
from django.urls import Resolver404, resolve, reverse
from django.utils import timezone

from accounts.admin_totp import consume_code, seal_secret
from accounts.models import AdminTOTP, AuthAudit
from accounts.tests.captcha_helpers import PuzzleFixture
from totp.utils import totp_code_base32


@skipUnless(settings.ADMIN_PATH, "管理后台未挂载")
@override_settings(
    ADMIN_TOTP_ENABLED=False,
    PASSWORD_HASHERS=["django.contrib.auth.hashers.MD5PasswordHasher"],
    ADMIN_LOGIN_FAILURE_LIMIT=5, ADMIN_LOGIN_IP_RATE_LIMIT=20, ADMIN_LOGIN_WINDOW_SECONDS=900,
)
class AdminLoginBase(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_superuser("manager", "manager@example.org", "test-pass")
        self.login = reverse("admin:login")
        self.index = reverse("admin:index")
        self.puzzle = PuzzleFixture()
        self.enterContext(patch("accounts.captcha._puzzle", self.puzzle))

    def ticket(self, scene="admin_login"):
        url = reverse("admin:captcha" if scene == "admin_login" else "accounts:captcha")
        challenge = self.client.post(url, {"action": "issue", "scene": scene}).json()["challenge"]
        return self.client.post(url, {
            "action": "verify", "scene": scene, "challenge": challenge, "position": self.puzzle.position,
        }).json()["ticket"]

    def submit(self, *, ip="127.0.0.1", **fields):
        data = {"username": self.user.username, "password": "test-pass", **fields}
        if "captcha_ticket" not in fields:
            data["captcha_ticket"] = self.ticket()
        return self.client.post(self.login, data, REMOTE_ADDR=ip)


class AdminLoginTests(AdminLoginBase):
    def test_puzzles_are_isolated_from_frontend_and_other_sessions(self):
        data = {"action": "issue", "scene": "admin_login"}
        self.assertEqual(self.client.post(reverse("accounts:captcha"), data).status_code, 400)
        data["scene"] = "login"
        self.assertEqual(self.client.post(reverse("admin:captcha"), data).status_code, 400)
        ticket = self.ticket()
        other = Client()
        self.assertEqual(other.post(self.login, {
            "username": self.user.username, "password": "test-pass", "captcha_ticket": ticket,
        }).status_code, 400)
        self.assertRedirects(self.submit(captcha_ticket=ticket), self.index)

    def test_routes_and_csrf(self):
        self.assertEqual(self.client.get(reverse("admin:totp")).status_code, 404)
        self.assertEqual(self.index, f"/{settings.ADMIN_PATH}/")
        self.assertEqual(self.login, self.index + "login/")
        for path in ("/admin", "/admin/", "/admin/login/"):
            self.assertEqual(self.client.get(path).status_code, 404)
        for path in ("/robots.txt", "/sitemap.xml", reverse("accounts:login")):
            self.assertNotContains(self.client.get(path), self.index)
        self.assertContains(self.client.get(self.login), 'data-captcha="admin_login"')
        for path in (self.login, reverse("admin:captcha")):
            self.assertEqual(Client(enforce_csrf_checks=True).post(path).status_code, 403)

    def test_named_routes_are_short_and_round_trip(self):
        sample = {"app_label": "auth", "content_type_id": 1, "object_id": "12", "id": "12"}
        for route in admin.site.get_urls():
            if not route.name:
                continue
            name = f"admin:{route.name}"
            with self.subTest(name=name):
                kwargs = {key: sample[key] for key in route.pattern.regex.groupindex}
                url = reverse(name, kwargs=kwargs)
                self.assertTrue(url.startswith(self.index))
                self.assertLessEqual(len(url.strip("/").split("/")), 2)
                match = resolve(url)
                self.assertEqual(match.view_name, name)
                self.assertEqual(match.captured_kwargs, kwargs)

    def test_model_navigation_related_fields_and_legacy_paths(self):
        self.assertRedirects(self.submit(), self.index)
        user_url = reverse("admin:auth_user_change", args=[self.user.pk])
        password_url = reverse("admin:auth_user_password_change", args=[self.user.pk])
        response = self.client.get(user_url)
        self.assertContains(response, f'href="{password_url}"')
        self.assertNotContains(response, "../password/")
        self.assertContains(response, reverse("admin:auth_user_history", args=[self.user.pk]))
        self.assertContains(self.client.get(password_url), user_url)
        form = self.client.get(reverse("admin:totp_team_add"))
        self.assertContains(form, reverse("admin:autocomplete"))
        self.assertContains(form, reverse("admin:auth_user_change", args=["__fk__"]))
        for old in ("auth/user/", "auth/user/1/change/", "security/totp/", "login/captcha/", "login/totp/"):
            with self.subTest(path=old):
                with self.assertRaises(Resolver404):
                    resolve(self.index + old)
                self.assertEqual(Client().get(self.index + old).status_code, 404)
                self.assertEqual(self.client.get(self.index + old).status_code, 404)

    def test_ticket_is_required_scoped_and_single_use(self):
        public = self.ticket("login")
        private = self.ticket()
        with patch("django.contrib.auth.forms.authenticate") as authenticate:
            for ticket in ("", public):
                self.assertEqual(self.submit(captcha_ticket=ticket).status_code, 400)
            authenticate.assert_not_called()
        self.assertEqual(self.client.post(reverse("accounts:login"), {
            "username": self.user.username, "password": "test-pass", "captcha_ticket": private,
        }).status_code, 400)
        self.assertEqual(self.submit(password="bad", captcha_ticket=private).status_code, 200)
        self.assertEqual(self.submit(captcha_ticket=private).status_code, 400)
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_staff_frontend_session_requires_admin_login_and_rotates(self):
        self.client.post(reverse("accounts:login"), {
            "username": self.user.username, "password": "test-pass", "captcha_ticket": self.ticket("login"),
        })
        previous = self.client.session.session_key
        self.assertEqual(self.client.session["_auth_user_id"], str(self.user.pk))
        target = reverse("admin:auth_user_changelist")
        self.assertRedirects(self.client.get(target), f"{self.login}?next={target}")
        self.assertRedirects(self.submit(next=target), target)
        self.assertNotEqual(previous, self.client.session.session_key)
        self.assertRedirects(self.client.get(self.login), self.index)
        self.client.post(reverse("admin:logout"))
        self.assertNotIn("admin_verified_user", self.client.session)

    def test_nonstaff_denied_and_external_redirect_ignored(self):
        get_user_model().objects.create_user("member", password="test-pass")
        self.assertEqual(self.submit(username="member").status_code, 200)
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertRedirects(self.submit(next="https://example.org/"), self.index)

    def test_account_lock_starts_at_threshold_and_expires(self):
        start = timezone.now()
        with patch("django.utils.timezone.now", return_value=start):
            for _ in range(4):
                self.assertEqual(self.submit(password="bad").status_code, 200)
        with patch("django.utils.timezone.now", return_value=start + timedelta(seconds=600)):
            self.assertEqual(self.submit(username=self.user.email.upper(), password="bad").status_code, 200)
        with patch("django.utils.timezone.now", return_value=start + timedelta(seconds=1000)):
            blocked = self.submit(ip="192.0.2.12")
            self.assertEqual(blocked.status_code, 429)
            self.assertEqual(blocked["Retry-After"], "500")
            self.assertNotIn("_auth_user_id", self.client.session)
        with patch("django.utils.timezone.now", return_value=start + timedelta(seconds=1500)):
            self.assertRedirects(self.submit(), self.index)
        events = AuthAudit.objects.filter(metadata__scope="admin")
        self.assertEqual(events.filter(status="failed").count(), 5)
        self.assertEqual(events.filter(status="rate_limited").count(), 1)
        self.assertEqual(events.filter(status="success").count(), 1)

    @override_settings(ADMIN_LOGIN_FAILURE_LIMIT=2)
    def test_success_resets_account_failures(self):
        for _ in range(2):
            self.assertEqual(self.submit(password="bad").status_code, 200)
            self.assertRedirects(self.submit(), self.index)
            self.client.logout()

    @override_settings(ADMIN_LOGIN_IP_RATE_LIMIT=2)
    def test_admin_ip_and_puzzle_limits_do_not_block_normal_login(self):
        for identifier in ("one", "two"):
            self.assertEqual(self.submit(username=identifier).status_code, 200)
        self.assertEqual(self.submit().status_code, 429)
        for _ in range(12):
            self.ticket()
        self.assertEqual(self.client.post(reverse("admin:captcha"), {
            "action": "issue", "scene": "admin_login",
        }).status_code, 429)
        user = get_user_model().objects.create_user("member", password="test-pass")
        response = self.client.post(reverse("accounts:login"), {
            "username": user.username, "password": "test-pass", "captcha_ticket": self.ticket("login"),
        })
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.session["_auth_user_id"], str(user.pk))


@override_settings(ADMIN_TOTP_ENABLED=True)
class AdminTOTPTests(AdminLoginBase):
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

    def setUp(self):
        super().setUp()
        self.url = reverse("admin:totp")
        self.now = timezone.now()
        self.enterContext(patch("django.utils.timezone.now", return_value=self.now))
        self.code = totp_code_base32(self.secret, timestamp=self.now.timestamp())[0]
        self.device = AdminTOTP.objects.create(
            user=self.user, secret_encrypted=seal_secret(self.user.pk, self.secret), last_step=0,
        )

    def verify(self, code, **fields):
        token = self.client.session["admin_totp_pending"]["token"]
        return self.client.post(self.url, {"code": code, "token": token, **fields})

    def test_tabs_and_explicit_cancel(self):
        self.assertRedirects(self.submit(), self.url)
        first = self.client.get(self.url).context["token"]
        self.client.get(self.login)
        self.assertEqual(self.client.get(self.url).context["token"], first)
        self.assertRedirects(self.submit(), self.url)
        self.assertEqual(self.verify(self.code, token=first).status_code, 409)
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertRedirects(self.verify("", action="cancel"), self.login)
        self.assertNotIn("admin_totp_pending", self.client.session)
        self.assertRedirects(self.submit(), self.url)
        self.assertRedirects(self.verify(self.code), self.index)

    @override_settings(ADMIN_LOGIN_IP_RATE_LIMIT=2)
    def test_second_step_ip_window_is_fixed_and_does_not_restart_at_limit(self):
        self.submit()
        self.assertEqual(self.verify("bad").status_code, 400)
        with patch("django.utils.timezone.now", return_value=self.now + timedelta(seconds=60)):
            self.assertEqual(self.verify("bad").status_code, 400)
            limited = self.verify("bad")
        self.assertEqual(limited.status_code, 429)
        self.assertEqual(limited["Retry-After"], "840")
        self.assertNotIn("admin_totp_pending", self.client.session)
        self.assertNotContains(limited, 'name="code"', status_code=429)

    def test_password_alone_does_not_log_in_and_code_is_single_use(self):
        target = reverse("admin:auth_user_changelist")
        self.assertRedirects(self.submit(next=target), self.url)
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertEqual(self.client.get(target).status_code, 302)
        self.assertFalse(AuthAudit.objects.filter(status="success").exists())
        self.assertEqual(Client(enforce_csrf_checks=True).post(self.url).status_code, 403)
        self.assertRedirects(Client().post(self.url, {"code": self.code}), self.login)
        page = self.client.get(self.url)
        self.assertIn("no-store", page["Cache-Control"])
        self.assertNotContains(page, self.secret)
        self.assertNotIn(self.secret, str(dict(self.client.session)))
        self.assertEqual(self.verify("bad").status_code, 400)
        self.assertRedirects(self.verify(self.code, next="/"), target)
        self.assertNotIn("admin_totp_pending", self.client.session)
        self.assertTrue(AuthAudit.objects.filter(status="success", metadata__totp=True).exists())
        self.client.logout()
        self.assertRedirects(self.submit(), self.url)
        self.assertEqual(self.verify(self.code).status_code, 400)
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_password_only_session_and_old_device_session_are_denied(self):
        with override_settings(ADMIN_TOTP_ENABLED=False):
            self.assertRedirects(self.submit(), self.index)
        self.assertEqual(self.client.get(self.index).status_code, 302)
        self.assertRedirects(self.submit(), self.url)
        self.assertRedirects(self.verify(self.code), self.index)
        self.device.delete()
        self.assertEqual(self.client.get(self.index).status_code, 302)
        self.assertContains(self.submit(), "尚未绑定")
        self.assertNotIn("admin_totp_pending", self.client.session)

    def test_challenge_expires_and_password_or_permission_changes_invalidate_it(self):
        self.assertRedirects(self.submit(), self.url)
        with patch("django.utils.timezone.now", return_value=self.now + timedelta(seconds=180)):
            self.assertRedirects(self.verify(self.code), self.login)
        self.submit()
        self.user.set_password("different")
        self.user.save()
        self.assertRedirects(self.verify(self.code), self.login)
        self.assertRedirects(self.submit(password="different"), self.url)
        self.user.is_staff = False
        self.user.save()
        self.assertRedirects(self.verify(self.code), self.login)
        self.assertNotIn("_auth_user_id", self.client.session)

    @override_settings(ADMIN_LOGIN_FAILURE_LIMIT=2)
    def test_totp_limit_survives_new_password_step_and_does_not_affect_public_login(self):
        for _ in range(2):
            self.assertRedirects(self.submit(), self.url)
            self.assertEqual(self.verify("invalid").status_code, 400)
        self.assertRedirects(self.submit(), self.url)
        limited = self.verify(self.code)
        self.assertEqual(limited.status_code, 429)
        self.assertEqual(limited["Retry-After"], "900")
        member = get_user_model().objects.create_user("member", password="test-pass")
        for user in (member, self.user):
            self.client.logout()
            self.assertEqual(self.client.post(reverse("accounts:login"), {
                "username": user.username, "password": "test-pass", "captcha_ticket": self.ticket("login"),
            }).status_code, 302)
            self.assertEqual(self.client.session["_auth_user_id"], str(user.pk))
            self.assertEqual(self.client.get(self.index).status_code, 302)

    def test_secret_bound_to_user_and_corrupt_data_rejected(self):
        self.device.secret_encrypted = seal_secret(self.user.pk + 1, self.secret)
        self.assertFalse(consume_code(self.device, self.code))
        self.device.secret_encrypted = "unreadable"
        self.assertFalse(consume_code(self.device, self.code))

    def test_setup_requires_interactive_confirmation_and_replacement_is_atomic(self):
        command = "accounts.management.commands.setup_admin_totp"
        with self.assertRaises(CommandError):
            call_command("setup_admin_totp", self.user.username)
        with self.assertRaises(CommandError):
            call_command("setup_admin_totp", self.user.username, "--replace", stdout=StringIO())
        out = StringIO()
        out.isatty = lambda: True
        with (
            patch(command + ".sys.stdout", out),
            patch(command + ".sys.stdin.isatty", return_value=True),
            patch(command + ".generate_secret", return_value=self.secret),
            patch(command + ".getpass", side_effect=["bad", self.code]),
        ):
            with self.assertRaises(CommandError):
                call_command("setup_admin_totp", self.user.username, "--replace", stdout=out)
            self.assertTrue(AdminTOTP.objects.filter(pk=self.device.pk).exists())
            call_command("setup_admin_totp", self.user.username, "--replace", stdout=out)
        self.assertIn(self.secret, out.getvalue())
        new = AdminTOTP.objects.get(user=self.user)
        self.assertNotEqual(new.pk, self.device.pk)
        self.assertNotIn(self.secret, new.secret_encrypted)
        self.assertFalse(consume_code(new, self.code))
        with patch("django.utils.timezone.now", return_value=self.now + timedelta(seconds=30)):
            self.assertTrue(consume_code(new, totp_code_base32(self.secret, timestamp=self.now.timestamp() + 30)[0]))


class AdminTOTPSetupTests(AdminLoginBase):
    def setUp(self):
        super().setUp()
        self.url = reverse("admin:totp_setup")
        self.now = timezone.now()
        self.clock = self.enterContext(patch("django.utils.timezone.now", return_value=self.now))
        self.assertRedirects(self.submit(), self.index)

    def begin(self, **extra):
        response = self.client.post(self.url, {"action": "begin", "password": "test-pass", **extra})
        self.assertContains(response, "data:image/png;base64,")
        self.assertIn("no-store", response["Cache-Control"])
        self.assertNotIn(response.context["secret"], str(dict(self.client.session)))
        return response.context["secret"], response.context["token"]

    def code(self, secret, seconds=0):
        self.clock.return_value = self.now + timedelta(seconds=seconds)
        return totp_code_base32(secret, timestamp=self.clock.return_value.timestamp())[0]

    def confirm(self, token, code, **extra):
        return self.client.post(self.url, {"action": "confirm", "token": token, "code": code, **extra})

    def test_requires_backend_session_password_and_csrf(self):
        self.assertContains(self.client.get(self.index), self.url)
        self.assertNotContains(self.client.get(self.url), "data:image/png")
        other = Client()
        other.force_login(self.user)
        self.assertEqual(other.get(self.url).status_code, 302)
        checked = Client(enforce_csrf_checks=True)
        checked.cookies = self.client.cookies
        self.assertEqual(checked.post(self.url, {"action": "begin", "password": "test-pass"}).status_code, 403)
        self.assertEqual(self.client.post(self.url, {"action": "begin", "password": "bad"}).status_code, 400)
        self.assertNotIn("admin_totp_setup", self.client.session)
        self.assertFalse(AdminTOTP.objects.exists())

    def test_binding_alone_does_not_enable_login_and_never_displays_bound_secret(self):
        secret, token = self.begin()
        self.assertEqual(self.confirm(token, "invalid").status_code, 400)
        self.assertFalse(AdminTOTP.objects.exists())
        self.assertRedirects(self.confirm(token, self.code(secret)), self.url)
        self.assertNotIn("admin_totp_setup", self.client.session)
        self.assertFalse(AdminTOTP.objects.get().enabled)
        self.assertNotContains(self.client.get(self.url), secret)
        self.assertEqual(self.confirm(token, self.code(secret, 30)).status_code, 400)
        self.client.logout()
        self.assertRedirects(self.submit(), self.index)
        self.assertEqual(self.client.post(self.url, {
            "action": "enable", "password": "test-pass", "current_code": "bad",
        }).status_code, 400)
        self.assertRedirects(self.client.post(self.url, {
            "action": "enable", "password": "test-pass", "current_code": self.code(secret, 30),
        }), self.url)
        self.assertTrue(AdminTOTP.objects.get().enabled)
        self.client.logout()
        self.assertRedirects(self.submit(), reverse("admin:totp"))
        self.assertRedirects(self.client.post(reverse("admin:totp"), {
            "code": self.code(secret, 60), "token": self.client.session["admin_totp_pending"]["token"],
        }), self.index)
        self.assertRedirects(self.client.post(self.url, {
            "action": "disable", "password": "test-pass", "current_code": self.code(secret, 90),
        }), self.url)
        self.assertFalse(AdminTOTP.objects.get().enabled)

    def test_immediate_opt_in_is_personal_and_enforcement_cannot_be_disabled(self):
        secret, token = self.begin()
        self.assertRedirects(self.confirm(token, self.code(secret), enable="1"), self.url)
        self.assertTrue(AdminTOTP.objects.get().enabled)
        with override_settings(ADMIN_TOTP_ENABLED=True):
            self.assertNotContains(self.client.get(self.url), 'value="disable"')
            self.assertEqual(self.client.post(self.url, {
                "action": "disable", "password": "test-pass", "current_code": self.code(secret, 30),
            }).status_code, 400)
            self.assertTrue(AdminTOTP.objects.get().enabled)
        self.client.logout()
        other = get_user_model().objects.create_superuser("another", password="test-pass")
        self.assertRedirects(self.submit(username=other.username), self.index)
        self.assertNotContains(self.client.get(self.url), secret)
        self.client.logout()
        self.assertRedirects(self.submit(), reverse("admin:totp"))

    def test_cancellation_superseded_qr_and_timeout(self):
        secret, token = self.begin()
        other, second = self.begin()
        self.assertEqual(self.confirm(token, self.code(secret)).status_code, 400)
        self.assertRedirects(self.client.post(self.url, {"action": "cancel", "token": second}), self.url)
        self.assertEqual(self.confirm(second, self.code(other)).status_code, 400)
        secret, token = self.begin()
        self.assertEqual(self.confirm(token, self.code(secret, 301)).status_code, 400)
        self.assertNotIn("admin_totp_setup", self.client.session)
        self.assertFalse(AdminTOTP.objects.exists())

    def test_setting_changes_do_not_reactivate_previous_admin_sessions(self):
        secret, token = self.begin()
        self.assertRedirects(self.confirm(token, self.code(secret)), self.url)
        current = self.client
        other = self.client = Client()
        self.assertRedirects(self.submit(), self.index)
        self.client = current
        for action, offset in (("enable", 30), ("disable", 60)):
            self.assertRedirects(current.post(self.url, {
                "action": action, "password": "test-pass", "current_code": self.code(secret, offset),
            }), self.url)
            self.assertEqual(other.get(self.index).status_code, 302)
            self.assertEqual(other.get(reverse("accounts:profile")).status_code, 200)
            self.assertEqual(current.get(self.index).status_code, 200)

    def test_replace_requires_old_code_and_preserves_device_until_new_code_is_confirmed(self):
        secret, token = self.begin()
        self.assertRedirects(self.confirm(token, self.code(secret), enable="1"), self.url)
        original = AdminTOTP.objects.get()
        self.assertEqual(self.client.post(self.url, {"action": "begin", "password": "test-pass"}).status_code, 400)
        new, second = self.begin(current_code=self.code(secret, 30))
        self.assertEqual(self.confirm(second, "invalid").status_code, 400)
        self.assertEqual(AdminTOTP.objects.get().pk, original.pk)
        self.assertRedirects(self.confirm(second, self.code(new, 30)), self.url)
        self.assertNotEqual(AdminTOTP.objects.get().pk, original.pk)
        self.assertTrue(AdminTOTP.objects.get().enabled)

    @override_settings(ADMIN_LOGIN_FAILURE_LIMIT=2)
    def test_setup_throttle(self):
        for _ in range(2):
            self.assertEqual(self.client.post(self.url, {"action": "begin", "password": "bad"}).status_code, 400)
        locked = self.client.post(self.url, {"action": "begin", "password": "test-pass"})
        self.assertEqual(locked.status_code, 429)
        self.assertEqual(locked["Retry-After"], "900")
        self.assertNotIn("admin_totp_setup", self.client.session)

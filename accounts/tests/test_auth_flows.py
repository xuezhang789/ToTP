from django.contrib.auth import authenticate, get_user_model
from django.test import TestCase
from django.urls import reverse

from accounts.tests.captcha_helpers import VerifiedClient


class AuthFlowRegressionTests(TestCase):
    client_class = VerifiedClient

    def test_login_does_not_forward_private_or_retired_paths(self):
        login = reverse("accounts:login")
        for target in (
            "/auth/profile/", "/totp/list/",
            "/auth/reset/MQ/old-token/", "/totp/link/old-token/",
            reverse("accounts:password_reset_confirm", args=("MQ", "new-token")),
            reverse("totp:one_time_view", args=("new-token",)),
            "/s%2Fnew-token/",
            reverse("totp:external_totp_tool") + "?secret=value",
        ):
            with self.subTest(target=target):
                self.assertEqual(self.client.get(login, {"next": target}).context["next"], "/")

    def test_signup_redirects_to_safe_next_url(self):
        next_url = reverse("totp:list")
        response = self.client.post(
            reverse("accounts:signup"),
            {
                "username": "nextuser",
                "email": "nextuser@example.com",
                "password": "EvenStronger456!",
                "next": next_url,
            },
        )

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, next_url)

    def test_signup_rejects_password_with_outer_whitespace(self):
        response = self.client.post(
            reverse("accounts:signup"),
            {
                "username": "spaceuser",
                "email": "spaceuser@example.com",
                "password": " EvenStronger456! ",
            },
        )

        self.assertEqual(response.status_code, 400)
        messages = [str(message) for message in response.context["messages"]]
        self.assertTrue(any("密码不能包含空白字符" in message for message in messages))

    def test_login_preserves_password_whitespace(self):
        user_model = get_user_model()
        user = user_model.objects.create_user(
            username="space_login_user",
            password=" LeadingAndTrailing123! ",
            email="space_login_user@example.com",
        )

        response = self.client.post(
            reverse("accounts:login"),
            {
                "username": user.username,
                "password": " LeadingAndTrailing123! ",
            },
        )

        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.session.get("_auth_user_id"), str(user.pk))

    def test_login_supports_case_insensitive_email_identifier(self):
        user_model = get_user_model()
        user = user_model.objects.create_user(
            username="email_login_user",
            password="StrongPassword123!",
            email="EmailLoginUser@example.com",
        )

        response = self.client.post(
            reverse("accounts:login"),
            {
                "username": "emailloginuser@example.com",
                "password": "StrongPassword123!",
            },
        )

        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.session.get("_auth_user_id"), str(user.pk))

    def test_login_prefers_exact_username_over_same_value_email(self):
        user_model = get_user_model()
        user_model.objects.create_user(
            username="shared@example.com",
            password="UsernameOwner123!",
            email="username-owner@example.com",
        )
        user_model.objects.create_user(
            username="email_owner_user",
            password="EmailOwner123!",
            email="shared@example.com",
        )

        response = self.client.post(
            reverse("accounts:login"),
            {
                "username": "shared@example.com",
                "password": "EmailOwner123!",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertNotIn("_auth_user_id", self.client.session)
        messages = [str(message) for message in response.context["messages"]]
        self.assertTrue(any("账号或密码错误" in message for message in messages))

    def test_logout_redirects_back_to_login_with_signed_out_state(self):
        user = get_user_model().objects.create_user(
            username="logout_flow_user",
            password="StrongPassword123!",
        )
        self.client.force_login(user)

        response = self.client.post(reverse("accounts:logout"), follow=True)

        self.assertRedirects(response, f"{reverse('accounts:login')}?logged_out=1")
        self.assertNotIn("_auth_user_id", self.client.session)
        messages = [str(message) for message in response.context["messages"]]
        self.assertTrue(any("安全退出" in message for message in messages))

    def test_registration_validates_fields_on_server(self):
        from django.core.cache import cache

        cache.clear()
        self.addCleanup(cache.clear)
        for username, email in (("bad name", ""), ("u" * 151, ""), ("newuser", "bad@"), ("someone", "a b@bad")):
            response = self.client.post(reverse("accounts:signup"), {
                "username": username, "email": email, "password": "Secure-Pass987!"
            })
            self.assertEqual(response.status_code, 400)
            self.assertNotContains(response, "Secure-Pass987!", status_code=400)
        self.assertFalse(get_user_model().objects.exists())

    def test_login_does_not_match_blank_email_or_redirect_back_to_login(self):
        get_user_model().objects.create_user(username="testuser", password="Strong-Password123!")
        login = reverse("accounts:login")
        response = self.client.post(login, {"username": " ", "password": "Strong-Password123!"})
        self.assertEqual(response.status_code, 400)
        self.assertNotIn("_auth_user_id", self.client.session)
        response = self.client.post(login, {"username": "testuser", "password": "Strong-Password123!", "next": login})
        self.assertRedirects(response, "/")

    def test_backend_rejects_blank_identifier_with_only_one_empty_email(self):
        get_user_model().objects.create_user(username="local", email="", password="Local-Only123")
        self.assertIsNone(authenticate(username="", password="Local-Only123"))
        self.assertIsNone(authenticate(username="   ", password="Local-Only123"))

    def test_email_already_used_as_a_username_cannot_be_bound_to_a_second_account(self):
        from accounts.forms import ProfileForm, SignupForm

        users = get_user_model().objects
        users.create_user(username="Work@example.com")
        other = users.create_user(username="other", password="Local-Only123")
        data = {"email": "work@example.com"}
        self.assertIn("email", ProfileForm(data, instance=other).errors)
        self.assertIn("email", SignupForm({**data, "username": "new", "password": "Local-Only123"}).errors)

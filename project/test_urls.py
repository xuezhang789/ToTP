import runpy
from pathlib import Path

from django.contrib.auth import get_user_model
from django.core.exceptions import ImproperlyConfigured
from django.test import SimpleTestCase, TestCase
from django.urls import Resolver404, URLPattern, resolve, reverse

from accounts import urls as accounts
from accounts.tests.captcha_helpers import VerifiedClient
from totp import urls as totp


class ShortRouteTests(SimpleTestCase):
    def test_admin_prefix_cannot_mask_public_routes(self):
        for prefix in ("api", "Login", "teams", "s", "otp", "help"):
            with (
                self.subTest(prefix=prefix),
                self.settings(ADMIN_PATH=prefix),
                self.assertRaisesMessage(ImproperlyConfigured, "DJANGO_ADMIN_PATH"),
            ):
                runpy.run_path(str(Path(__file__).with_name("urls.py")), run_name="project.test_routes")

    def test_every_public_route_round_trips_in_two_segments(self):
        samples = {
            "uidb64": "MTI", "token": "abc-def_2", "mode": "register", "step": "finish",
            "pk": 17, "team_id": 23, "asset_id": 47, "entry_id": 52,
            "invitation_id": 37, "member_id": 19,
        }
        names = set()
        for module in (accounts, totp):
            for route in module.urlpatterns:
                with self.subTest(route=route):
                    self.assertIsInstance(route, URLPattern)
                    self.assertLessEqual(len(str(route.pattern).strip("/").split("/")), 2)
                    if not route.name:
                        self.assertEqual(str(route.pattern), "otp")
                        continue
                    name = f"{module.app_name}:{route.name}"
                    self.assertNotIn(name, names)
                    names.add(name)
                    kwargs = {key: samples[key] for key in route.pattern.converters}
                    url = reverse(name, kwargs=kwargs)
                    self.assertLessEqual(len(url.strip("/").split("/")), 2)
                    match = resolve(url)
                    self.assertEqual(match.view_name, name)
                    self.assertEqual(match.kwargs, kwargs)
                    self.assertIs(match.func, route.callback)

    def test_retired_paths_are_not_registered(self):
        for url in (
            "/auth/login/", "/auth/reset/MTI/abc-def/", "/auth/api/captcha/",
            "/auth/google/onetap", "/totp/list/", "/totp/link/abc-def/",
            "/totp/teams/2/assets/1/edit/", "/totp/api/tokens/", "/totp/generator/",
            "/totp/external/tool/", "/totp/external/otp/",
        ):
            with self.subTest(url=url), self.assertRaises(Resolver404):
                resolve(url)

    def test_nested_resources_retain_their_scope(self):
        self.assertEqual(reverse("totp:team_asset_entry_edit", args=[3, 7, 9]), "/assets/3-7-9-edit/")
        self.assertEqual(reverse("totp:team_member_role", args=[3, 5]), "/members/3-5-role/")
        self.assertEqual(reverse("accounts:password_reset_confirm", args=["MTI", "a-b"]), "/reset/MTI.a-b/")
        self.assertEqual(reverse("totp:one_time_view", args=["a-b_c"]), "/s/a-b_c/")


class LoginReturnTests(TestCase):
    def test_expired_form_login_returns_to_page_without_resubmitting(self):
        user = get_user_model().objects.create_user("return-test", password="Return-Test42!")
        client = VerifiedClient()
        expired = client.post(reverse("accounts:privacy"), {"minutes": "15"})
        self.assertEqual(expired.status_code, 302)
        form = client.get(expired.url)
        destination = form.context["next"]
        result = client.post(reverse("accounts:login"), {
            "username": user.username, "password": "Return-Test42!", "next": destination,
        })
        self.assertRedirects(result, reverse("accounts:profile"))
        self.assertFalse(hasattr(user, "privacy") and user.privacy.idle_minutes)

    def test_return_targets_are_pages_not_operations_or_fragments(self):
        for name, args, page, page_args in (
            ("accounts:device_revoke", [], "accounts:devices", []),
            ("accounts:device_notices", [], "accounts:devices", []),
            ("totp:trash_bulk", [], "totp:trash", []),
            ("totp:delete", [25], "totp:list", []),
            ("totp:team_invitation_accept", [25], "totp:teams", []),
            ("totp:team_member_role", [37, 42], "totp:team_home", [37]),
            ("totp:team_actions_panel", [37], "totp:team_home", [37]),
            ("totp:team_asset_remove_entries", [37, 5], "totp:team_asset_detail", [37, 5]),
            ("totp:one_time_team_batch_remind", [37], "totp:one_time_team_audit", [37]),
            ("totp:api_tokens", [], "totp:list", []),
        ):
            with self.subTest(name=name):
                url = reverse(name, args=args, query={"id": 42})
                form = self.client.get(reverse("accounts:login"), {"next": url})
                self.assertEqual(form.context["next"], reverse(page, args=page_args))

    def test_return_preserves_valid_parameters_and_fragments(self):
        for target in (
            "/profile/#password", "/teams/5/?page=2", "/assets/7-9-edit/",
            "/codes/?space=team%3A7&q=Work%2BEmail", "/export/download/?kind=offline",
        ):
            with self.subTest(target=target):
                form = self.client.get(reverse("accounts:login"), {"next": target})
                self.assertEqual(form.context["next"], target)

    def test_return_uses_canonical_pages_and_checks_optional_tool(self):
        login = reverse("accounts:login")
        form = self.client.get(login, {"next": "/teams?page=2#invites"})
        self.assertEqual(form.context["next"], "/teams/?page=2#invites")
        for enabled in (True, False):
            with self.subTest(enabled=enabled), self.settings(EXTERNAL_TOOL_ENABLED=enabled):
                form = self.client.get(login, {"next": "/otp/"})
                self.assertEqual(form.context["next"], "/otp/" if enabled else "/")

from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction
from django.test import Client, TestCase, override_settings
from django.urls import reverse

from totp.models import Team, TeamMembership

from ..models import GoogleIdentity
from .captcha_helpers import VerifiedClient

User = get_user_model()


@override_settings(GOOGLE_CLIENT_ID="test-web.apps.googleusercontent.com")
class GoogleIdentityTests(TestCase):
    client_class = VerifiedClient

    def setUp(self):
        verify = patch("accounts.views.id_token.verify_oauth2_token")
        self.verify = verify.start()
        self.addCleanup(verify.stop)
        self.claims = {"email": "alice@gmail.com", "sub": "alice-id", "email_verified": True}
        self.verify.return_value = self.claims
        self.login = reverse("accounts:google_onetap")
        self.confirm = reverse("accounts:reauth_google")
        self.reauth = reverse("accounts:reauth")
        self.profile = reverse("accounts:profile")

    def submit(self, endpoint, **data):
        return self.client.post(
            endpoint, {"credential": "fixture", **data}, content_type="application/json"
        )

    def password_user(self):
        return User.objects.create_user(
            username="alice", email=self.claims["email"], password="TestPass123!"
        )

    def start_link(self):
        response = self.client.post(self.reauth, {"password": "TestPass123!", "link_google": "1"})
        self.assertNotIn("reauth_at", self.client.session)
        return response.context["google_nonce"]

    def test_registration_and_new_email_keep_original_user_and_team(self):
        self.assertTrue(self.submit(self.login).json()["created"])
        identity = GoogleIdentity.objects.get(sub="alice-id")
        user = identity.user
        team = Team.objects.create(owner=user, name="Private")
        TeamMembership.objects.create(user=user, team=team, role=TeamMembership.Role.OWNER)
        self.client.logout()
        self.claims["email"] = "renamed@example.org"
        self.assertFalse(self.submit(self.login).json()["created"])
        self.assertEqual(self.client.session["_auth_user_id"], str(user.pk))
        self.assertEqual(User.objects.count(), 1)
        user.refresh_from_db()
        self.assertEqual(user.email, "alice@gmail.com")
        self.assertEqual(team.owner_id, user.pk)
        self.assertContains(self.client.get(reverse("totp:team_home", args=[team.pk])), "Private")
        self.claims["nonce"] = self.client.get(self.reauth).context["google_nonce"]
        self.assertTrue(self.submit(self.confirm).json()["ok"])
        self.assertEqual(self.submit(self.confirm).status_code, 403)

    def test_resubmitted_email_never_rebinds_another_subject(self):
        self.submit(self.login)
        self.client.logout()
        self.claims["sub"] = "different"
        self.assertEqual(self.submit(self.login).status_code, 403)
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertEqual(GoogleIdentity.objects.get().sub, "alice-id")

    def test_login_uses_subject_even_when_other_user_has_new_email(self):
        self.submit(self.login)
        owner = GoogleIdentity.objects.get().user
        self.client.logout()
        other = User.objects.create_user(username="other", email="taken@example.org")
        self.claims["email"] = other.email
        self.assertEqual(self.submit(self.login).status_code, 200)
        self.assertEqual(self.client.session["_auth_user_id"], str(owner.pk))
        self.assertFalse(GoogleIdentity.objects.filter(user=other).exists())

    def test_password_link_is_explicit_session_bound_and_never_grants_reauth(self):
        user = self.password_user()
        self.assertEqual(self.submit(self.login).json()["error"], "password_required")
        self.client.force_login(user)
        self.assertContains(self.client.get(self.profile), "绑定 Google 账号")
        failed = self.client.post(self.reauth, {"link_google": "1", "password": "wrong"})
        self.assertNotContains(failed, 'id="googleAuth"')
        self.assertEqual(self.submit(self.confirm, link_google=True).status_code, 403)
        self.claims["nonce"] = self.start_link()
        other = self.client_class()
        other.force_login(user)
        response = other.post(
            self.confirm,
            {"credential": "fixture", "link_google": True},
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 403)
        self.assertFalse(GoogleIdentity.objects.exists())
        self.assertEqual(self.submit(self.confirm, link_google=True).status_code, 200)
        self.assertNotIn("reauth_at", self.client.session)
        self.assertNotIn("google_login_at", self.client.session)
        self.assertEqual(self.submit(self.confirm, link_google=True).status_code, 409)
        self.assertNotContains(self.client.get(self.profile), self.claims["sub"])
        self.client.logout()
        self.claims.pop("nonce")
        self.assertFalse(self.submit(self.login).json()["created"])
        self.assertEqual(self.client.session["_auth_user_id"], str(user.pk))
        self.assertEqual(self.submit(self.confirm).json()["error"], "password_required")

    def test_bound_login_confirmation_keeps_filters_without_repeating_actions(self):
        user = self.password_user()
        GoogleIdentity.objects.create(user=user, sub=self.claims["sub"])
        self.assertFalse(self.submit(self.login).json()["created"])
        self.assertNotIn("reauth_at", self.client.session)
        listing = reverse("totp:list")
        filters = listing + "?space=teams&q=Work%2BTest&page=2&favorites=1&sort=name"
        destination = filters + "&modal=import&revoke=1"
        response = self.client.get(self.reauth, {"next": destination})
        self.assertContains(response, "请用本站密码确认身份")
        self.assertNotContains(response, 'id="googleAuth"')
        self.assertEqual(response.context["return_to_list"], filters)
        self.assertContains(response, "返回验证码列表")
        failed = self.client.post(self.reauth, {"next": destination, "password": "wrong"})
        self.assertEqual(failed.context["return_to_list"], response.context["return_to_list"])
        self.assertNotIn("reauth_at", self.client.session)
        success = self.client.post(self.reauth, {"next": destination, "password": "TestPass123!"})
        self.assertEqual(success.url, destination)
        self.assertIn("reauth_at", self.client.session)
        self.client.post(reverse("accounts:logout"))
        self.assertFalse(self.submit(self.login).json()["created"])
        self.assertNotIn("reauth_at", self.client.session)
        self.assertEqual(self.client.session["_auth_user_id"], str(user.pk))

    def test_link_rejects_mismatch_email_change_and_existing_subject(self):
        user = self.password_user()
        self.client.force_login(user)
        self.claims.update(nonce=self.start_link(), email="wrong@example.org")
        self.assertEqual(self.submit(self.confirm, link_google=True).status_code, 403)
        user.email = self.claims["email"]
        user.save(update_fields=["email"])
        self.assertEqual(self.submit(self.confirm, link_google=True).status_code, 403)
        self.claims["nonce"] = self.start_link()
        other = User.objects.create_user(username="other")
        GoogleIdentity.objects.create(user=other, sub=self.claims["sub"])
        self.assertEqual(self.submit(self.confirm, link_google=True).status_code, 409)
        self.assertEqual(GoogleIdentity.objects.get().user, other)

    def test_legacy_third_party_email_requires_original_session_and_fresh_claim(self):
        self.claims["email"] = "legacy@example.org"
        user = User.objects.create_user(username="legacy", email=self.claims["email"])
        GoogleIdentity.objects.create(user=user, linked_at=None)
        self.assertEqual(self.submit(self.login).json()["error"], "legacy_confirmation")
        self.client.force_login(user)
        self.claims["nonce"] = self.client.get(self.reauth).context["google_nonce"]
        self.assertEqual(self.submit(self.confirm).status_code, 403)
        session = self.client.session
        session["google_sub"] = self.claims["sub"]
        session.save()
        nonce = self.claims.pop("nonce")
        self.assertEqual(self.submit(self.confirm).status_code, 403)
        self.assertIsNone(GoogleIdentity.objects.get(user=user).sub)
        self.claims["nonce"] = nonce
        self.assertEqual(self.submit(self.confirm).status_code, 200)
        self.assertEqual(GoogleIdentity.objects.get().user, user)

    def test_disabled_or_privileged_user_never_auto_binds(self):
        user = User.objects.create_user(username="owner", email=self.claims["email"], is_staff=True)
        GoogleIdentity.objects.create(user=user, linked_at=None)
        self.assertEqual(self.submit(self.login).status_code, 403)
        self.assertIsNone(GoogleIdentity.objects.get().sub)
        GoogleIdentity.objects.update(sub=self.claims["sub"])
        user.is_active = False
        user.save(update_fields=["is_active"])
        self.assertEqual(self.submit(self.login).json()["error"], "account_disabled")
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_stale_google_session_loses_access_after_identity_change(self):
        self.submit(self.login)
        GoogleIdentity.objects.update(sub="replacement")
        self.assertRedirects(
            self.client.get(self.profile), reverse("accounts:login") + "?next=" + self.profile
        )
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_change_from_google_device_rotates_session_and_revokes_other_device(self):
        user = self.bound_account()
        other = Client()
        other.force_login(user)
        session = self.client.session
        session["reauth_at"] = 123456
        session.save()
        before = session.session_key
        change = {"password_submit": "1", "new_password1": "UpdatedPass98!", "new_password2": "UpdatedPass98!"}
        failed = self.client.post(self.profile, {**change, "old_password": "wrong"})
        self.assertIn("old_password", failed.context["password_form"].errors)
        self.assertEqual(other.get(self.profile).status_code, 200)
        self.assertRedirects(self.client.post(self.profile, {**change, "old_password": "TestPass123!"}), self.profile)
        self.assertNotEqual(self.client.session.session_key, before)
        self.assertNotIn("reauth_at", self.client.session)
        self.assertEqual(self.client.session["google_sub"], self.claims["sub"])
        self.assertEqual(other.get(self.profile).status_code, 302)
        self.assertNotIn("_auth_user_id", other.session)
        self.assertContains(other.get(reverse("accounts:login")), "此设备的登录已失效")
        self.assertNotContains(other.get(reverse("accounts:login")), "此设备的登录已失效")
        self.assertFalse(other.login(username=user.username, password="TestPass123!"))
        self.assertTrue(other.login(username=user.username, password="UpdatedPass98!"))
        self.assertEqual(self.client.get(self.profile).status_code, 200)

    def test_binding_change_notifies_visible_login_once_after_background_refresh(self):
        self.bound_account()
        GoogleIdentity.objects.all().delete()
        login = reverse("accounts:login")
        for path in (reverse("totp:list"), reverse("dashboard")):
            background = self.client.get(path, HTTP_SEC_FETCH_DEST="empty", follow=True)
            self.assertNotIn("_auth_user_id", self.client.session)
            self.assertNotContains(background, 'data-prompt="1"')
        page = self.client.get(login, HTTP_SEC_FETCH_DEST="document")
        self.assertContains(page, "Google 绑定已变更，此设备已退出")
        self.assertContains(page, 'data-logged-out="1"')
        self.assertNotContains(page, 'data-prompt="1"')
        fresh = self.client.get(login)
        self.assertNotContains(fresh, "此设备已退出")
        self.assertContains(fresh, 'data-prompt="1"')

    def test_session_cannot_restore_removed_identity(self):
        self.submit(self.login)
        GoogleIdentity.objects.all().delete()
        self.assertEqual(self.client.get(self.profile).status_code, 302)
        self.assertEqual(self.submit(self.login).status_code, 403)
        self.assertFalse(GoogleIdentity.objects.exists())
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_rollback_and_database_uniqueness(self):
        with patch.object(GoogleIdentity.objects, "create", side_effect=IntegrityError):
            self.assertEqual(self.submit(self.login).status_code, 409)
        self.assertFalse(User.objects.exists())
        self.submit(self.login)
        identity = GoogleIdentity.objects.get()
        other = User.objects.create_user(username="another")
        for user, sub in ((identity.user, "other-id"), (other, identity.sub)):
            with self.assertRaises(IntegrityError), transaction.atomic():
                GoogleIdentity.objects.create(user=user, sub=sub)
        self.assertEqual(GoogleIdentity.objects.count(), 1)

    def test_pending_identity_needs_proof_before_first_password(self):
        user = User.objects.create_user(username="legacy", email=self.claims["email"])
        GoogleIdentity.objects.create(user=user, linked_at=None)
        self.client.force_login(user)
        response = self.client.get(self.profile)
        self.assertTrue(response.context["needs_google"])
        self.assertFalse(response.context["google_bound"])
        self.client.logout()
        self.assertFalse(self.submit(self.login).json()["created"])
        identity = GoogleIdentity.objects.get(user=user)
        self.assertEqual(identity.sub, self.claims["sub"])
        self.assertIsNotNone(identity.linked_at)
        self.assertFalse(self.client.get(self.profile).context["needs_google"])

    def test_expired_or_wrong_purpose_proof_cannot_link(self):
        from datetime import timedelta

        from django.utils import timezone

        from ..models import CaptchaState

        user = self.password_user()
        self.client.force_login(user)
        self.claims["nonce"] = self.start_link()
        self.assertEqual(self.submit(self.confirm, delete_target="trash-1", link_google=True).status_code, 400)
        self.assertEqual(self.submit(self.confirm).status_code, 403)
        CaptchaState.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
        self.assertEqual(self.submit(self.confirm, link_google=True).json()["error"], "confirmation_expired")
        self.assertNotIn("reauth_at", self.client.session)
        self.assertFalse(GoogleIdentity.objects.exists())

    def test_invalid_claims_do_not_create_users(self):
        for invalid in (
            {"email": 1},
            {"email": "bad"},
            {"sub": " "},
            {"sub": "x" * 256},
            {"sub": 1},
        ):
            self.verify.return_value = dict(self.claims, **invalid)
            self.assertEqual(self.submit(self.login).status_code, 400)
        self.assertFalse(User.objects.exists())

    def bound_account(self):
        user = self.password_user()
        GoogleIdentity.objects.create(user=user, sub=self.claims["sub"])
        self.assertTrue(self.submit(self.login).json()["ok"])
        return user

    def change_form(self, action):
        page = self.client.get(self.reauth, {"google": action})
        return {"google_action": action, "change_nonce": page.context["change_nonce"], "password": "TestPass123!"}

    def replacement(self, email="new@example.org"):
        form = self.change_form("replace")
        response = self.client.post(self.reauth, {**form, "new_email": email})
        self.claims.update(nonce=response.context["google_nonce"], email=email, sub="new-id")

    def test_passwordless_account_cannot_remove_only_login(self):
        self.submit(self.login)
        self.assertContains(self.client.get(self.profile), 'href="#password"')
        for action in ("unlink", "replace"):
            self.assertEqual(self.client.get(self.reauth, {"google": action}).status_code, 302)
            response = self.client.post(self.reauth, {"google_action": action, "password": "wrong"})
            self.assertEqual(response.url, self.profile + "#password")
        self.assertEqual(self.submit(self.confirm, replace_email="new@example.org").status_code, 409)
        self.assertEqual(GoogleIdentity.objects.get().sub, "alice-id")

    def test_changed_recovery_email_cannot_reassign_google_identity(self):
        user = self.bound_account()
        other = Client()
        other.force_login(user)
        payload = {"email": "new@example.org", "current_password": "TestPass123!"}
        self.assertRedirects(other.post(self.profile, payload), self.profile)
        self.assertEqual(self.client.get(self.profile).status_code, 200)
        self.client.logout()
        self.claims.update(email=payload["email"], sub="different")
        self.assertEqual(self.submit(self.login).status_code, 403)
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertEqual(GoogleIdentity.objects.get().sub, "alice-id")
        self.assertEqual(User.objects.count(), 1)

    def test_restoring_email_does_not_reactivate_old_google_confirmation(self):
        user = self.password_user()
        self.client.force_login(user)
        self.claims["nonce"] = self.start_link()
        other = Client()
        other.force_login(user)
        for email in ("temporary@example.org", user.email):
            self.assertRedirects(other.post(self.profile, {"email": email, "current_password": "TestPass123!"}),
                                 self.profile)
        self.assertEqual(self.submit(self.confirm, link_google=True).json()["error"], "confirmation_expired")
        self.assertFalse(GoogleIdentity.objects.exists())
        self.claims["nonce"] = self.start_link()
        self.assertTrue(self.submit(self.confirm, link_google=True).json()["ok"])

    def test_unlink_requires_password_and_fresh_form_even_with_recent_reauth(self):
        user = self.bound_account()
        session = self.client.session
        session["reauth_at"] = 123456
        session.save()
        data = self.change_form("unlink")
        self.assertContains(self.client.post(self.reauth, {**data, "password": "wrong"}), "密码错误")
        self.client.post(self.reauth, {**data, "change_nonce": "invalid"})
        self.assertEqual(GoogleIdentity.objects.get().sub, "alice-id")
        with override_settings(GOOGLE_CLIENT_ID=""):
            self.assertRedirects(self.client.post(self.reauth, data), self.profile)
        self.assertFalse(GoogleIdentity.objects.exists())
        self.assertEqual(self.client.session["_auth_user_id"], str(user.pk))
        for key in ("google_sub", "google_login_at", "google_bound", "reauth_at"):
            self.assertNotIn(key, self.client.session)
        self.client.logout()
        self.assertEqual(self.submit(self.login).json()["error"], "password_required")
        self.assertTrue(self.client.login(username=user.username, password="TestPass123!"))

    def test_replace_keeps_original_until_verified_and_invalidates_old_sessions(self):
        user = self.bound_account()
        old_device = self.client_class()
        self.assertTrue(old_device.post(self.login, {"credential": "old"}, content_type="application/json").json()["ok"])
        old_session = self.client.session.session_key
        self.replacement()
        self.assertEqual(self.submit(self.confirm, replace_email="other@example.org").status_code, 403)
        self.assertEqual(self.submit(self.confirm, link_google=True).status_code, 403)
        self.assertEqual(GoogleIdentity.objects.get().sub, "alice-id")
        self.assertTrue(self.submit(self.confirm, replace_email=self.claims["email"]).json()["ok"])
        self.assertNotEqual(self.client.session.session_key, old_session)
        self.assertNotIn("google_sub", self.client.session)
        self.assertNotIn("reauth_at", self.client.session)
        self.assertEqual(self.client.get(self.profile).status_code, 200)
        self.assertEqual(old_device.get(self.profile).status_code, 302)
        self.assertEqual(GoogleIdentity.objects.get().sub, "new-id")
        self.assertEqual(self.submit(self.confirm, replace_email=self.claims["email"]).status_code, 409)
        user.refresh_from_db()
        self.assertEqual(user.email, "alice@gmail.com")
        self.client.logout()
        self.claims.pop("nonce")
        self.assertFalse(self.submit(self.login).json()["created"])
        self.assertEqual(self.client.session["_auth_user_id"], str(user.pk))
        self.client.logout()
        self.claims.update(email=user.email, sub="alice-id")
        self.assertEqual(self.submit(self.login).status_code, 403)

    def test_two_password_devices_cannot_finish_competing_replacements(self):
        user = self.password_user()
        GoogleIdentity.objects.create(user=user, sub="original")
        self.client.force_login(user)
        self.replacement("first@example.org")
        first, first_claims = self.client, self.claims.copy()

        self.client = self.client_class()
        self.client.force_login(user)
        self.replacement("second@example.org")
        self.claims["sub"] = "second"
        self.assertTrue(self.submit(self.confirm, replace_email="second@example.org").json()["ok"])
        version = GoogleIdentity.objects.get(user=user).linked_at
        self.client = first
        self.claims.update(first_claims)
        response = self.submit(self.confirm, replace_email="first@example.org")
        self.assertEqual(response.json()["error"], "confirmation_expired")
        current = GoogleIdentity.objects.get(user=user)
        self.assertEqual((current.sub, current.linked_at), ("second", version))
        self.assertEqual(self.client.get(self.profile).status_code, 200)
        self.assertNotIn("reauth_at", self.client.session)

    def test_conflicting_or_same_identity_cannot_replace(self):
        user = self.bound_account()
        other = User.objects.create_user(username="other", email="taken@example.org")
        GoogleIdentity.objects.create(user=other, sub="other-id")
        self.replacement()
        for subject in ("alice-id", "other-id"):
            self.claims["sub"] = subject
            self.assertEqual(self.submit(self.confirm, replace_email=self.claims["email"]).status_code, 409)
        self.replacement(other.email)
        self.assertEqual(self.submit(self.confirm, replace_email=other.email).status_code, 409)
        self.assertEqual(GoogleIdentity.objects.get(user=user).sub, "alice-id")
        self.assertEqual(GoogleIdentity.objects.get(user=other).sub, "other-id")

    def test_stale_replace_or_unlink_cannot_overwrite_a_newer_binding(self):
        user = self.bound_account()
        self.client.logout()
        self.client.force_login(user)
        stale = self.change_form("unlink")
        self.replacement()
        GoogleIdentity.objects.update(sub="newer-id")
        self.assertEqual(self.submit(self.confirm, replace_email=self.claims["email"]).status_code, 403)
        self.client.post(self.reauth, stale)
        self.assertEqual(GoogleIdentity.objects.get().sub, "newer-id")

    def test_relink_same_subject_does_not_restore_old_google_device(self):
        user = self.bound_account()
        old_device = self.client
        self.client = self.client_class()
        self.client.force_login(user)
        self.client.post(self.reauth, self.change_form("unlink"))
        self.claims["nonce"] = self.start_link()
        self.assertTrue(self.submit(self.confirm, link_google=True).json()["ok"])
        self.assertEqual(old_device.get(self.profile).status_code, 302)

    def test_legacy_password_account_session_must_postdate_current_binding(self):
        user = self.bound_account()
        linked = int(user.google_identity.linked_at.timestamp())
        for version, login_at, expected in (
            (True, linked + 1, 200),
            (True, linked, 302),
            (None, linked - 1, 302),
            (True, None, 302),
        ):
            with self.subTest(version=version, login_at=login_at):
                device = self.client_class()
                device.force_login(user)
                session = device.session
                session["google_sub"] = self.claims["sub"]
                session["google_bound"] = version
                session["google_login_at"] = login_at
                session.save()
                self.assertEqual(device.get(self.profile).status_code, expected)

    def test_link_pending_on_other_device_is_invalid_after_bind_then_unlink(self):
        user = self.password_user()
        self.client.force_login(user)
        first = self.client
        old_nonce = self.start_link()
        self.client = self.client_class()
        self.client.force_login(user)
        self.claims["nonce"] = self.start_link()
        self.assertTrue(self.submit(self.confirm, link_google=True).json()["ok"])
        self.client.post(self.reauth, self.change_form("unlink"))
        self.client = first
        self.claims["nonce"] = old_nonce
        self.assertEqual(self.submit(self.confirm, link_google=True).json()["error"], "confirmation_expired")
        self.assertFalse(GoogleIdentity.objects.exists())
        self.assertEqual(self.client.get(self.profile).status_code, 200)

    def test_binding_changes_only_revoke_own_pending_actions(self):
        user = self.password_user()
        other = User.objects.create_user(username="bob", email="bob@example.org", password="TestPass123!")
        self.client.force_login(user)
        first = self.client
        nonce = self.start_link()
        self.client = self.client_class()
        self.client.force_login(other)
        self.claims.update(email=other.email, sub="bob", nonce=self.start_link())
        self.assertTrue(self.submit(self.confirm, link_google=True).json()["ok"])
        self.client = first
        self.claims.update(email=user.email, sub="alice", nonce=nonce)
        self.assertTrue(self.submit(self.confirm, link_google=True).json()["ok"])
        self.assertEqual(GoogleIdentity.objects.get(user=user).sub, "alice")
        self.assertEqual(GoogleIdentity.objects.get(user=other).sub, "bob")

    def test_account_sync_only_returns_changed_controls_and_checks_session(self):
        user = self.bound_account()
        version = self.client.get(self.profile).context["binding_version"]
        headers = {"HTTP_X_REQUESTED_WITH": "account-sync", "HTTP_X_ACCOUNT_VIEWER": str(user.pk),
                   "HTTP_X_BINDING_VERSION": version}
        self.assertEqual(self.client.get(self.profile, **headers).status_code, 204)
        self.assertEqual(self.client.get(self.profile, **{**headers, "HTTP_X_ACCOUNT_VIEWER": "0"}).status_code, 403)
        other = self.client_class()
        other.force_login(user)
        GoogleIdentity.objects.filter(user=user).delete()
        self.assertEqual(self.client.get(self.profile, **headers).status_code, 302)
        response = other.get(self.profile, **headers)
        self.assertContains(response, "绑定 Google 账号")
        self.assertNotContains(response, user.email)
        self.assertNotContains(response, "profileUsername")
        self.assertIn("no-store", response.headers["Cache-Control"])

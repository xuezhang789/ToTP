from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from accounts import auth_service
from accounts.models import GoogleIdentity
from totp.models import OneTimeLink, Team, TeamMembership, TOTPEntry
from totp.utils import encrypt_str


class ProfileViewTests(TestCase):
    def setUp(self):
        cache.clear()
        self.user_model = get_user_model()
        self.user = self.user_model.objects.create_user(
            username="alice",
            password="StrongPass123!",
            email="old@example.com",
        )

    def test_requires_login(self):
        response = self.client.get(reverse("accounts:profile"))
        self.assertEqual(response.status_code, 302)
        self.assertRedirects(response, reverse("accounts:login", query={"next": reverse("accounts:profile")}))

    def test_confirmation_can_return_to_the_original_settings_section(self):
        self.client.force_login(self.user)
        for name, target, label in (
            ("accounts:passkeys", reverse("accounts:profile") + "#security", "返回账号设置"),
            ("accounts:recovery", reverse("accounts:recovery"), "返回一次性恢复码"),
            ("totp:backup_center", reverse("totp:backup_center") + "#verification", "返回备份与恢复中心"),
        ):
            with self.subTest(name=name):
                response = self.client.get(reverse("accounts:reauth"), {"next": reverse(name)})
                self.assertEqual(response.context["next"], reverse(name))
                self.assertContains(response, f'href="{target}"')
                self.assertContains(response, label)

    def test_confirmation_preserves_destination_but_restores_only_filters_on_cancel(self):
        self.client.force_login(self.user)
        target = reverse("totp:list", query={"space": "personal", "page": 2, "open": "import"})
        response = self.client.get(reverse("accounts:reauth"), {"next": target})
        self.assertEqual(response.context["next"], target)
        self.assertEqual(response.context["return_to_list"], reverse("totp:list") + "?space=personal&page=2")

    def test_update_profile_success(self):
        self.client.force_login(self.user)
        payload = {
            "first_name": "Alice",
            "last_name": "Li",
            "email": "alice@example.com",
            "current_password": "StrongPass123!",
        }
        response = self.client.post(reverse("accounts:profile"), payload, follow=True)
        self.assertEqual(response.status_code, 200)
        self.user.refresh_from_db()
        self.assertEqual(self.user.first_name, "Alice")
        self.assertEqual(self.user.last_name, "Li")
        self.assertEqual(self.user.email, "alice@example.com")
        messages = list(response.context["messages"])
        self.assertTrue(any("已更新" in str(msg) for msg in messages))

    def test_email_must_be_unique(self):
        other = self.user_model.objects.create_user(
            username="bob",
            password="AnotherPass123!",
            email="taken@example.com",
        )
        self.client.force_login(self.user)
        response = self.client.post(
            reverse("accounts:profile"),
            {"email": other.email},
        )
        self.assertEqual(response.status_code, 200)
        form = response.context["form"]
        self.assertTrue(form.errors)
        self.assertIn("该邮箱已被其他账号使用", form.errors.get("email", []))

    def test_change_password_success(self):
        self.client.force_login(self.user)
        payload = {
            "password_submit": "1",
            "old_password": "StrongPass123!",
            "new_password1": "EvenStronger456!",
            "new_password2": "EvenStronger456!",
        }
        response = self.client.post(reverse("accounts:profile"), payload, follow=True)
        self.assertEqual(response.status_code, 200)
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password("EvenStronger456!"))
        messages = list(response.context["messages"])
        self.assertTrue(any("密码已更新" in str(msg) for msg in messages))

    def test_change_password_requires_correct_old(self):
        self.client.force_login(self.user)
        payload = {
            "password_submit": "1",
            "old_password": "WrongPass123!",
            "new_password1": "NewSecure789!",
            "new_password2": "NewSecure789!",
        }
        response = self.client.post(reverse("accounts:profile"), payload)
        self.assertEqual(response.status_code, 200)
        password_form = response.context["password_form"]
        self.assertTrue(password_form.errors)
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password("StrongPass123!"))

    def test_security_alerts_include_active_link_and_stale_entries(self):
        self.client.force_login(self.user)
        secret = encrypt_str("JBSWY3DPEHPK3PXP")
        old_entry = TOTPEntry.objects.create(
            user=self.user,
            name="Old",
            secret_encrypted=secret,
        )
        old_entry.created_at = timezone.now() - timedelta(days=120)
        old_entry.save(update_fields=["created_at"])
        active_link = OneTimeLink.objects.create(
            entry=old_entry,
            created_by=self.user,
            token_hash="hash1",
            expires_at=timezone.now() + timedelta(minutes=10),
            max_views=3,
        )
        response = self.client.get(reverse("accounts:profile"))
        self.assertEqual(response.status_code, 200)
        alerts = response.context["security_alerts"]
        self.assertContains(response, "一次性访问链接")
        self.assertContains(response, "90 天")
        self.assertEqual(
            [alert["route"] for alert in alerts], ["totp:one_time_audit", "dashboard", "totp:backup_center"]
        )
        for alert in alerts:
            self.assertContains(response, f'<a href="{reverse(alert["route"])}">{alert["action"]}</a>', html=True)
        summary = response.context["security_summary"]
        self.assertEqual(summary["total_entries"], 1)
        self.assertEqual(summary["active_links"], 1)

    def test_change_password_strength_validation(self):
        self.client.force_login(self.user)
        payload = {
            "password_submit": "1",
            "old_password": "StrongPass123!",
            "new_password1": "weakpass",
            "new_password2": "weakpass",
        }
        response = self.client.post(reverse("accounts:profile"), payload)
        self.assertEqual(response.status_code, 200)
        password_form = response.context["password_form"]
        self.assertTrue(password_form.errors)
        self.assertIn(
            "密码需至少包含大写字母、小写字母、数字、符号中的三类",
            password_form.errors.get("new_password2", []),
        )
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password("StrongPass123!"))

    def test_passwordless_account_can_set_password(self):
        user = self.user_model.objects.create_user(
            username="google",
            password="temp12345",
            email="google@example.com",
        )
        user.set_unusable_password()
        user.save(update_fields=["password"])
        self.client.force_login(user)
        session = self.client.session
        GoogleIdentity.objects.create(user=user, sub="profile-sub")
        session["google_sub"] = "profile-sub"
        session["google_login_at"] = int(timezone.now().timestamp())
        session.save()
        payload = {
            "password_submit": "1",
            "new_password1": "EvenStronger456!",
            "new_password2": "EvenStronger456!",
        }
        response = self.client.post(reverse("accounts:profile"), payload, follow=True)
        self.assertEqual(response.status_code, 200)
        user.refresh_from_db()
        self.assertTrue(user.check_password("EvenStronger456!"))

    def test_passwordless_account_rejects_weak_password(self):
        user = self.user_model.objects.create_user(
            username="googleweak",
            password="temp12345",
            email="googleweak@example.com",
        )
        user.set_unusable_password()
        user.save(update_fields=["password"])
        self.client.force_login(user)
        session = self.client.session
        GoogleIdentity.objects.create(user=user, sub="profile-sub")
        session["google_sub"] = "profile-sub"
        session["google_login_at"] = int(timezone.now().timestamp())
        session.save()
        payload = {
            "password_submit": "1",
            "new_password1": "weakpass",
            "new_password2": "weakpass",
        }
        response = self.client.post(reverse("accounts:profile"), payload)
        self.assertEqual(response.status_code, 200)
        password_form = response.context["password_form"]
        self.assertTrue(password_form.errors)
        user.refresh_from_db()
        self.assertFalse(user.has_usable_password())

    def test_security_summary_counts_accessible_team_entries(self):
        owner = self.user_model.objects.create_user(
            username="teamowner",
            password="StrongPass123!",
            email="owner@example.com",
        )
        team = Team.objects.create(owner=owner, name="Shared Team")
        TeamMembership.objects.create(team=team, user=owner, role=TeamMembership.Role.OWNER)
        TeamMembership.objects.create(team=team, user=self.user, role=TeamMembership.Role.MEMBER)
        TOTPEntry.objects.create(
            user=owner,
            team=team,
            name="Shared Entry",
            secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )

        self.client.force_login(self.user)
        response = self.client.get(reverse("accounts:profile"))

        self.assertEqual(response.status_code, 200)
        summary = response.context["security_summary"]
        self.assertEqual(summary["total_entries"], 1)
        self.assertEqual(summary["personal_entries"], 0)
        self.assertEqual(summary["team_entries"], 1)

    def test_email_change_and_removal_require_password(self):
        self.client.force_login(self.user)
        for new_email in ("new@example.org", ""):
            response = self.client.post(reverse("accounts:profile"), {"email": new_email})
            self.assertContains(response, "更改邮箱需要输入正确的当前密码")
            self.user.refresh_from_db()
            self.assertEqual(self.user.email, "old@example.com")
            self.assertEqual(response.context["user_obj"].email, self.user.email)

    def test_name_only_preserves_email(self):
        self.client.force_login(self.user)
        response = self.client.post(reverse("accounts:profile"), {"first_name": "Alice"})
        self.assertRedirects(response, reverse("accounts:profile"))
        self.user.refresh_from_db()
        self.assertEqual(self.user.first_name, "Alice")
        self.assertEqual(self.user.email, "old@example.com")

    @override_settings(GOOGLE_CLIENT_ID="")
    def test_email_sync_without_google_and_stale_profile_submission(self):
        self.client.force_login(self.user)
        mobile = Client()
        mobile.force_login(self.user)
        url = reverse("accounts:profile")
        version = self.client.get(url).context["email_version"]
        headers = {"HTTP_X_REQUESTED_WITH": "account-sync", "HTTP_X_ACCOUNT_VIEWER": str(self.user.pk),
                   "HTTP_X_BINDING_VERSION": "unbound", "HTTP_X_EMAIL_VERSION": version}
        self.assertEqual(self.client.get(url, **headers).status_code, 204)
        payload = {"email_version": version, "current_password": "StrongPass123!"}
        self.assertRedirects(mobile.post(url, {**payload, "email": ""}), url)
        changed = self.client.get(url, **headers)
        self.assertContains(changed, "data-sync-email")
        self.assertNotContains(changed, self.user.email)
        self.assertIn("no-store", changed["Cache-Control"])
        self.assertEqual(self.client.get(url, **{**headers, "HTTP_X_ACCOUNT_VIEWER": "0"}).status_code, 403)
        stale = self.client.post(url, {**payload, "email": "later@example.org"}, follow=True)
        self.assertContains(stale, "邮箱已在其他页面或设备上更新")
        self.user.refresh_from_db()
        self.assertEqual(self.user.email, "")
        headers["HTTP_X_EMAIL_VERSION"] = changed.context["email_version"]
        self.assertEqual(self.client.get(url, **headers).status_code, 204)

    def test_email_change_during_password_confirmation_cannot_be_overwritten(self):
        self.client.force_login(self.user)
        mobile = Client()
        mobile.force_login(self.user)
        url = reverse("accounts:profile")
        authenticate = auth_service.authenticate_current_user_password

        def save_on_mobile(request, password):
            verified = authenticate(request, password)
            with patch.object(auth_service, "authenticate_current_user_password", authenticate):
                response = mobile.post(url, {"email": "first@example.org", "current_password": password})
                self.assertEqual(response.status_code, 302)
            return verified

        with patch.object(auth_service, "authenticate_current_user_password", save_on_mobile):
            response = self.client.post(url, {"email": "later@example.org", "current_password": "StrongPass123!"},
                                        follow=True)
        self.assertContains(response, "账号信息已变化")
        self.user.refresh_from_db()
        self.assertEqual(self.user.email, "first@example.org")

    def test_passwordless_account_cannot_replace_its_login_or_skip_reauth(self):
        self.user.set_unusable_password()
        self.user.save(update_fields=["password"])
        self.client.force_login(self.user)
        url = reverse("accounts:profile")
        self.client.post(url, {"email": "new@example.org"})
        self.client.post(url, {"password_submit": "1", "new_password1": "EvenStronger456!",
                               "new_password2": "EvenStronger456!"})
        self.user.refresh_from_db()
        self.assertFalse(self.user.has_usable_password())
        self.assertEqual(self.user.email, "old@example.com")

import json
from types import SimpleNamespace
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.db import connection
from django.test import Client, TestCase, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from webauthn.helpers import bytes_to_base64url

from accounts.models import AuthAudit, GoogleIdentity, LoginDevice, Passkey


class PasskeyTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = get_user_model().objects.create_user("passkey_demo")

    def setUp(self):
        self.manage = reverse("accounts:passkeys")

    def _confirm(self):
        self.client.force_login(self.user)
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()

    def _post(self, mode, step="start", client=None, **data):
        url = reverse("accounts:passkey_ceremony", args=(mode, step))
        return (client or self.client).post(url, data, secure=True)

    def _register(self, credential_id=b"credential"):
        data = self._post("register").json()
        options = data["publicKey"]
        self.assertEqual(options["authenticatorSelection"]["userVerification"], "required")
        self.assertEqual(options["authenticatorSelection"]["residentKey"], "required")
        response = SimpleNamespace(credential_id=credential_id, credential_public_key=b"public-key", sign_count=1)
        with patch("accounts.passkeys.verify_registration_response", return_value=response) as verify:
            payload = {"token": data["token"], "handle": data["handle"], "credential": "{}", "name": "手机"}
            self.assertEqual(self._post("register", "finish", **payload).status_code, 200)
            self.assertEqual(self._post("register", "finish", **payload).status_code, 403)
            self.assertTrue(verify.call_args.kwargs["require_user_verification"])
            self.assertEqual(verify.call_args.kwargs["expected_origin"], "https://testserver")
            self.assertEqual(verify.call_args.kwargs["expected_rp_id"], "testserver")
            self.assertEqual(bytes_to_base64url(verify.call_args.kwargs["expected_challenge"]), options["challenge"])
        return Passkey.objects.get(credential_id=bytes_to_base64url(credential_id))

    def test_management_requires_fresh_identity_and_ownership(self):
        self.client.force_login(self.user)
        self.assertRedirects(self.client.get(self.manage), reverse("accounts:reauth", query={"next": self.manage}))
        self.assertEqual(self._post("register").status_code, 403)
        self._confirm()
        key = self._register()
        other = self._register(b"second")
        self.assertEqual(key.user_handle, other.user_handle)
        self.assertContains(self.client.get(self.manage), "手机", count=None)
        self.client.post(self.manage, {"key": key.pk, "action": "rename", "name": "备用设备"})
        key.refresh_from_db()
        self.assertEqual(key.name, "备用设备")
        foreign = get_user_model().objects.create_user("foreign")
        Passkey.objects.filter(pk=key.pk).update(user=foreign)
        self.assertEqual(self.client.post(self.manage, {"key": key.pk, "action": "remove"}).status_code, 404)
        self.client.post(self.manage, {"key": other.pk, "action": "remove"})
        self.assertFalse(Passkey.objects.filter(pk=other.pk).exists())
        self.assertTrue(Passkey.objects.filter(pk=key.pk).exists())

    def test_list_and_options_load_only_the_fields_they_use(self):
        self._confirm()
        self._register()
        self._register(b"second")
        for mode in ("manage", "register", "reauth"):
            with self.subTest(mode=mode):
                with CaptureQueriesContext(connection) as queries:
                    response = self.client.get(self.manage) if mode == "manage" else self._post(mode)
                    self.assertEqual(response.status_code, 200)
                sql = [q["sql"] for q in queries if Passkey._meta.db_table in q["sql"]]
                self.assertEqual(len(sql), 1)
                self.assertNotIn("public_key", sql[0])
                self.assertNotIn("sign_count", sql[0])
                if mode == "manage":
                    self.assertNotIn("credential_id", sql[0])
                if mode != "register":
                    self.assertNotIn("user_handle", sql[0])

    def test_login_reauth_and_session_binding(self):
        self._confirm()
        key = self._register()
        self.client.logout()
        data = self._post("login").json()
        self.assertEqual(data["publicKey"]["userVerification"], "required")
        self.assertFalse(data["publicKey"].get("allowCredentials"))
        response = {
            "userHandle": bytes_to_base64url(key.user_handle), "clientDataJSON": "",
            "authenticatorData": "", "signature": "",
        }
        payload = {
            "token": data["token"], "next": "https://elsewhere.example/",
            "credential": json.dumps({
                "id": key.credential_id, "rawId": key.credential_id, "type": "public-key", "response": response,
            }),
        }
        self.assertEqual(self._post("login", "finish", client=Client(), **payload).status_code, 403)
        with patch("accounts.passkeys.verify_authentication_response", return_value=SimpleNamespace(new_sign_count=2)) as verify:
            self.assertEqual(self._post("login", "finish", **payload).json(), {"next": "/"})
            self.assertTrue(verify.call_args.kwargs["require_user_verification"])
            self.assertEqual(verify.call_args.kwargs["credential_current_sign_count"], 1)
            self.assertNotIn("reauth_at", self.client.session)
            self.assertTrue(LoginDevice.objects.filter(user=self.user, method=AuthAudit.Method.PASSKEY).exists())
            data = self._post("reauth").json()
            self.assertEqual(data["publicKey"]["allowCredentials"][0]["id"], key.credential_id)
            payload.update(token=data["token"], next=self.manage)
            verify.return_value.new_sign_count = 3
            self.assertEqual(self._post("reauth", "finish", **payload).json(), {"next": self.manage})
            self.assertIn("reauth_at", self.client.session)
            key.refresh_from_db()
            self.assertEqual(key.sign_count, 3)
            self.assertIsNotNone(key.last_used_at)

    def test_invalid_payload_and_insecure_context(self):
        url = reverse("accounts:passkey_ceremony", args=("login", "start"))
        self.assertEqual(self.client.post(url).status_code, 400)
        self.assertEqual(self.client.get(url, secure=True).status_code, 405)
        data = self._post("login").json()
        self.assertEqual(self._post("login", "finish", token=data["token"], credential="{}").status_code, 403)
        self.assertNotIn("_auth_user_id", self.client.session)

    @override_settings(GOOGLE_CLIENT_ID="")
    def test_reauth_offers_only_passkeys_matching_the_current_domain(self):
        self._confirm()
        self._register()
        url = reverse("accounts:reauth")
        matching = self.client.get(url, secure=True, HTTP_HOST="testserver:443")
        self.assertContains(matching, 'id="passkeyReauth"')
        self.assertNotContains(matching, "请联系管理员恢复 Google 登录")
        with self.settings(ALLOWED_HOSTS=["testserver", "other.example"]):
            other = self.client.get(url, secure=True, HTTP_HOST="other.example")
            self.assertNotContains(other, 'id="passkeyReauth"')
            self.assertContains(self.client.get(self.manage, secure=True, HTTP_HOST="other.example"), "其他域名")

    def test_registration_handles_explicit_default_port(self):
        self._confirm()
        url = reverse("accounts:passkey_ceremony", args=("register", "start"))
        prompt = self.client.post(url, secure=True, HTTP_HOST="testserver:443").json()
        payload = {"token": prompt["token"], "handle": prompt["handle"], "credential": "{}", "name": "电脑"}
        result = SimpleNamespace(credential_id=b"other-key", credential_public_key=b"public-key", sign_count=0)
        with patch("accounts.passkeys.verify_registration_response", return_value=result) as verify:
            self.assertEqual(self._post("register", "finish", **payload).status_code, 200)
            self.assertEqual(verify.call_args.kwargs["expected_origin"], "https://testserver")

    def test_expired_or_invalid_passkey_edit_preserves_key_and_explains_retry(self):
        self._confirm()
        key = self._register()
        blank = self.client.post(self.manage, {"action": "rename", "key": key.pk, "name": "   "}, follow=True)
        self.assertContains(blank, "请重新命名")
        session = self.client.session
        session.pop("reauth_at")
        session.save()
        expired = self.client.post(self.manage, {"action": "remove", "key": key.pk}, follow=True)
        self.assertContains(expired, "本次修改未保存")
        self.assertTrue(Passkey.objects.filter(name="手机", pk=key.pk).exists())

    @override_settings(GOOGLE_CLIENT_ID="test-web.apps.googleusercontent.com")
    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_first_password_requires_recent_google_confirmation_even_with_passkey(self, verify):
        self._confirm()
        key = self._register()
        identity = GoogleIdentity.objects.create(user=self.user, sub="google-profile")
        session = self.client.session
        session["google_sub"] = identity.sub
        session["google_bound"] = str(identity.linked_at)
        session["google_login_at"] = int(timezone.now().timestamp()) - 3600
        session.save()
        profile = reverse("accounts:profile")
        reauth = reverse("accounts:reauth")
        self.assertContains(self.client.get(reauth), 'id="passkeyReauth"')
        confirmation = self.client.get(reauth, {"next": profile + "#password"})
        self.assertNotContains(confirmation, 'id="passkeyReauth"')
        payload = {"password_submit": "1", "new_password1": "InitialPassword99!", "new_password2": "InitialPassword99!"}
        self.assertContains(self.client.post(profile, payload), "请先确认 Google 账号")
        self.user.refresh_from_db()
        self.assertFalse(self.user.has_usable_password())
        verify.return_value = {
            "sub": identity.sub, "email": "profile@example.com", "email_verified": True,
            "nonce": confirmation.context["google_nonce"],
        }
        result = self.client.post(
            reverse("accounts:reauth_google"), {"credential": "confirmed"}, content_type="application/json",
        )
        self.assertEqual(result.status_code, 200)
        success = self.client.post(profile, payload, follow=True)
        self.assertContains(success, "原恢复码已失效")
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(payload["new_password1"]))
        self.assertTrue(self.user.passkeys.filter(pk=key.pk).exists())
        self.assertEqual(self.user.google_identity.sub, identity.sub)

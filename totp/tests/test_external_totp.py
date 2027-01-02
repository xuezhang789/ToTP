from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import Client
from django.test import TestCase
from django.test import override_settings
from django.urls import reverse
import json


@override_settings(EXTERNAL_TOOL_ENABLED=True)
class ExternalTotpPageTests(TestCase):
    def test_guest_and_signed_in_user_see_generator_and_secret_notice(self):
        for signed_in in (False, True):
            with self.subTest(signed_in=signed_in):
                if signed_in:
                    self.client.force_login(get_user_model().objects.create_user("generator_user"))
                response = self.client.get(reverse("totp:external_totp_tool"))
                self.assertContains(response, "settings-workspace")
                self.assertContains(response, "account-panel")
                for element_id in ("totp-form", "result-card", "secret-note"):
                    self.assertContains(response, f'id="{element_id}"', count=1)
                self.assertContains(response, "密钥会发送至本站服务器计算，不会保存到账号。")

    def test_display_options_fall_back_independently(self):
        for digits, period, expected in (
            ("8", "120", ("8", "120")),
            ("8", "37", ("8", "37")),
            ("6", "121", ("6", "30")),
            ("9", "0", ("6", "30")),
            ("9", "120", ("6", "120")),
            ("8", "0", ("8", "30")),
        ):
            with self.subTest(digits=digits, period=period):
                response = self.client.get(reverse("totp:external_totp_tool"), {"digits": digits, "period": period})
                self.assertEqual((response.context["prefill_digits"], response.context["prefill_period"]), expected)


class ExternalTotpRateLimitTests(TestCase):
    def setUp(self):
        cache.clear()
        self.url = reverse("totp:external_totp")
        self.payload = {
            "secret": "JBSWY3DPEHPK3PXP",
        }

    def test_allows_requests_within_limit(self):
        for _ in range(20):
            response = self.client.post(self.url, self.payload)
            self.assertEqual(response.status_code, 200)
            payload = response.json()
            self.assertTrue(payload["ok"])

    def test_blocks_requests_over_limit(self):
        for _ in range(20):
            self.client.post(self.url, self.payload)

        response = self.client.post(self.url, self.payload)
        self.assertEqual(response.status_code, 429)
        payload = response.json()
        self.assertFalse(payload["ok"])
        self.assertIn("请求过于频繁", payload["message"])


class ExternalTotpCsrfTests(TestCase):
    def setUp(self):
        cache.clear()
        self.url = reverse("totp:external_totp")

    @override_settings(EXTERNAL_TOOL_ENABLED=True)
    def test_csrf_exempt_allows_post_without_token(self):
        client = Client(enforce_csrf_checks=True)
        response = client.post(self.url, {"secret": "JBSWY3DPEHPK3PXP"})
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertTrue(payload["ok"])

    @override_settings(EXTERNAL_TOOL_ENABLED=True, EXTERNAL_TOTP_MAX_BODY_BYTES=32)
    def test_rejects_oversized_request_body(self):
        response = self.client.post(
            self.url,
            data=json.dumps({"secret": "JBSWY3DPEHPK3PXP", "note": "x" * 128}),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 413)
        payload = response.json()
        self.assertFalse(payload["ok"])
        self.assertIn("请求体过大", payload["message"])

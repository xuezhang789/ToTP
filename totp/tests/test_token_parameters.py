import base64
import json
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from totp.backup_center import backup_status
from totp.importers import parse_import_payload
from totp.models import TOTPEntry
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase
from totp.tests.test_google_migration import packet
from totp.utils import TOKEN_DEFAULTS, encrypt_str, entry_parameters, totp_code_base32

SECRET = "JBSWY3DPEHPK3PXP"
CUSTOM = {"algorithm": "SHA512", "digits": 8, "period": 60}
URI = f"otpauth://totp/Cloud?secret={SECRET}&algorithm=sha512&digits=8&period=60"


class TokenParametersTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("issuer-test")
        self.login(self.user)

    def login(self, user):
        self.client.force_login(user)
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()

    def test_rfc6238_appendix_b_vectors_at_59_seconds(self):
        for length, algorithm, expected in [(20, "SHA1", "94287082"), (32, "SHA256", "46119246"), (64, "SHA512", "90693936")]:
            encoded = base64.b32encode((b"1234567890" * 7)[:length]).decode()
            self.assertEqual(totp_code_base32(encoded, 8, 30, 59, algorithm=algorithm), (expected, 1))

    def test_api_and_share_agree_for_mixed_token_periods(self):
        self.client.post(reverse("totp:add"), {"secret": URI, "digits": 6})
        entry = TOTPEntry.objects.get()
        self.assertEqual(entry_parameters(entry), CUSTOM)
        basic = TOTPEntry.objects.create(user=self.user, name="Old", secret_encrypted=encrypt_str(SECRET))
        self.assertEqual(entry_parameters(basic), TOKEN_DEFAULTS)
        link = self.client.post(reverse("totp:one_time_create", args=[entry.pk]), {"duration": 5, "max_views": 2}).json()
        now = timezone.now().replace(second=7, microsecond=0)
        expected, seconds = totp_code_base32(SECRET, timestamp=now.timestamp(), **CUSTOM)
        with patch("django.utils.timezone.now", return_value=now):
            for params in [{}, {"space": "personal", "ids": f"{entry.pk},{basic.pk}"}]:
                response = self.client.get(reverse("totp:api_tokens"), params)
                items = {item["id"]: item for item in response.json()["items"]}
                self.assertEqual(items[entry.pk], {"id": entry.pk, "period": 60, "remaining": seconds, "code": expected})
                self.assertEqual((len(items[basic.pk]["code"]), items[basic.pk]["remaining"]), (6, 23))
            response = self.client.get(link["path"])
            self.assertEqual((response.context["code"], response.context["remaining"]), (expected, 53))

    def test_manual_parameters_validation_and_editing(self):
        for invalid in ({"digits": 5}, {"period": 0}, {"period": 121}, {"period": "16.7"}, {"algorithm": "MD5"}):
            response = self.client.post(reverse("totp:add"), {
                "name": "Cloud", "secret": SECRET, **invalid,
            }, HTTP_X_REQUESTED_WITH="fetch")
            self.assertEqual(response.status_code, 400)
        self.client.post(reverse("totp:add"), {"name": "Cloud", "secret": SECRET, **CUSTOM})
        entry = TOTPEntry.objects.get()
        self.assertEqual(entry_parameters(entry), CUSTOM)
        url = reverse("totp:rename_entry", args=[entry.pk])
        self.assertEqual(self.client.post(url, {"name": entry.name, "period": 8}).status_code, 400)
        self.assertEqual(self.client.post(url, {"name": entry.name, "period": 45}).status_code, 200)
        self.client.post(url, {"name": "updated"})
        entry.refresh_from_db()
        self.assertEqual(entry_parameters(entry), {**CUSTOM, "period": 45})

    def test_mixed_txt_legacy_rows_and_parameterized_rows_survive_selection(self):
        self.client.post(reverse("totp:add"), {"name": "Legacy", "secret": SECRET})
        self.client.post(reverse("totp:add"), {"name": "Cloud", "secret": URI})
        data = b"".join(self.client.get(reverse("totp:export")).streaming_content)
        self.assertIn((SECRET + "|Legacy\n").encode(), data)
        self.assertIn(b"otpauth://totp/Cloud?", data)
        target = get_user_model().objects.create_user("mixed-txt")
        self.login(target)
        preview = self.client.post(reverse("totp:batch_import_preview"), {
            "mode": "file", "file": SimpleUploadedFile("mixed.txt", data),
        }).json()
        self.assertEqual(preview["summary"]["new"], 2)
        self.assertNotIn(SECRET, str(preview))
        self.assertEqual(preview["entries"][0]["options"], CUSTOM)
        self.assertNotIn("options", preview["entries"][1])
        result = self.client.post(reverse("totp:batch_import_apply"), {
            "preview_token": preview["preview_token"], "selected": [0],
        }, content_type="application/json")
        self.assertEqual(result.json()["created"], 1)
        self.assertEqual(entry_parameters(TOTPEntry.objects.get(user=target)), CUSTOM)

    def test_manual_csv_authy_google_and_backup_restore(self):
        files = [
            SimpleUploadedFile("authy.json", json.dumps([{"name": "A", "secret": SECRET, **CUSTOM}]).encode()),
            SimpleUploadedFile("split.json", json.dumps([{
                "name": "A", "secret": f"otpauth://totp/A?secret={SECRET}&digits=8",
                "algorithm": "SHA512", "period": 60,
            }]).encode()),
            SimpleUploadedFile("bitwarden.csv", f"name,login_totp\nB,{URI}".encode()),
        ]
        for data in [parse_import_payload(manual_text=URI), *(parse_import_payload(uploaded_file=f) for f in files)]:
            self.assertEqual(data.entries[0].options, CUSTOM)
        item = parse_import_payload(manual_text=packet("A", algorithm=2, digits=2)).entries[0]
        self.assertEqual(item.options, {"algorithm": "SHA256", "digits": 8, "period": 30})
        self.client.post(reverse("totp:add"), {"name": "Cloud | 用户", "secret": URI})
        body = b"".join(self.client.get(reverse("totp:export")).streaming_content)
        self.assertEqual(parse_import_payload(manual_text=body.decode()).entries[0].options, CUSTOM)
        for notes in ("", "custom details"):
            self.login(self.user)
            TOTPEntry.objects.filter(user=self.user).update(notes=notes, **CUSTOM)
            password = "test custom backup"
            blob = self.client.post(reverse("totp:export_encrypted"), {
                "passphrase": password, "passphrase2": password,
            }).content
            self.assertNotIn(SECRET.encode(), blob)
            self.assertEqual(backup_status(self.user)["changed_count"], 0)
            TOTPEntry.objects.filter(user=self.user).update(period=45)
            self.assertEqual(backup_status(self.user)["changed_count"], 1)
            target = get_user_model().objects.create_user(f"backup-{bool(notes)}")
            self.login(target)
            preview = self.client.post(reverse("totp:batch_import_preview"), {
                "mode": "file", "file": SimpleUploadedFile("import.json", blob), "passphrase": password,
            }).json()
            self.assertEqual(preview["entries"][0]["options"], CUSTOM)
            result = self.client.post(reverse("totp:batch_import_apply"), {
                "preview_token": preview["preview_token"],
            }, content_type="application/json")
            self.assertEqual(result.json()["created"], 1)
            entry = TOTPEntry.objects.get(user=target)
            self.assertEqual(entry_parameters(entry), CUSTOM)
            self.assertEqual(entry.notes, notes)


class TokenParametersBrowserTests(BrowserLiveServerTestCase):
    def test_manual_parameter_draft_survives_uri_and_filtered_add_returns_to_list(self):
        password = "StrongPass123!"
        user = self.user_model.objects.create_user(username="params_draft", password=password)
        page = self.page
        self._login_via_form(page, user.username, password)
        page.goto(self._absolute_url(reverse("totp:list") + "?tag=nothing"))
        page.click('#searchForm button[data-bs-target="#addModal"]')
        page.click("#addEntryForm .token-settings summary")
        page.select_option("#addEntryForm [name=algorithm]", "SHA256")
        page.fill("#addEntryForm [name=period]", "45")
        page.fill("#secretInput", URI)
        self.assertEqual(page.input_value("#addEntryForm [name=algorithm]"), "SHA512")
        page.fill("#secretInput", SECRET)
        self.assertEqual(page.input_value("#addEntryForm [name=algorithm]"), "SHA256")
        self.assertEqual(page.input_value("#addEntryForm [name=period]"), "45")
        page.fill("#addEntryName", "Expected")
        with page.expect_navigation():
            page.click("#addEntrySubmitBtn")
        page.wait_for_selector(".copy-btn:enabled")
        self.assertNotIn("tag=", page.url)
        self.assertEqual(TOTPEntry.objects.get(user=user).period, 45)

    def test_auto_detection_manual_reset_edit_refresh_and_offline_code(self):
        password = "StrongPass123!"
        user = self.user_model.objects.create_user(username="param_user", password=password)
        page = self.page
        page.set_viewport_size({"width": 375, "height": 760})
        self._login_via_form(page, user.username, password)
        page.click('#searchForm button[data-bs-target="#addModal"]')
        page.fill("#secretInput", URI)
        self.assertEqual(page.input_value('#addModal [name=algorithm]'), "SHA512")
        self.assertTrue(page.is_disabled('#addModal [name=period]'))
        page.fill("#secretInput", SECRET)
        self.assertEqual(page.input_value('#addModal [name=period]'), "30")
        self.assertTrue(page.is_enabled('#addModal [name=period]'))
        page.fill("#secretInput", URI)
        page.click("#addEntrySubmitBtn")
        page.wait_for_selector(".copy-btn.is-long:enabled")
        self.assertEqual(len(page.get_attribute(".copy-btn", "data-code")), 8)
        page.click(".token-toggle")
        page.click(".rename-btn")
        self.assertEqual(page.input_value('#renameModal [name=period]'), "60")
        page.select_option('#renameModal [name=digits]', "6")
        page.click("#renameSubmitBtn")
        page.wait_for_function("document.querySelector('.copy-btn').dataset.code.length === 6")
        self.client.force_login(user)
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()
        body = self.client.get(reverse("totp:export_offline")).content
        page.route("**/demo-token", lambda route: route.fulfill(content_type="text/html", body=body))
        page.clock.set_fixed_time("2026-01-01T12:00:17Z")
        page.goto(self._absolute_url("/demo-token"))
        page.wait_for_selector('[data-role="copy"]:enabled')
        now = page.evaluate("Date.now() / 1000")
        expected = totp_code_base32(SECRET, 6, 60, now, algorithm="SHA512")[0]
        self.assertEqual(page.locator(".offline-code").text_content(), expected)

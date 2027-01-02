import base64
from urllib.parse import parse_qs, quote, unquote, urlsplit

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from totp.models import Group, Team, TeamAsset, TeamMembership, TOTPEntry
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase
from totp.utils import decrypt_str


def packet(name, *, index=0, size=1, batch=5, kind=2, algorithm=1, digits=1):
    # 合成的测试数据，内层为账号信息，外层包含账号列表及四个批次字段。
    raw_name = name.encode()
    item = b"\x0a\x0a1234567890\x12" + bytes([len(raw_name)]) + raw_name + b"\x1a\x04Mail"
    item += bytes([32, algorithm, 40, digits, 48, kind])
    body = bytes([10, len(item)]) + item + bytes([16, 1, 24, size, 32, index, 40, batch])
    return "otpauth-migration://offline?data=" + quote(base64.b64encode(body).decode(), safe="")


class GoogleMigrationTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user(username="migrate")
        self.client.force_login(self.user)
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()

    def preview(self, *pages, **params):
        return self.client.post(reverse("totp:batch_import_preview"), {
            "mode": "migration", "manual_text": "\n".join(pages), **params,
        })

    def apply(self, payload, selected):
        return self.client.post(reverse("totp:batch_import_apply"), {
            "preview_token": payload["preview_token"], "selected": selected,
        }, content_type="application/json")

    def test_pages_order_duplicates_selection_group_and_private_preview(self):
        group = Group.objects.create(name="邮箱", user=self.user)
        first = packet("Mail:alice", size=2)
        second = packet("小张", size=2, index=1)
        response = self.preview(second, first, first, group_id=group.pk)
        self.assertEqual(response.status_code, 200)
        result = response.json()
        self.assertEqual([e["name"] for e in result["entries"]], ["Mail · alice", "Mail · 小张"])
        self.assertIn("重复", result["warnings"][0])
        self.assertNotIn("GEZDGNBVGY3TQOJQ", str(result))
        self.assertNotIn("GEZDGNBVGY3TQOJQ", str(self.client.session.items()))
        for invalid in ([], [0, 0], [False], [2], [-1], [0.0], "0"):
            self.assertEqual(self.apply(result, invalid).status_code, 400)
        self.assertEqual(self.apply(result, [1]).json()["created"], 1)
        entry = TOTPEntry.objects.get()
        self.assertEqual((entry.name, entry.group), ("Mail · 小张", group))
        self.assertEqual(decrypt_str(entry.secret_encrypted), "GEZDGNBVGY3TQOJQ")
        preview = self.preview(second, first).json()
        self.assertEqual(preview["summary"]["existing"], 1)
        self.assertEqual(self.apply(preview, [1]).status_code, 400)
        self.assertEqual(self.apply(preview, [0]).json()["created"], 1)

    def test_incomplete_conflicting_and_invalid_inputs(self):
        first = packet("A", size=2)
        for pages in [
            [first], [first, packet("B", size=2, index=1, batch=6)], [first, packet("C", size=2)],
            [packet("D", kind=1)], [packet("E", algorithm=4)], ["otpauth-migration://offline?data=AA"],
            ["otpauth-migration://offline?data=AA%"], [packet("F", index=1)], [""],
        ]:
            response = self.preview(*pages)
            self.assertEqual(response.status_code, 400)
            self.assertNotIn("otpauth-migration:", str(response.json()))
        self.assertIn("第 2 张", self.preview(first).json()["errors"][0])
        self.assertFalse(TOTPEntry.objects.exists())

    def test_single_qr_can_hold_multiple_items_with_partial_warnings(self):
        parts = [packet("one"), packet("one"), packet("one", digits=2), packet("skip", kind=1)]
        rows = [base64.b64decode(unquote(part.split("data=")[1]))[:-8] for part in parts]
        # 首张二维码可以省略值为 0 的页码，批次号是有符号的 32 位整数。
        body = b"".join(rows) + b"\x10\x01\x18\x01\x28" + b"\xff" * 9 + b"\x01"
        link = "otpauth-migration://offline?data=" + quote(base64.b64encode(body).decode(), safe="")
        result = self.preview(link).json()
        self.assertEqual([e["name"] for e in result["entries"]], ["Mail · one", "Mail · one (2)"])
        self.assertEqual(len(result["warnings"]), 3)
        self.assertEqual(self.apply(result, [0, 1]).json()["created"], 2)
        self.assertEqual(set(TOTPEntry.objects.values_list("digits", flat=True)), {6, 8})

    def test_group_change_requires_a_new_preview(self):
        group = Group.objects.create(name="工程", user=self.user)
        payload = self.preview(packet("account"), group_id=group.pk).json()
        group.delete()
        # 删除后重新创建的同名分组并非原来选定的目的地。
        Group.objects.create(name="工程", user=self.user)
        self.assertEqual(self.apply(payload, [0]).status_code, 409)
        self.assertFalse(TOTPEntry.objects.exists())

    def test_asset_destination(self):
        team = Team.objects.create(owner=self.user, name="Team")
        TeamMembership.objects.create(team=team, user=self.user, role=TeamMembership.Role.OWNER)
        asset = TeamAsset.objects.create(team=team, name="Asset")
        payload = self.preview(packet("alice"), space=f"team:{team.pk}", asset_id=asset.pk).json()
        self.assertEqual(self.apply(payload, [0]).status_code, 200)
        self.assertEqual(TOTPEntry.objects.get().asset, asset)


class MigrationDialogTests(BrowserLiveServerTestCase):
    def test_smart_return_and_pasted_pages_recognize_group(self):
        password = "StrongPass123!"
        user = self.user_model.objects.create_user(username="qr_filter", password=password)
        group = Group.objects.create(name="Test", user=user)
        page = self.page
        self._login_via_form(page, user.username, password)
        query = "tag=dev&service=mail&recent=7&mark=either"
        page.goto(self._absolute_url(reverse("totp:list") + "?" + query))
        with page.expect_navigation():
            page.evaluate("bootstrap.Modal.getOrCreateInstance(document.getElementById('importModal')).show()")
        next_url = parse_qs(urlsplit(page.url).query)["next"][0]
        filters = parse_qs(urlsplit(next_url).query)
        for key, expected in parse_qs(query).items():
            self.assertEqual(filters[key], expected)
        page.fill("#reauthPassword", password)
        with page.expect_navigation():
            page.click(".auth-submit-btn")
        page.click('label[for="importModeMigration"]')
        page.select_option("#migrationGroup", str(group.pk))
        page.evaluate("""pages => {
            const clipboardData = new DataTransfer();
            clipboardData.setData('text/plain', pages);
            document.getElementById('migrationChoose').dispatchEvent(new ClipboardEvent('paste', {
                clipboardData, bubbles: true, cancelable: true,
            }));
        }""", "\n".join([packet("A", size=2), packet("B", size=2, index=1)]))
        page.click("#importPreviewBtn")
        page.wait_for_selector("#importPreviewSummary:focus")
        self.assertIn("Test", page.inner_text("#importPreviewBody"))
        self.assertEqual(page.locator("#importPreviewBody tr").count(), 2)

    def test_camera_pages_and_selective_import(self):
        password = "StrongPass123!"
        user = self.user_model.objects.create_user(username="qr_user", password=password)
        page = self.page
        page.set_viewport_size({"width": 360, "height": 740})
        self._login_via_form(page, user.username, password)
        with page.expect_navigation():
            page.evaluate("bootstrap.Modal.getOrCreateInstance(document.getElementById('importModal')).show()")
        page.fill("#reauthPassword", password)
        with page.expect_navigation():
            page.click(".auth-submit-btn")
        page.click('label[for="importModeMigration"]')
        page.evaluate("""pages => {
            const canvas = document.createElement('canvas');
            const stream = canvas.captureStream(5);
            const context = canvas.getContext('2d');
            const tick = setInterval(() => {
                if (window.track.readyState === 'ended') clearInterval(tick);
                else context.fillRect(0, 0, 40, 40);
            }, 50);
            window.track = stream.getVideoTracks()[0];
            navigator.mediaDevices.getUserMedia = async () => stream;
            window.TotpQrReader = {load: async () => ({}), readImage: () => pages.shift()};
        }""", [packet("A", size=2), packet("B", size=2, index=1)])
        page.click("#migrationCamera")
        page.wait_for_selector('#migrationStatus:text("2 张")')
        page.click("#importPreviewBtn")
        page.wait_for_selector("#importPreviewSummary:focus")
        self.assertEqual(page.evaluate("window.track.readyState"), "ended")
        page.uncheck("#importCheckAll")
        self.assertTrue(page.is_disabled("#importApplyBtn"))
        page.locator("#importPreviewBody input").last.check()
        with page.expect_navigation():
            page.click("#importApplyBtn")
        self.assertEqual(TOTPEntry.objects.get().name, "Mail · B")

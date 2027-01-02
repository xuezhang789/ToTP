import base64

from django.test import override_settings
from django.urls import reverse

from totp.tests.test_browser_e2e import BrowserLiveServerTestCase
from totp.utils import totp_code_base32

DEMO = "JBSWY3DPEHPK3PXP"


@override_settings(EXTERNAL_TOOL_ENABLED=True)
class LocalGeneratorTests(BrowserLiveServerTestCase):
    def setUp(self):
        super().setUp()
        self.calls = []
        self.page.route("**" + reverse("totp:external_totp"), self.record_call)
        self.page.goto(reverse("totp:external_totp_tool"))

    def record_call(self, route):
        self.calls.append(route.request.method)
        route.fulfill(status=503, body="")

    def test_standard_vectors_offline_and_explicit_server_opt_in(self):
        page = self.page
        page.evaluate("Date.now = () => 59000")
        self.assertTrue(page.is_checked('[name=mode][value=local]'))
        self.assertTrue(page.is_visible("#localNote"))
        self.assertFalse(page.is_visible("#serverNote"))
        self.context.set_offline(True)
        page.select_option("#digits-input", "8")
        # RFC 6238 附录 B. 以标准向量核对三种算法。
        for algorithm, length, expected in [
            ("SHA1", 20, "94287082"), ("SHA256", 32, "46119246"), ("SHA512", 64, "90693936")
        ]:
            with self.subTest(algorithm=algorithm):
                key = base64.b32encode((b"1234567890" * 7)[:length]).decode()
                page.select_option("#algorithm-input", algorithm)
                page.fill("#secret-input", key)
                page.click("#refresh-btn")
                page.wait_for_selector("#copy-btn:enabled")
                self.assertEqual(page.text_content("#otp-code"), expected)
                self.assertFalse(page.evaluate("new FormData(document.querySelector('#totp-form')).has('secret')"))
                self.assertNotIn(key, page.evaluate("JSON.stringify([localStorage, sessionStorage])"))
        self.context.set_offline(False)
        page.get_by_text("本站计算", exact=True).click()
        self.assertEqual(page.input_value("#secret-input"), "")
        self.assertEqual(page.input_value("#algorithm-input"), "SHA1")
        self.assertTrue(page.is_disabled("#copy-btn"))
        self.assertTrue(page.is_visible("#serverNote"))
        self.assertEqual(self.calls, [])
        page.fill("#secret-input", DEMO)
        page.click("#refresh-btn")
        page.wait_for_selector('#quickStatus:has-text("生成失败")')
        self.assertEqual(self.calls, ["POST"])
        page.click("button[type=reset]")
        self.assertTrue(page.is_checked('[name=mode][value=local]'))
        self.assertEqual(page.input_value("#secret-input"), "")

    def test_local_refresh_preserves_privacy_and_ignores_outdated_work(self):
        page = self.page
        page.clock.install(time="2026-01-01T00:00:01Z")
        page.select_option("#period-input", "15")
        page.fill("#secret-input", "jbsw y3dp-ehpk3pxp")
        page.click("#refresh-btn")
        page.wait_for_selector("#copy-btn:enabled")
        code = page.text_content("#otp-code")
        self.assertEqual(code, totp_code_base32(DEMO, timestamp=1767225601, period=15)[0])
        self.context.set_offline(True)
        page.clock.fast_forward(15000)
        page.wait_for_function("before => document.querySelector('#otp-code:enabled')?.textContent !== before", arg=code)
        page.wait_for_selector("#copy-btn:enabled")
        self.assertEqual(page.text_content("#otp-code"), totp_code_base32(DEMO, timestamp=1767225616, period=15)[0])
        page.evaluate("""() => {
          window.TotpLocal.calculateTOTP = () => new Promise(resolve => { window.finish = resolve; });
          document.querySelector('#refresh-btn').click();
        }""")
        page.fill("#secret-input", DEMO)
        page.evaluate("finish({otp:'123456', remaining: 14})")
        self.assertTrue(page.is_disabled("#copy-btn"))
        page.evaluate("window.dispatchEvent(new Event('pagehide'))")
        self.assertEqual(page.input_value("#secret-input"), "")
        self.assertEqual(self.calls, [])

    def test_custom_period_and_backward_clock_jump_never_copy_previous_cycle(self):
        page = self.page
        page.evaluate("Date.now = () => 112000")
        page.fill("#secret-input", f"otpauth://totp/Test?secret={DEMO}&period=037&algorithm=SHA256&digits=8")
        page.click("#refresh-btn")
        page.wait_for_selector("#copy-btn:enabled")
        self.assertEqual(page.input_value("#period-input"), "37")
        self.assertEqual(page.text_content("#otp-code"), totp_code_base32(DEMO, 8, 37, 112, algorithm="SHA256")[0])
        page.evaluate("""() => {
            Date.now = () => 75000;
            document.querySelector('#copy-btn').click();
        }""")
        page.wait_for_selector("#copy-btn:enabled")
        self.assertEqual(page.text_content("#otp-code"), totp_code_base32(DEMO, 8, 37, 75, algorithm="SHA256")[0])
        self.assertEqual(page.evaluate("window.__copiedTexts"), [])
        page.evaluate("""() => {
            Object.defineProperty(document, 'hidden', {configurable:true, value:true});
            document.dispatchEvent(new Event('visibilitychange'));
        }""")
        self.assertTrue(page.is_disabled("#copy-btn"))
        self.assertEqual(page.text_content("#otp-code"), "••••••••")
        page.evaluate("""() => {
            Date.now = () => 149000;
            delete document.hidden;
            document.dispatchEvent(new Event('visibilitychange'));
        }""")
        page.wait_for_selector("#copy-btn:enabled")
        self.assertEqual(page.text_content("#otp-code"), totp_code_base32(DEMO, 8, 37, 149, algorithm="SHA256")[0])
        self.assertEqual(self.calls, [])

    def test_invalid_setup_parameters_and_server_mode_never_upload_link(self):
        page = self.page
        uri = f"otpauth://totp/Test?secret={DEMO}"
        for extra in ["&period=14", "&period=121", "&period=3e1", "&period=15&period=30", "&x=1" * 64]:
            page.fill("#secret-input", uri + extra)
            page.click("#refresh-btn")
            page.wait_for_selector("#secret-input[aria-invalid=true]")
            self.assertTrue(page.is_disabled("#copy-btn"))
        page.get_by_text("本站计算", exact=True).click()
        page.fill("#secret-input", uri)
        page.click("#refresh-btn")
        page.wait_for_selector('#form-alert:has-text("请切回本地计算")')
        self.assertEqual(self.calls, [])

    def test_invalid_input_and_unavailable_web_crypto_do_not_upload(self):
        page = self.page
        for value in ("short", DEMO + "7", "!" + DEMO):
            page.fill("#secret-input", value)
            page.click("#refresh-btn")
            page.wait_for_selector("#secret-input[aria-invalid=true]")
            self.assertTrue(page.is_disabled("#copy-btn"))
        page.evaluate("Object.defineProperty(window.crypto, 'subtle', {value: undefined})")
        page.fill("#secret-input", DEMO)
        page.click("#refresh-btn")
        page.wait_for_selector('#form-alert:has-text("密钥未上传")')
        self.assertTrue(page.is_disabled("#copy-btn"))
        self.assertEqual(self.calls, [])

    def test_qr_settings_and_unsupported_paste(self):
        page = self.page
        page.evaluate("""() => {
          window.BarcodeDetector = class {
            async detect() {
              return [{rawValue: 'otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&digits=8&period=60&algorithm=SHA512'}];
            }
          };
        }""")
        page.set_input_files("#quickImage", {
            "name": "qr.png", "mimeType": "image/png",
            "buffer": base64.b64decode(
                "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jR4sAAAAASUVORK5CYII="
            )
        })
        page.wait_for_selector('#form-alert:has-text("已在本机识别")')
        self.assertEqual(page.input_value("#secret-input"), DEMO)
        self.assertEqual(page.input_value("#algorithm-input"), "SHA512")
        self.assertEqual(page.input_value("#period-input"), "60")
        self.assertEqual(page.input_value("#digits-input"), "8")
        self.assertTrue(page.is_enabled("#quickScan"))
        self.assertTrue(page.is_disabled("#copy-btn"))
        page.click("#refresh-btn")
        page.wait_for_selector("#copy-btn:enabled")
        page.evaluate("""() => {
          const data = new DataTransfer();
          data.setData('text/plain', 'otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&counter=1');
          document.querySelector('#secret-input').dispatchEvent(
              new ClipboardEvent('paste', {clipboardData: data, bubbles: true, cancelable: true}));
        }""")
        self.assertEqual(page.input_value("#secret-input"), "")
        self.assertTrue(page.is_disabled("#copy-btn"))
        self.assertEqual(self.calls, [])

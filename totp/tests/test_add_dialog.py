from totp.tests.test_browser_e2e import BrowserLiveServerTestCase


class AddDialogTests(BrowserLiveServerTestCase):
    def setUp(self):
        super().setUp()
        user = self.user_model.objects.create_user(username="add_dialog", password="StrongPass123!")
        self._login_via_form(self.page, user.username, "StrongPass123!")
        self.open_button = self.page.locator('#searchForm button[data-bs-target="#addModal"]')
        self.open_button.click()
        # 保留浏览器真实图片解码，仅替代测试环境中禁用的 CDN 识别库。
        self.page.evaluate("""async () => {
            window.ZXing = {
                BrowserQRCodeReader: class {},
                HTMLCanvasElementLuminanceSource: class {},
                BinaryBitmap: class {},
                HybridBinarizer: class {},
                DecodeHintType: {},
                QRCodeReader: class {
                    decode() { return {text: 'otpauth://totp/Mail?secret=JBSWY3DPEHPK3PXP'}; }
                },
            };
            const png = await new Promise(resolve => document.createElement('canvas').toBlob(resolve));
            window.pasteIntoDialog = text => {
                const data = new DataTransfer();
                if (text) data.setData('text/plain', text);
                else data.items.add(new File([png], 'qr.png', {type: 'image/png'}));
                return document.getElementById('secretInput').dispatchEvent(new ClipboardEvent('paste', {
                    clipboardData: data, bubbles: true, cancelable: true,
                }));
            };
        }""")

    def test_pasting_an_image_fills_masked_fields_and_leaves_text_paste_alone(self):
        page = self.page
        self.assertTrue(page.evaluate("pasteIntoDialog('plain text')"))
        page.click('[aria-controls="secretInput"]')
        self.assertFalse(page.evaluate("pasteIntoDialog()"))
        page.wait_for_selector("#addEntryAlert.alert-success")
        self.assertEqual(page.input_value("#addEntryName"), "Mail")
        self.assertTrue(page.input_value("#secretInput").startswith("otpauth://totp/"))
        self.assertEqual(page.get_attribute("#secretInput", "type"), "password")
        page.click("#addModal .btn-close")
        page.wait_for_function("!document.getElementById('secretInput').value")
        self.assertEqual(page.input_value("#addEntryName"), "")

    def test_late_qr_results_cannot_overwrite_manual_input_or_a_reopened_dialog(self):
        page = self.page
        page.evaluate("""() => {
            const decode = HTMLImageElement.prototype.decode;
            window.pendingScans = [];
            HTMLImageElement.prototype.decode = async function () {
                await decode.call(this);
                await new Promise(resolve => pendingScans.push(resolve));
            };
        }""")
        page.evaluate("pasteIntoDialog()")
        page.wait_for_function("pendingScans.length === 1")
        page.fill("#secretInput", "manual")
        self.assertTrue(page.is_enabled("#addEntrySubmitBtn"))
        page.evaluate("pendingScans.shift()()")
        self.assertEqual(page.input_value("#secretInput"), "manual")

        page.evaluate("pasteIntoDialog()")
        page.wait_for_function("pendingScans.length === 1")
        page.click("#addModal .btn-close")
        page.wait_for_function("!document.getElementById('secretInput').value")
        self.open_button.click()
        page.evaluate("pasteIntoDialog()")
        page.wait_for_function("pendingScans.length === 2")
        page.evaluate("pendingScans.shift()()")
        self.assertTrue(page.is_disabled("#addEntrySubmitBtn"))
        self.assertEqual(page.input_value("#secretInput"), "")
        page.evaluate("pendingScans.shift()()")
        page.wait_for_selector("#addEntryAlert.alert-success")
        self.assertTrue(page.is_enabled("#addEntrySubmitBtn"))

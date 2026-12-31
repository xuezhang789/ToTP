from pathlib import Path

from django.test import SimpleTestCase


class StaticAssetSafetyTests(SimpleTestCase):
    def import_scripts(self):
        # 干净检出时没有 collectstatic 产物，始终检查源码，构建后再覆盖两种输出目录。
        root = Path(__file__).resolve().parents[2]
        yield root / "static/js/import_modal.js"
        for output in ("staticfiles", "var/static"):
            yield from (root / output / "js").glob("import_modal*.js")

    def test_import_modal_staticfiles_has_no_row_innerhtml_injection(self):
        for path in self.import_scripts():
            content = path.read_text(encoding="utf-8")
            self.assertNotIn("tr.innerHTML", content)

    def test_import_modal_staticfiles_has_no_entry_interpolation_in_innerhtml(self):
        for path in self.import_scripts():
            content = path.read_text(encoding="utf-8")
            self.assertNotIn("${entry.", content)

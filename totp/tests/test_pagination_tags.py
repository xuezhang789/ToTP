from django.core.paginator import Paginator
from django.template.loader import render_to_string
from django.test import RequestFactory, SimpleTestCase, override_settings
from django.utils.translation import override


class PaginationTemplateTests(SimpleTestCase):
    def pagination(self, pages, current, keyword=""):
        paginator = Paginator(range(pages), 1)
        return render_to_string(
            "totp/_pagination.html",
            {
                "page_obj": paginator.page(current),
                "page_range": paginator.get_elided_page_range(current),
                "pagination_label": "密钥分页",
            },
            request=RequestFactory().get("/totp/list/", {"q": keyword, "modal": "edit"}),
        )

    def test_options_preserve_selection_and_links_keep_only_current_filters(self):
        first = self.pagination(50, 2, "first")
        second = self.pagination(50, 2, "new&filter")
        self.assertEqual(first.count("<option "), 50)
        self.assertIn('<option value="2" selected>第 2 / 50 页</option>', second)
        self.assertNotIn("first", second)
        self.assertNotIn("modal=", second)
        self.assertIn("q=new%26filter&amp;page=3", second)
        last = self.pagination(50, 50)
        self.assertEqual(last.count(" selected>"), 1)
        self.assertIn('<option value="50" selected>第 50 / 50 页</option>', last)

    def test_page_jump_boundaries(self):
        for pages, number in ((3, 0), (4, 4), (100, 100), (101, 0)):
            with self.subTest(pages=pages):
                self.assertEqual(self.pagination(pages, 1).count("<option "), number)

    @override_settings(USE_THOUSAND_SEPARATOR=True)
    def test_numeric_row_ids_never_include_digit_grouping(self):
        with override("en-us"):
            html = render_to_string(
                "totp/_results.html",
                {
                    "fragment": True,
                    "keep_pagination": True,
                    "entries": [{"pk": 1234567, "unchanged": True, "row_revision": "a&b"}],
                },
            )
        self.assertIn('data-id="1234567" data-keep="a&amp;b"', html)

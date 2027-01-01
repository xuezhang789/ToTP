from functools import lru_cache

from django import template
from django.utils.html import format_html_join

register = template.Library()


@register.simple_tag
def page_options(total, current):
    """只复用纯数字选项，筛选参数和分页链接仍由各请求单独生成。"""
    if not 1 <= current <= total <= 100:
        return ""
    return _options(int(total), int(current))


@lru_cache(maxsize=128)
def _options(total, current):
    return format_html_join(
        "\n",
        '<option value="{0}"{1}>第 {0} / {2} 页</option>',
        ((num, " selected" if num == current else "", total) for num in range(1, total + 1)),
    )

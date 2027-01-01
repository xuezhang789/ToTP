"""账号详情只用于描述与检索，网址不发起网络请求。"""
from urllib.parse import urlsplit

from django.core.exceptions import ValidationError
from django.core.validators import URLValidator

from .models import TOTPEntry

DETAIL_LABELS = {"service": "服务名称", "account": "账号", "website": "服务网址", "tags": "标签", "notes": "备注"}
DETAIL_FIELDS = tuple(DETAIL_LABELS)


class DetailError(ValueError):
    def __init__(self, field, message):
        self.field = field
        super().__init__(message)


def clean_details(data):
    result = {}
    for field in DETAIL_FIELDS:
        value = data.get(field, "")
        if not isinstance(value, str) or "\x00" in value:
            raise DetailError(field, f"{DETAIL_LABELS[field]}格式无效。")
        value = value.strip()
        if field == "notes":
            # 浏览器提交 textarea 时将换行编码为 CRLF，按输入框显示的换行计算长度。
            value = value.replace("\r\n", "\n").replace("\r", "\n")
        limit = TOTPEntry._meta.get_field(field).max_length
        if len(value) > limit:
            raise DetailError(field, f"{DETAIL_LABELS[field]}不能超过 {limit} 个字符。")
        result[field] = value
    if result["website"]:
        try:
            URLValidator(schemes=["http", "https"])(result["website"])
            if urlsplit(result["website"]).username is not None:
                raise ValueError
        except (ValidationError, ValueError) as exc:
            raise DetailError("website", "请填写不含登录凭据的 HTTP 或 HTTPS 网址。") from exc
    return result

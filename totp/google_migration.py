"""读取 Google 身份验证器导出的 MigrationPayload v1。

只解析该格式需要的两种 Protobuf 字段，限制单页长度及页数。
预览前先核对批次，错误信息不包含迁移链接或密钥。
"""

import base64
from urllib.parse import unquote

from django.views.decorators.debug import sensitive_variables

from .utils import token_parameters

PREFIX = "otpauth-migration://offline?data="
MAX_PAGES = 100
MAX_URI_LENGTH = 8192


def _varint(data, offset):
    value = 0
    for shift in range(0, 64, 7):
        if offset >= len(data):
            raise ValueError
        byte = data[offset]
        offset += 1
        value |= (byte & 127) << shift
        if byte < 128 and value < 2**64:
            return value, offset
    raise ValueError


def _message(data, *, page=False):
    """外层第 1 字段可包含多个账号，账号内各字段只允许出现一次。"""
    fields = {1: []} if page else {}
    offset = 0
    while offset < len(data):
        key, offset = _varint(data, offset)
        field, wire = key >> 3, key & 7
        if not 1 <= field <= (5 if page else 7):
            raise ValueError
        if field <= (1 if page else 3):
            if wire != 2:
                raise ValueError
            size, offset = _varint(data, offset)
            if size > len(data) - offset:
                raise ValueError
            value = data[offset:offset + size]
            offset += size
        elif wire == 0:
            value, offset = _varint(data, offset)
        else:
            raise ValueError
        if page and field == 1:
            fields[1].append(value)
        elif field in fields:
            raise ValueError
        else:
            fields[field] = value
    return fields


@sensitive_variables()
def decode_pages(text):
    pages, batch, warnings = {}, None, []
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not 1 <= len(lines) <= MAX_PAGES:
        raise ValueError(f"请提供同一批导出的 1 至 {MAX_PAGES} 张二维码。")
    for number, line in enumerate(lines, 1):
        try:
            if not line.startswith(PREFIX) or len(line) > MAX_URI_LENGTH:
                raise ValueError
            encoded = unquote(line[len(PREFIX):])
            raw = base64.b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
            page = _message(raw, page=True)
            size, index, batch_id = page.get(3, 1), page.get(4, 0), page.get(5, 0)
            if page.get(2) != 1 or not page[1] or not 0 <= index < size <= MAX_PAGES:
                raise ValueError
        except ValueError as exc:
            raise ValueError(f"第 {number} 张不是有效的 Google 身份验证器迁移码，请重新导出。") from exc
        if batch and batch != (batch_id, size):
            raise ValueError("检测到不同批次的二维码，请清空后按批次分别导入。")
        batch = batch_id, size
        if index in pages:
            if pages[index] != page[1]:
                raise ValueError(f"第 {index + 1} 页内容冲突，请清空并重新扫描同一批二维码。")
            warnings.append(f"第 {index + 1} 页重复，已自动跳过。")
        pages[index] = page[1]

    missing = [str(i + 1) for i in range(size) if i not in pages]
    if missing:
        raise ValueError(f"共 {size} 张迁移码，还需补充第 {'、'.join(missing)} 张。")
    return [row for i in range(size) for row in pages[i]], warnings


@sensitive_variables()
def decode_account(data):
    row = _message(data)
    if row.get(6) != 2:
        raise ValueError
    options = token_parameters({
        "algorithm": {1: "SHA1", 2: "SHA256", 3: "SHA512"}.get(row.get(4, 1)),
        "digits": {1: 6, 2: 8}.get(row.get(5, 1)),
    })
    account = row.get(2, b"").decode().strip()
    issuer = row.get(3, b"").decode().strip()
    if issuer and account.casefold().startswith(issuer.casefold() + ":"):
        account = account[len(issuer) + 1:].strip()
    secret = base64.b32encode(row.get(1, b"")).decode().rstrip("=")
    return " · ".join(filter(None, (issuer, account))), secret, options

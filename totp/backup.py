"""个人备份。v1 兼容原文本，v2 在同一密文内保存完整账号信息。"""

import base64
import csv
import io
import json
import os
from urllib.parse import quote, urlencode

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .details import DETAIL_FIELDS
from .utils import TOKEN_DEFAULTS, entry_parameters

ITERATIONS = 200_000


class BackupPassphraseRequired(ValueError):
    """已识别本站备份，导入界面应提示用户填写口令。"""


def _export_secret(secret, entry):
    # TXT 和加密备份的密钥字段均兼容标准设置链接，普通账号保持原格式。
    options = entry_parameters(entry)
    if options == TOKEN_DEFAULTS:
        return secret
    query = urlencode({"secret": secret, **options})
    return f"otpauth://totp/{quote(entry.name, safe='')}?{query}"


def export_row(secret, entry):
    fields = [_export_secret(secret, entry), entry.name]
    if entry.group_id:
        fields.append(entry.group.name)
    buffer = io.StringIO(newline="")
    csv.writer(buffer, delimiter="|").writerow(fields)
    return buffer.getvalue().removesuffix("\r\n") + "\n"


def serialize_backup(entries):
    entries = list(entries)
    if not any(getattr(entry, key) for entry, _ in entries for key in DETAIL_FIELDS):
        return 1, "".join(export_row(secret, entry) for entry, secret in entries).encode()
    rows = [
        {
            "name": entry.name, "secret": _export_secret(secret, entry), "group": entry.group.name if entry.group_id else "",
            "details": {key: getattr(entry, key) for key in DETAIL_FIELDS if getattr(entry, key)},
        }
        for entry, secret in entries
    ]
    return 2, json.dumps({"version": 2, "entries": rows}, ensure_ascii=False, separators=(",", ":")).encode()


def _cipher(password, salt):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITERATIONS)
    return Fernet(base64.urlsafe_b64encode(kdf.derive(password.encode())))


def encrypt_backup(plaintext: bytes, password: str) -> dict:
    salt = os.urandom(16)
    return {
        "version": 1,
        "kdf": {
            "name": "pbkdf2-sha256",
            "iterations": ITERATIONS,
            "salt": base64.urlsafe_b64encode(salt).decode(),
        },
        "cipher": {"name": "fernet", "token": _cipher(password, salt).encrypt(plaintext).decode()},
    }


def decrypt_backup(payload: dict, password: str) -> str:
    try:
        kdf, cipher = payload["kdf"], payload["cipher"]
        if (
            type(payload["version"]) is not int or payload["version"] not in (1, 2)
            or kdf["name"] != "pbkdf2-sha256"
            or kdf["iterations"] != ITERATIONS
            or cipher["name"] != "fernet"
            or not isinstance(cipher["token"], str)
        ):
            raise ValueError
        salt = base64.b64decode(kdf["salt"], altchars=b"-_", validate=True)
        if len(salt) != 16:
            raise ValueError
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("备份格式无效或版本不受支持") from exc
    if not password.strip():
        raise BackupPassphraseRequired("请输入导出时设置的备份口令")
    try:
        return _cipher(password.strip(), salt).decrypt(cipher["token"].encode()).decode()
    except (InvalidToken, UnicodeError) as exc:
        raise ValueError("备份口令错误或文件已损坏") from exc

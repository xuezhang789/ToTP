"""个人备份 v1。恢复只接受导出器使用的固定参数。"""

import base64
import csv
import io
import os

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ITERATIONS = 200_000


def export_row(secret, entry):
    fields = [secret, entry.name]
    if entry.group_id:
        fields.append(entry.group.name)
    buffer = io.StringIO(newline="")
    csv.writer(buffer, delimiter="|").writerow(fields)
    return buffer.getvalue().removesuffix("\r\n") + "\n"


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
            payload["version"] != 1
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
        raise ValueError("请输入导出时设置的备份口令")
    try:
        return _cipher(password.strip(), salt).decrypt(cipher["token"].encode()).decode()
    except (InvalidToken, UnicodeError) as exc:
        raise ValueError("备份口令错误或文件已损坏") from exc

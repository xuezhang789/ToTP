"""批量导入相关的解析辅助函数。"""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass
from typing import List

from .backup import decrypt_backup
from .utils import normalize_google_secret, parse_otpauth


@dataclass(slots=True)
class ParsedEntry:
    """标准化后的条目数据，方便写入数据库。"""

    name: str
    secret: str
    group: str
    source: str


@dataclass(slots=True)
class ParseResult:
    """解析操作的产出，包括条目、警告与错误。"""

    entries: List[ParsedEntry]
    warnings: List[str]
    errors: List[str]


BACKUP_SOURCE = "加密备份"
MAX_NAME_LEN = 64
MAX_GROUP_LEN = 40
MAX_UPLOAD_BYTES = 2 * 1024 * 1024


def parse_manual_text(text: str, *, source="手动粘贴") -> ParseResult:
    entries, warnings, seen = [], [], set()
    try:
        for idx, parts in enumerate(csv.reader(io.StringIO(text, newline=""), delimiter="|", strict=True), 1):
            if not parts or (len(parts) == 1 and not parts[0].strip()):
                continue
            secret = parts[0].strip()
            if len(parts) == 1 and secret.lower().startswith("otpauth://"):
                name, group = "", ""
            elif len(parts) in (2, 3):
                name, group = parts[1], parts[2] if len(parts) == 3 else ""
            else:
                warnings.append(f"第 {idx} 行格式无效，已忽略该行")
                continue
            _append_entry(entries, warnings, name, secret, group, source, seen, idx)
    except csv.Error:
        return ParseResult([], [], ["无法读取文本，请检查行长度、分隔符和引号"])
    return ParseResult(entries, warnings, [])


def parse_import_payload(*, manual_text=None, uploaded_file=None, passphrase="") -> ParseResult:
    if manual_text:
        return parse_manual_text(manual_text)
    if not uploaded_file:
        return ParseResult([], [], ["未提供可解析的内容"])

    raw_bytes = uploaded_file.read(MAX_UPLOAD_BYTES + 1)
    if not raw_bytes:
        return ParseResult([], [], ["上传文件为空"])
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        return ParseResult([], [], ["上传文件过大，请使用 2 MB 以内的文件"])
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeError:
        return ParseResult([], [], ["文件编码无效，请使用 UTF-8"])
    if text.lstrip().startswith(("{", "[")):
        return parse_authy_json(text, passphrase=passphrase)
    if (getattr(uploaded_file, "name", "") or "").lower().endswith(".txt") or text.lstrip().lower().startswith("otpauth://"):
        return parse_manual_text(text, source="文本备份")
    return parse_csv_data(text)


def parse_csv_data(data: str) -> ParseResult:
    try:
        reader = csv.DictReader(io.StringIO(data, newline=""), strict=True)
        if not reader.fieldnames:
            return ParseResult([], [], ["CSV 文件缺少表头"])
        reader.fieldnames = [h.lower().strip() for h in reader.fieldnames]
        if "login_totp" in reader.fieldnames:
            return parse_bitwarden_csv(reader)
        if {"otpauth", "otp auth", "one-time password", "one-time password url"} & set(reader.fieldnames):
            return parse_1password_csv(reader)
    except csv.Error:
        return ParseResult([], [], ["无法解析 CSV，请检查文件格式"])
    return ParseResult([], [], ["无法识别的 CSV 格式，仅支持 1Password 与 Bitwarden 导出"])


def parse_1password_csv(reader: csv.DictReader) -> ParseResult:
    entries: list[ParsedEntry] = []
    warnings: list[str] = []
    errors: list[str] = []
    seen: set[str] = set()

    for idx, row in enumerate(reader, 2):  # 计数包含表头
        otpuri = row.get("otp auth") or row.get("otpauth")
        if not otpuri:
            otpuri = row.get("one-time password") or row.get("one-time password url")
        if not otpuri:
            continue
        name = row.get("title") or row.get("account") or ""
        group = row.get("category") or row.get("vault") or ""
        _append_entry(entries, warnings, name, otpuri, group, "1Password CSV", seen, idx)

    if not entries and not errors:
        warnings.append("在 1Password CSV 中未发现可用的 TOTP 数据")

    return ParseResult(entries=entries, warnings=warnings, errors=errors)


def parse_bitwarden_csv(reader: csv.DictReader) -> ParseResult:
    entries: list[ParsedEntry] = []
    warnings: list[str] = []
    errors: list[str] = []
    seen: set[str] = set()

    for idx, row in enumerate(reader, 2):
        secret = row.get("login_totp")
        if not secret:
            continue
        name = (row.get("name") or "").strip()
        group = (row.get("folder") or "").strip()
        _append_entry(entries, warnings, name, secret, group, "Bitwarden CSV", seen, idx)

    if not entries and not errors:
        warnings.append("在 Bitwarden CSV 中未发现可用的 TOTP 数据")

    return ParseResult(entries=entries, warnings=warnings, errors=errors)


def parse_authy_json(data: str, *, passphrase="") -> ParseResult:
    entries: list[ParsedEntry] = []
    warnings: list[str] = []
    errors: list[str] = []
    seen: set[str] = set()

    try:
        payload = json.loads(data)
    except (ValueError, RecursionError):
        return ParseResult([], [], ["JSON 格式无效，请检查备份文件"])

    if isinstance(payload, dict) and ("cipher" in payload or "kdf" in payload):
        try:
            plaintext = decrypt_backup(payload, passphrase)
        except ValueError as exc:
            return ParseResult([], [], [str(exc)])
        result = parse_manual_text(plaintext, source=BACKUP_SOURCE)
        if result.warnings:
            return ParseResult([], [], ["备份中有格式无效或重复的条目，未导入。请核对原始备份。"])
        meta = payload.get("meta")
        if isinstance(meta, dict) and "count" in meta and meta["count"] != len(result.entries):
            return ParseResult([], [], ["备份条目数不一致，请核对原始备份后重试。"])
        if isinstance(meta, dict) and meta.get("skipped_unavailable"):
            result.warnings.append("导出时有部分密钥不可用，备份未包含这些密钥")
        return result

    if isinstance(payload, dict):
        candidates = payload.get("tokens") or payload.get("accounts") or []
    elif isinstance(payload, list):
        candidates = payload
    else:
        return ParseResult(entries=[], warnings=[], errors=["无法识别的 Authy JSON 结构"])

    if not isinstance(candidates, list):
        return ParseResult(entries=[], warnings=[], errors=["Authy JSON 结构无效"])

    for idx, item in enumerate(candidates, 1):
        if not isinstance(item, dict):
            continue
        secret = item.get("secret") or item.get("secretSeed") or item.get("secret_seed") or ""
        name = item.get("name") or item.get("label") or item.get("accountName") or ""
        group = item.get("issuer") or item.get("organization") or ""
        if (
            str(item.get("digits", 6)) != "6"
            or str(item.get("period", 30)) != "30"
            or str(item.get("algorithm", "SHA1")).upper() != "SHA1"
            or str(item.get("type", "")).lower() == "hotp"
        ):
            warnings.append(f"第 {idx} 项参数不受支持，仅支持 SHA1、6 位、30 秒")
            continue
        _append_entry(entries, warnings, name, secret, group, "Authy JSON", seen, idx)

    if not entries and not errors:
        warnings.append("在 Authy JSON 中未发现可用的 TOTP 数据")

    return ParseResult(entries=entries, warnings=warnings, errors=errors)


def _append_entry(
    entries: list[ParsedEntry],
    warnings: list[str],
    name: str,
    secret: str,
    group: str,
    source: str,
    seen_names: set[str],
    position: int,
) -> None:
    if not all(isinstance(field, str) for field in (name, secret, group)):
        warnings.append(f"第 {position} 项字段格式无效，已忽略")
        return
    name, group, secret = name.strip(), group.strip(), secret.strip()
    if secret.lower().startswith("otpauth://"):
        label, secret = parse_otpauth(secret)
        if not secret:
            warnings.append(f"第 {position} 项链接无效，仅支持 SHA1、6 位、30 秒的 TOTP")
            return
        name = (name or label).strip()

    if not secret:
        warnings.append(f"第 {position} 项缺少密钥，已忽略")
        return

    normalized = normalize_google_secret(secret)
    if not normalized:
        warnings.append(f"第 {position} 项密钥无效，已忽略")
        return

    if re.search(r"[\x00\ud800-\udfff]", name + group):
        warnings.append(f"第 {position} 项名称或分组含无效字符，已忽略")
        return
    if not name:
        name = "未命名条目"
        warnings.append(f"第 {position} 项缺少名称，已使用占位名称")

    if len(name) > MAX_NAME_LEN or len(group) > MAX_GROUP_LEN:
        warnings.append(f"第 {position} 项名称或分组过长，已截短，请核对预览")
    name = name[:MAX_NAME_LEN]
    group = group[:MAX_GROUP_LEN]

    if name in seen_names:
        warnings.append(f"名称“{name}”出现多次，仅保留首次出现")
        return

    seen_names.add(name)
    entries.append(ParsedEntry(name=name, secret=normalized, group=group, source=source))

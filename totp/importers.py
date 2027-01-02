"""批量导入相关的解析辅助函数。"""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass, field
from typing import List

from django.conf import settings
from django.views.decorators.debug import sensitive_variables

from . import google_migration
from .backup import BackupPassphraseRequired, decrypt_backup
from .details import DETAIL_FIELDS, clean_details
from .utils import TOKEN_DEFAULTS, normalize_google_secret, parse_otpauth, token_parameters


@dataclass(slots=True)
class ParsedEntry:
    """标准化后的条目数据，方便写入数据库。"""

    name: str
    secret: str
    group: str
    source: str
    details: dict[str, str] = field(default_factory=dict)
    options: dict = field(default_factory=TOKEN_DEFAULTS.copy)


@dataclass(slots=True)
class ParseResult:
    """解析操作的产出，包括条目、警告与错误。"""

    entries: List[ParsedEntry]
    warnings: List[str]
    errors: List[str]
    passphrase_required: bool = False


BACKUP_SOURCE = "加密备份"
GOOGLE_SOURCE = "Google 迁移"
MAX_NAME_LEN = 64
MAX_GROUP_LEN = 40
MAX_UPLOAD_BYTES = 2 * 1024 * 1024


def entry_limit(source):
    if source == BACKUP_SOURCE:
        return int(getattr(settings, "EXPORT_ENCRYPTED_MAX_ENTRIES", 2000) or 2000)
    return int(getattr(settings, "IMPORT_MAX_ENTRIES", 500) or 500)


def entry_limit_error(source, count):
    """文件验证、预览和确认按同一上限处理。加密文件不能拆分。"""
    limit = entry_limit(source)
    if limit <= 0 or count <= limit:
        return ""
    if source == BACKUP_SOURCE:
        return f"备份超过单次恢复上限 {limit} 条，请联系管理员核对上限，请勿拆分加密备份。"
    return f"单次最多导入 {limit} 条密钥，请分批处理"


@sensitive_variables()
def parse_google_migration(text, group=""):
    try:
        rows, warnings = google_migration.decode_pages(text)
    except ValueError as exc:
        return ParseResult([], [], [str(exc)])
    error = entry_limit_error(GOOGLE_SOURCE, len(rows))
    if error:
        return ParseResult([], [], [error])
    entries, seen, accounts = [], set(), set()
    for idx, row in enumerate(rows, 1):
        try:
            name, secret, options = google_migration.decode_account(row)
        except ValueError:
            warnings.append(f"第 {idx} 项格式或参数不受支持，已跳过。请确认是基于时间的验证码。")
            continue
        key = (name, secret, tuple(options.items()))
        if key in accounts:
            warnings.append(f"第 {idx} 项重复，已跳过。")
            continue
        accounts.add(key)
        original = name or "未命名条目"
        if original[:MAX_NAME_LEN].rstrip() in seen:
            warnings.append(f"第 {idx} 项与本批其他账号同名，已自动编号，请核对。")
            number = 2
            while True:
                suffix = f" ({number})"
                name = original[:MAX_NAME_LEN - len(suffix)].rstrip() + suffix
                if name not in seen:
                    break
                number += 1
        _append_entry(entries, warnings, name, secret, group, GOOGLE_SOURCE, seen, idx, options=options)
    return ParseResult(entries, warnings, [])


def parse_manual_text(text: str, *, source="手动粘贴") -> ParseResult:
    if source != BACKUP_SOURCE and text.lstrip().startswith("otpauth-migration://"):
        return parse_google_migration(text)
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


def _read_upload(uploaded_file):
    if not uploaded_file:
        raise ValueError("未提供可解析的内容")

    raw_bytes = uploaded_file.read(MAX_UPLOAD_BYTES + 1)
    if not raw_bytes:
        raise ValueError("上传文件为空")
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise ValueError("上传文件过大，请使用 2 MB 以内的文件")
    try:
        return raw_bytes.decode("utf-8-sig")
    except UnicodeError as exc:
        raise ValueError("文件编码无效，请使用 UTF-8") from exc


def parse_import_payload(*, manual_text=None, uploaded_file=None, passphrase="") -> ParseResult:
    if manual_text:
        return parse_manual_text(manual_text)
    try:
        text = _read_upload(uploaded_file)
    except ValueError as exc:
        return ParseResult([], [], [str(exc)])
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


@sensitive_variables()
def _structured_entries(plaintext):
    try:
        data = json.loads(plaintext)
        if (
            not isinstance(data, dict) or type(data.get("version")) is not int
            or data["version"] != 2 or not isinstance(data.get("entries"), list)
        ):
            raise ValueError
        entries, warnings, seen = [], [], set()
        for idx, row in enumerate(data["entries"], 1):
            if not isinstance(row, dict) or set(row) != {"name", "group", "secret", "details"}:
                raise ValueError
            details = row["details"]
            if not isinstance(details, dict) or not details.keys() <= set(DETAIL_FIELDS):
                raise ValueError
            _append_entry(entries, warnings, row["name"], row["secret"], row["group"], BACKUP_SOURCE, seen, idx)
            if warnings:
                raise ValueError
            cleaned = clean_details(details)
            if any(re.search(r"[\ud800-\udfff]", value) for value in cleaned.values()):
                raise ValueError
            entries[-1].details = {k: v for k, v in cleaned.items() if v}
        return ParseResult(entries, [], [])
    except (ValueError, RecursionError) as exc:
        raise ValueError("备份中的账号或详情格式无效，请核对原始备份。") from exc


@sensitive_variables()
def parse_backup_rows(plaintext, version):
    """导出前和恢复时共用同一套格式、重复项和字段检查。"""
    if version == 2:
        result = _structured_entries(plaintext)
    else:
        result = parse_manual_text(plaintext, source=BACKUP_SOURCE)
    if result.errors or result.warnings or not result.entries:
        raise ValueError("备份中有格式无效或重复的条目，未导入。请核对原始备份。")
    return result


@sensitive_variables()
def _parse_backup(payload, passphrase):
    plaintext = decrypt_backup(payload, passphrase)
    result = parse_backup_rows(plaintext, payload["version"])
    meta = payload.get("meta", {})
    if (
        not isinstance(meta, dict)
        or ("count" in meta and (type(meta["count"]) is not int or meta["count"] != len(result.entries)))
        or type(meta.get("skipped_unavailable", 0)) is not int or meta.get("skipped_unavailable", 0) < 0
    ):
        raise ValueError("备份条目数不一致，请核对原始备份后重试。")
    if meta.get("skipped_unavailable"):
        result.warnings.append("导出时有部分密钥不可用，备份未包含这些密钥")
    return result


@sensitive_variables()
def validate_backup(uploaded_file, passphrase):
    """只读演练恢复。使用与导入预览相同的校验，不返回明细或创建预览。"""
    text = _read_upload(uploaded_file)
    try:
        payload = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise ValueError("请上传本站加密 JSON 备份。") from exc
    if not isinstance(payload, dict):
        raise ValueError("请上传本站加密 JSON 备份。")
    result = _parse_backup(payload, passphrase)
    count = len(result.entries)
    error = entry_limit_error(BACKUP_SOURCE, count)
    if error:
        raise ValueError(error)
    return {"version": payload["version"], "count": count, "warnings": result.warnings}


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
            return _parse_backup(payload, passphrase)
        except BackupPassphraseRequired as exc:
            return ParseResult([], [], [str(exc)], passphrase_required=True)
        except ValueError as exc:
            return ParseResult([], [], [str(exc)])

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
        try:
            if str(item.get("type", "")).lower() == "hotp":
                raise ValueError
            options = token_parameters(item)
        except ValueError:
            warnings.append(f"第 {idx} 项验证码参数不受支持，已跳过。")
            continue
        _append_entry(entries, warnings, name, secret, group, "Authy JSON", seen, idx, options=options)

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
    *,
    options=None,
) -> None:
    if not all(isinstance(field, str) for field in (name, secret, group)):
        warnings.append(f"第 {position} 项字段格式无效，已忽略")
        return
    name, group, secret = name.strip(), group.strip(), secret.strip()
    if secret.lower().startswith("otpauth://"):
        try:
            label, secret, options = parse_otpauth(secret, defaults=options)
        except ValueError:
            warnings.append(f"第 {position} 项链接或验证码参数无效，已跳过")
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
    # 截断恰好落在空格上时，预览判重与确认写入也必须使用相同的名称。
    name = name[:MAX_NAME_LEN].rstrip()
    group = group[:MAX_GROUP_LEN].rstrip()

    if name in seen_names:
        warnings.append(f"名称“{name}”出现多次，仅保留首次出现")
        return

    seen_names.add(name)
    entries.append(ParsedEntry(
        name=name, secret=normalized, group=group, source=source, options=options or TOKEN_DEFAULTS.copy(),
    ))

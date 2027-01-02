import base64
import json
import os
import secrets
from dataclasses import dataclass
from urllib.parse import quote

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import IntegrityError, transaction
from django.http import Http404, HttpResponse, JsonResponse, StreamingHttpResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from . import importers
from .backup import encrypt_backup, export_row, serialize_backup
from .details import DETAIL_FIELDS, clean_details
from .import_preview_service import (
    discard_import_preview,
    load_import_preview,
    store_import_preview,
)
from .models import Group, TeamAsset, TOTPEntry, TOTPEntryAudit
from .utils import (
    TOKEN_DEFAULTS,
    TOKEN_FIELDS,
    decrypt_str,
    encrypt_str,
    entry_parameters,
    normalize_google_secret,
    token_parameters,
)
from .views import (
    _has_recent_reauth,
    _reauth_json,
    _reauth_redirect,
    _resolve_import_target,
)


def _personal_export_entries(user, *, include_details=False):
    # 文本与离线包不使用账号详情，尤其避免批量读取长备注。
    details = DETAIL_FIELDS if include_details else ()
    return TOTPEntry.objects.filter(
        user=user, team__isnull=True, is_deleted=False,
    ).select_related("group").only(
        "id", "name", "secret_encrypted", "updated_at", "group_id", "group__name", *TOKEN_FIELDS, *details,
    ).order_by("name")


@sensitive_variables()
def _collect_exportable_entries(queryset, *, validate_secrets=False):
    exportable_entries = []
    skipped_count = 0
    for entry in queryset.iterator(chunk_size=200):
        try:
            secret = decrypt_str(entry.secret_encrypted)
        except Exception:
            skipped_count += 1
            continue
        if validate_secrets:
            secret = normalize_google_secret(secret)
            if not secret:
                skipped_count += 1
                continue
        exportable_entries.append((entry, secret))
    return exportable_entries, skipped_count


def _export_batches(entries, size=500):
    for start in range(0, len(entries), size):
        yield entries[start:start + size]


@transaction.atomic
@sensitive_variables()
def _record_export(request, entries, action, *, package=None):
    """在发送文件前完成复核与审计，避免下载过程中写入已删除条目的外键。"""
    extra = ("secret_encrypted", *TOKEN_FIELDS)
    if action == TOTPEntryAudit.Action.ENCRYPTED_EXPORTED:
        extra += DETAIL_FIELDS
    # 按主键复核，避免 SQLite 每批都通过个人列表的时间索引扫描整个账号。
    rows = TOTPEntry.objects.select_for_update(of=("self",)).filter(
        user=request.user, team__isnull=True
    ).order_by("pk").values_list("pk", "updated_at", "name", "group_id", "group__name", *extra)
    for batch in _export_batches(entries):
        expected = {
            entry.pk: [
                entry.updated_at, entry.name, entry.group_id, entry.group.name if entry.group_id else None,
                *(getattr(entry, key) for key in extra),
            ]
            for entry, _ in batch
        }
        current = rows.filter(pk__in=expected).iterator()
        if {pk: values for pk, *values in current} != expected:
            messages.warning(request, "导出期间密钥发生变化，请刷新后重新导出。")
            return False

    # 全部批次复核通过后才登记备份和审计，仍由同一个事务统一提交或回滚。
    if package:
        from .backup_center import record_package
        record_package(request.user, entries, *package)
    for batch in _export_batches(entries):
        TOTPEntryAudit.objects.bulk_create([
            TOTPEntryAudit(
                entry_id=entry.pk, actor_id=request.user.pk, action=action,
                old_value=entry.name, metadata={"space": "personal"},
            )
            for entry, _ in batch
        ])
    return True


def _notify_export_skips(request, skipped_count: int):
    if skipped_count > 0:
        messages.warning(
            request,
            f"已跳过 {skipped_count} 条无法解密或格式无效的密钥，导出结果仅包含其余可用条目。",
        )


@login_required
@never_cache
@sensitive_post_parameters("manual_text", "passphrase")
@require_POST
@sensitive_variables()
def batch_import_preview(request):
    """上传文件或文本后，返回解析结果供前端预览。"""

    try:
        space, membership, target_label = _resolve_import_target(request.user, request.POST.get("space"))
        target_team = membership.team if membership else None
    except ValueError as exc:
        return JsonResponse({"ok": False, "errors": [str(exc)]}, status=400)

    raw_asset_id = (request.POST.get("asset_id") or "").strip()
    target_asset = None
    if raw_asset_id and not target_team:
        return JsonResponse({"ok": False, "errors": ["个人空间不支持团队资产，请重新选择导入位置。"]}, status=400)
    if raw_asset_id:
        try:
            target_asset = TeamAsset.objects.get(pk=int(raw_asset_id), team=target_team)
            if "asset_version" in request.POST and request.POST["asset_version"] != target_asset.updated_at.isoformat():
                return JsonResponse(
                    {"ok": False, "error": "invalid_asset", "errors": ["资产或访问范围已变化，请重新选择。"]}, status=400
                )
        except (TeamAsset.DoesNotExist, TypeError, ValueError, OverflowError):
            return JsonResponse(
                {"ok": False, "error": "invalid_asset", "errors": ["资产不存在或不可用"]}, status=400
            )

    mode = (request.POST.get("mode") or "manual").strip()
    manual_text = (request.POST.get("manual_text") or "").strip() if mode == "manual" else ""
    uploaded = request.FILES.get("file") if mode == "file" else None

    target_group = None
    if mode == "migration":
        if not target_team and request.POST.get("group_id"):
            try:
                target_group = Group.objects.get(user=request.user, pk=int(request.POST["group_id"]))
            except (Group.DoesNotExist, OverflowError, ValueError):
                return JsonResponse({"ok": False, "errors": ["分组不可用，请刷新后重新选择。"]}, status=400)
        result = importers.parse_google_migration(
            request.POST.get("manual_text", ""), target_group.name if target_group else "",
        )
    else:
        result = importers.parse_import_payload(
            manual_text=manual_text,
            uploaded_file=uploaded,
            passphrase=request.POST.get("passphrase", ""),
        )

    if result.errors:
        response = {"ok": False, "errors": result.errors}
        if result.passphrase_required:
            response["error"] = "backup_passphrase_required"
        return JsonResponse(response, status=400)
    if not result.entries:
        return JsonResponse({"ok": False, "errors": result.warnings[:1] or ["没有可导入的密钥，请检查文件或粘贴的内容。"]}, status=400)
    limit_error = importers.entry_limit_error(result.entries[0].source, len(result.entries))
    if limit_error:
        return JsonResponse({"ok": False, "errors": [limit_error]}, status=400)

    names = [entry.name for entry in result.entries]
    scope = {"team": target_team} if target_team else {"user": request.user, "team__isnull": True}
    existing_names = set(
        TOTPEntry.objects.filter(**scope, name__in=names).values_list("name", flat=True)
    )

    entries_payload = []
    stored_entries_payload = []
    duplicates = 0
    ignored_groups = False
    for entry in result.entries:
        exists = entry.name in existing_names
        if exists:
            duplicates += 1
        group_value = entry.group
        if target_team is not None:
            if entry.group:
                ignored_groups = True
            group_value = ""
        entries_payload.append(
            {
                "name": entry.name,
                "group": group_value,
                "source": entry.source,
                "exists": exists,
                **({"options": entry.options} if entry.options != TOKEN_DEFAULTS else {}),
            }
        )
        # 确认时只写入预览中标为“新建”的账号，不复活期间已被删除的重复项。
        if exists:
            stored_entries_payload.append({"skip": True, "source": entry.source})
            continue
        stored_entries_payload.append(
            {
                "name": entry.name,
                "group": group_value,
                "secret": entry.secret,
                "options": entry.options,
                **({"target_group": target_group.pk} if target_group else {}),
                "source": entry.source,
                # 私人资料只保留在个人空间的加密预览中，不返回浏览器或复制到团队。
                "details": entry.details if target_team is None else {},
            }
        )

    warnings = list(result.warnings)
    if duplicates:
        warnings.append(f"有 {duplicates} 条密钥名称重复，导入时会跳过。")
    if ignored_groups:
        warnings.append("团队空间不支持分组，已忽略导入数据中的分组信息")
    if target_team is not None and any(entry.details for entry in result.entries):
        warnings.append("为保护个人资料，导入团队时不会复制服务、账号、网址、标签和备注。")

    preview_token = store_import_preview(
        request,
        space=space,
        target_label=target_label,
        asset_id=str(target_asset.id) if target_asset else "",
        membership_id=membership.pk if membership else None,
        asset_name=target_asset.name if target_asset else "",
        asset_version=target_asset.updated_at.isoformat() if target_asset else "",
        entries=stored_entries_payload,
    )

    return JsonResponse(
        {
            "ok": True,
            "space": space,
            "target_label": target_label,
            "asset_id": str(target_asset.id) if target_asset else "",
            "asset_name": target_asset.name if target_asset else "",
            "asset_access_label": target_asset.get_access_display() if target_asset else ("全员可用" if target_team else ""),
            "preview_token": preview_token,
            "entries": entries_payload,
            "warnings": warnings,
            "summary": {
                "total": len(entries_payload),
                "new": len(entries_payload) - duplicates,
                "existing": duplicates,
            },
        }
    )


@dataclass(slots=True, repr=False)
class _PreparedEntry:
    name: str
    group: str
    secret_encrypted: str
    details: dict
    options: dict


@login_required
@never_cache
@require_POST
@sensitive_variables()
def batch_import_apply(request):
    """在预览确认后批量写入条目。"""

    try:
        payload = json.loads(request.body.decode("utf-8"))
    except (TypeError, ValueError, RecursionError):
        return JsonResponse({"ok": False, "error": "请求格式无效"}, status=400)

    if not isinstance(payload, dict) or not isinstance(payload.get("preview_token", ""), str):
        return JsonResponse({"ok": False, "error": "请求格式无效"}, status=400)
    preview_token = payload.get("preview_token", "").strip()
    if not preview_token:
        return JsonResponse({"ok": False, "error": "preview_required"}, status=400)
    try:
        preview = load_import_preview(request, preview_token)
    except ValueError as exc:
        return JsonResponse({"ok": False, "error": str(exc)}, status=400)

    if not _has_recent_reauth(request):
        return _reauth_json(request)

    raw_entries = preview.get("entries") or []
    if not isinstance(raw_entries, list) or not raw_entries:
        return JsonResponse({"ok": False, "error": "缺少有效的导入数据"}, status=400)
    if not all(isinstance(item, dict) for item in raw_entries):
        return JsonResponse({"ok": False, "error": "preview_invalid"}, status=400)
    limit_error = importers.entry_limit_error(raw_entries[0].get("source"), len(raw_entries))
    if limit_error:
        return JsonResponse({"ok": False, "error": limit_error}, status=400)

    if "selected" in payload:
        selected = payload["selected"]
        if (
            not isinstance(selected, list) or not selected or len(selected) > len(raw_entries)
            or not all(type(i) is int and 0 <= i < len(raw_entries) for i in selected)
            or len(set(selected)) != len(selected) or any(raw_entries[i].get("skip") for i in selected)
        ):
            return JsonResponse({"ok": False, "error": "请重新选择要导入的账号。"}, status=400)
        selected = set(selected)
        raw_entries = [item for i, item in enumerate(raw_entries) if i in selected or item.get("skip")]

    entries: list[_PreparedEntry] = []
    errors: list[str] = []
    seen: set[str] = set()
    duplicates = 0
    for idx, item in enumerate(raw_entries, 1):
        if item.get("skip"):
            duplicates += 1
            continue
        name = (item.get("name") or "").strip()
        secret = (item.get("secret") or "").strip()
        group = (item.get("group") or "").strip()
        if preview.get("space") != "personal":
            group = ""
        if not name or name in seen:
            continue
        normalized = normalize_google_secret(secret)
        if not normalized:
            errors.append(f"第 {idx} 条数据无效，已跳过")
            continue
        details = item.get("details", {}) if preview.get("space") == "personal" else {}
        if not isinstance(details, dict) or not isinstance(item.get("options", {}), dict):
            return JsonResponse({"ok": False, "error": "preview_invalid"}, status=400)
        try:
            details = clean_details(details) if details else {}
            options = token_parameters(item.get("options", {}))
        except ValueError:
            return JsonResponse({"ok": False, "error": "preview_invalid"}, status=400)
        # 加密不依赖数据库状态，避免批量处理占用 SQLite 的唯一写锁。
        entries.append(
            _PreparedEntry(
                name=name[:importers.MAX_NAME_LEN],
                secret_encrypted=encrypt_str(normalized),
                group=group[:importers.MAX_GROUP_LEN],
                details=details,
                options=options,
            )
        )
        seen.add(name)

    if not entries and not duplicates:
        if errors:
            return JsonResponse({"ok": False, "error": errors[0]}, status=400)
        return JsonResponse({"ok": False, "error": "没有可导入的密钥，请检查文件或粘贴的内容。"}, status=400)

    with transaction.atomic():
        # 在写入事务内核对预览时的成员身份与目标，避免写入改名或已失权的空间。
        try:
            space, membership, label = _resolve_import_target(request.user, preview["space"], for_update=True)
        except ValueError as exc:
            discard_import_preview(request, preview_token)
            return JsonResponse({"ok": False, "error": str(exc)}, status=400)
        target_team = membership.team if membership else None
        target_asset = None
        if (
            not target_team and entries and entries[0].group
            and raw_entries[0].get("source") == importers.GOOGLE_SOURCE
            and not Group.objects.select_for_update().filter(
                user=request.user, name=entries[0].group,
                pk=next(item.get("target_group") for item in raw_entries if not item.get("skip")),
            ).exists()
        ):
            discard_import_preview(request, preview_token)
            return JsonResponse({"ok": False, "error": "分组已变化，请刷新后重新预览。"}, status=409)
        if membership:
            if label != preview["target_label"] or membership.pk != preview.get("membership_id", membership.pk):
                discard_import_preview(request, preview_token)
                return JsonResponse({"ok": False, "error": "团队或成员身份已变化，请刷新后重新预览。"}, status=409)
            if preview.get("asset_id"):
                target_asset = TeamAsset.objects.select_for_update().filter(
                    pk=preview["asset_id"], team=target_team
                ).first()
                if (
                    not target_asset or target_asset.name != preview.get("asset_name", target_asset.name)
                    or preview.get("asset_version") != target_asset.updated_at.isoformat()
                ):
                    discard_import_preview(request, preview_token)
                    return JsonResponse({"ok": False, "error": "invalid_asset"}, status=409)
        created, skipped = _apply_import_entries(
            request.user,
            entries,
            team=target_team,
            asset=target_asset,
        )

    skipped += duplicates
    if created:
        message = f"成功导入 {created} 条"
        if target_team is not None:
            message += f"到 {target_team.name} 团队空间"
        if skipped:
            message += f"，跳过 {skipped} 条重复"
        if errors:
            message += f"（{len(errors)} 条无效密钥已忽略）"
        messages.success(request, message)
    else:
        message = f"没有新增密钥，已跳过 {skipped} 条同名密钥"
        if errors:
            message += f"（{len(errors)} 条无效密钥已忽略）"
        messages.info(request, message)

    for err in errors:
        messages.warning(request, err)

    discard_import_preview(request, preview_token)

    redirect_url = reverse("totp:list")
    if target_team is not None:
        redirect_url = f"{redirect_url}?space=team:{target_team.id}"

    return JsonResponse({"ok": True, "redirect": redirect_url, "space": space, "created": created, "skipped": skipped})


def _bulk_create_entries_resilient(entries_to_create):
    """并发下若撞上唯一约束，回退到逐条插入，避免整批导入直接 500。"""

    if not entries_to_create:
        return []
    try:
        with transaction.atomic():
            return list(TOTPEntry.objects.bulk_create(entries_to_create))
    except IntegrityError:
        created_entries = []
        for candidate in entries_to_create:
            try:
                with transaction.atomic():
                    candidate.save(force_insert=True)
            except IntegrityError:
                continue
            created_entries.append(candidate)
        return created_entries


@sensitive_variables()
def _apply_import_entries(user, entries, *, team=None, asset=None):
    """将解析后的条目写入数据库，返回 (新增数量, 跳过数量)。"""

    if not entries:
        return 0, 0

    scope = {"team": team} if team else {"user": user, "team__isnull": True}
    existing = set(
        TOTPEntry.objects.filter(**scope, name__in=[e.name for e in entries])
        .values_list("name", flat=True)
    )
    pending = []
    for entry in entries:
        if entry.name not in existing:
            pending.append(entry)
            existing.add(entry.name)
    if not pending:
        return 0, len(entries)

    groups = {}
    if team is None:
        names = {entry.group for entry in pending if entry.group}
        groups = {g.name: g for g in Group.objects.filter(user=user, name__in=names)}
        missing = sorted(names - groups.keys())
        if missing:
            Group.objects.bulk_create(
                [Group(user=user, name=name) for name in missing], ignore_conflicts=True
            )
            groups.update({g.name: g for g in Group.objects.filter(user=user, name__in=missing)})

    created = _bulk_create_entries_resilient([
        TOTPEntry(
            user=user,
            team=team,
            asset=asset if team else None,
            name=entry.name,
            group=groups.get(entry.group),
            secret_encrypted=entry.secret_encrypted,
            **entry.options,
            **(entry.details if team is None else {}),
        )
        for entry in pending
    ])
    metadata = {"space": "team" if team else "personal", "import": True}
    if team:
        metadata["asset"] = asset.name if asset else ""
    TOTPEntryAudit.objects.bulk_create([
        TOTPEntryAudit(
            entry=entry,
            actor=user,
            action=TOTPEntryAudit.Action.CREATED,
            new_value=entry.name,
            metadata=metadata,
        )
        for entry in created
    ])
    return len(created), len(entries) - len(created)


@never_cache
@login_required
@require_GET
def export_download(request):
    kind = (request.GET.get("kind") or "").strip()
    return_url = (request.GET.get("return") or "").strip()
    if not url_has_allowed_host_and_scheme(
        url=return_url,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        return_url = reverse("totp:list")

    if kind == "plain":
        download_url = reverse("totp:export")
        title = "导出密钥"
    elif kind == "offline":
        download_url = reverse("totp:export_offline")
        title = "离线导出"
    else:
        raise Http404("Not found")

    if not _has_recent_reauth(request):
        messages.info(request, "请先验证身份，再继续下载。")
        return _reauth_redirect(request)

    return render(
        request,
        "totp/export_download.html",
        {
            "title": title,
            "download_url": download_url,
            "return_url": return_url,
        },
    )


@never_cache
@login_required
@sensitive_variables()
def export_entries(request):
    """导出当前用户的全部密钥，以文本形式下载。"""

    if not _has_recent_reauth(request):
        messages.info(request, "请先验证身份，再导出密钥。")
        return _reauth_redirect(request)

    queryset = _personal_export_entries(request.user)
    exportable_entries, skipped_count = _collect_exportable_entries(queryset)
    if not exportable_entries and not skipped_count:
        messages.info(request, "暂无可导出的个人密钥。")
        return redirect("totp:list")

    if not exportable_entries:
        messages.error(request, "当前密钥均无法解密，无法导出。请先修复异常数据后再试。")
        return redirect("totp:list")

    _notify_export_skips(request, skipped_count)

    filename = timezone.now().strftime("totp-export-%Y%m%d-%H%M%S.txt")
    quoted = quote(filename)

    if not _record_export(request, exportable_entries, TOTPEntryAudit.Action.EXPORTED):
        return redirect("totp:list")
    response = StreamingHttpResponse(
        (export_row(secret, entry).encode("utf-8") for entry, secret in exportable_entries),
        content_type="text/plain; charset=utf-8",
    )
    response["Content-Disposition"] = (
        f"attachment; filename=\"{filename}\"; filename*=UTF-8''{quoted}"
    )
    response["Cache-Control"] = "no-store"
    response["Pragma"] = "no-cache"
    response["X-Exported-Entries"] = str(len(exportable_entries))
    response["X-Export-Skipped-Unavailable"] = str(skipped_count)
    return response


@never_cache
@login_required
@sensitive_post_parameters("passphrase", "passphrase2")
@require_POST
@sensitive_variables()
def export_encrypted_package(request):
    if not _has_recent_reauth(request):
        messages.info(request, "请先验证身份，再导出密钥。")
        next_url = f"{reverse('totp:list')}?modal=export_encrypted"
        return redirect(f"{reverse('accounts:reauth')}?next={quote(next_url)}")

    passphrase = (request.POST.get("passphrase") or "").strip()
    passphrase2 = (request.POST.get("passphrase2") or "").strip()
    if not passphrase or len(passphrase) < 8:
        messages.error(request, "口令长度至少 8 位")
        return redirect(f"{reverse('totp:list')}?modal=export_encrypted")
    if passphrase != passphrase2:
        messages.error(request, "两次输入的口令不一致")
        return redirect(f"{reverse('totp:list')}?modal=export_encrypted")

    queryset = _personal_export_entries(request.user, include_details=True)
    total = queryset.count()
    if not total:
        messages.info(request, "暂无可导出的个人密钥。")
        return redirect("totp:list")

    limit = importers.entry_limit(importers.BACKUP_SOURCE)
    if total > limit:
        messages.error(
            request,
            (
                f"密钥数量过多（{total} 条），为避免导出时占用过多资源，"
                f"单次最多导出 {limit} 条。请联系管理员核对导出上限。"
            ),
        )
        return redirect(f"{reverse('totp:list')}?modal=export_encrypted")

    exportable_entries, skipped_count = _collect_exportable_entries(queryset, validate_secrets=True)
    if not exportable_entries:
        messages.error(request, "当前密钥均无法解密或格式无效，无法生成加密导出。请先修复异常数据后再试。")
        return redirect(f"{reverse('totp:list')}?modal=export_encrypted")

    _notify_export_skips(request, skipped_count)

    entry_count = len(exportable_entries)
    version, plaintext = serialize_backup(exportable_entries)
    try:
        restored = importers.parse_backup_rows(plaintext.decode(), version).entries
        # 即使条数一致，也不能把还原后字段丢失或名称改变的文件登记为有效备份。
        for (entry, secret), row in zip(exportable_entries, restored, strict=True):
            if (
                row.name != entry.name or row.secret != secret or row.options != entry_parameters(entry)
                or row.group != (entry.group.name if entry.group_id else "")
                or any(row.details.get(key, "") != getattr(entry, key) for key in DETAIL_FIELDS)
            ):
                raise ValueError
    except ValueError:
        messages.error(request, "备份未通过恢复检查。请检查账号名称、分组和详情是否符合导入要求。")
        return redirect("totp:backup_center")
    payload = {
        **encrypt_backup(plaintext, passphrase),
        "version": version,
        "meta": {
            "generated_at": timezone.now().isoformat(),
            "count": entry_count,
            "skipped_unavailable": skipped_count,
            "warnings": (
                [f"已跳过 {skipped_count} 条无法解密或格式无效的密钥"]
                if skipped_count
                else []
            ),
        },
    }

    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
    if len(body) > importers.MAX_UPLOAD_BYTES:
        messages.error(request, "加密备份超过 2 MB 的恢复上限。请缩短过长的备注后重试，明文 TXT 不包含账号详情。")
        return redirect("totp:backup_center")

    filename = timezone.now().strftime("totp-export-encrypted-%Y%m%d-%H%M%S.json")
    quoted = quote(filename)
    response = HttpResponse(
        body,
        content_type="application/json; charset=utf-8",
    )
    response["Content-Disposition"] = (
        f"attachment; filename=\"{filename}\"; filename*=UTF-8''{quoted}"
    )
    response["Cache-Control"] = "no-store"
    response["Pragma"] = "no-cache"
    response["X-Exported-Entries"] = str(entry_count)
    response["X-Export-Skipped-Unavailable"] = str(skipped_count)
    if not _record_export(
        request, exportable_entries, TOTPEntryAudit.Action.ENCRYPTED_EXPORTED,
        package=(body, version, skipped_count),
    ):
        return redirect("totp:list")
    return response


@sensitive_variables()
def _seal_offline_entries(entries, passphrase):
    """每次导出独立生成盐和随机数，与浏览器 Web Crypto 的 PBKDF2 和 AES-GCM 互通。"""
    salt = os.urandom(16)
    nonce = os.urandom(12)
    iterations = 600_000
    key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations).derive(passphrase.encode())
    data = json.dumps(entries, ensure_ascii=False, separators=(",", ":")).encode()
    ciphertext = AESGCM(key).encrypt(nonce, data, None)
    return {
        "salt": base64.b64encode(salt).decode(), "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(), "iterations": iterations,
    }


@never_cache
@login_required
@sensitive_post_parameters("passphrase", "passphrase2")
@require_http_methods(["GET", "POST"])
@sensitive_variables()
def export_offline_package(request):
    """生成离线只读 HTML，便于无网络环境查看验证码。"""

    encrypted = request.method == "POST"
    if not _has_recent_reauth(request):
        messages.info(request, "请先验证身份，再导出密钥。")
        return redirect("totp:backup_center") if encrypted else _reauth_redirect(request)

    if encrypted:
        passphrase = request.POST.get("passphrase", "")
        if len(passphrase.strip()) < 12 or len(passphrase) > 256:
            messages.error(request, "离线包口令至少需要 12 个非首尾空白字符，总长度不超过 256 个字符。")
            return redirect("totp:backup_center")
        if passphrase != request.POST.get("passphrase2"):
            messages.error(request, "两次输入的离线包口令不一致。")
            return redirect("totp:backup_center")

    queryset = _personal_export_entries(request.user)
    total = queryset.count()
    if not total:
        messages.info(request, "当前没有可用的密钥，无法生成离线包")
        return redirect("totp:list")

    limit = int(getattr(settings, "EXPORT_OFFLINE_MAX_ENTRIES", 1000) or 1000)
    if total > limit:
        messages.error(
            request,
            (
                f"密钥数量过多（{total} 条），离线包会包含所有密钥并占用较大内存，"
                f"单次最多导出 {limit} 条。请联系管理员核对导出上限。"
            ),
        )
        return redirect("totp:list")

    exportable_entries, skipped_count = _collect_exportable_entries(queryset, validate_secrets=True)
    if not exportable_entries:
        messages.error(request, "当前密钥均无法解密或格式无效，无法生成离线包。请先修复异常数据后再试。")
        return redirect("totp:list")

    _notify_export_skips(request, skipped_count)

    entries_payload = []
    for entry, secret in exportable_entries:
        issuer = entry.group.name if entry.group else request.user.username
        entries_payload.append(
            {
                "name": entry.name,
                "secret": secret,
                "group": entry.group.name if entry.group else "",
                **entry_parameters(entry),
                "issuer": issuer,
            }
        )

    generated_at = timezone.now()
    prefix = "totp-offline-encrypted" if encrypted else "totp-offline"
    filename = generated_at.strftime(f"{prefix}-%Y%m%d-%H%M%S.html")
    quoted = quote(filename)

    response = render(
        request,
        "totp/offline_package.html",
        {
            "generated_at": generated_at,
            "owner": None if encrypted else request.user,
            "encrypted": encrypted,
            "entries_payload": _seal_offline_entries(entries_payload, passphrase) if encrypted else entries_payload,
            "csp_nonce": getattr(request, "csp_nonce", None) or secrets.token_urlsafe(16),
            "entry_count": len(entries_payload),
            "skipped_unavailable": skipped_count,
            "site_url": request.build_absolute_uri(reverse("dashboard")),
            "site_host": request.get_host(),
        },
    )
    response["Content-Type"] = "text/html; charset=utf-8"
    response["Content-Disposition"] = (
        f"attachment; filename=\"{filename}\"; filename*=UTF-8''{quoted}"
    )
    response["Cache-Control"] = "no-store"
    response["Pragma"] = "no-cache"
    response["X-Exported-Entries"] = str(len(entries_payload))
    response["X-Export-Skipped-Unavailable"] = str(skipped_count)
    if not _record_export(request, exportable_entries, TOTPEntryAudit.Action.OFFLINE_EXPORTED):
        return redirect("totp:list")
    return response

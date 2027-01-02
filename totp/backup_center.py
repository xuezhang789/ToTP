import json
from datetime import timedelta
from hashlib import sha256

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import Http404
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from django.views.decorators.http import require_http_methods

from .details import DETAIL_FIELDS
from .importers import validate_backup
from .models import BackupReceipt, TOTPEntry
from .utils import TOKEN_DEFAULTS, TOKEN_FIELDS, entry_parameters
from .views import _has_recent_reauth, _reauth_redirect


def _revision(entry, *, legacy=False):
    group = entry.group.name if entry.group_id else None
    if legacy:
        # 升级前保存的摘要按时间戳计算，在生成下一份文件之前沿用原算法。
        return sha256(f"{entry.updated_at.isoformat()}:{entry.group_id}:{group}".encode()).hexdigest()
    # 共享关系也会更新时间戳，但不进入备份。只比较备份字段，不为查看状态解密。
    fields = [entry.name, group, entry.secret_encrypted, *(getattr(entry, key) for key in DETAIL_FIELDS)]
    options = entry_parameters(entry)
    if options != TOKEN_DEFAULTS:
        fields.extend(options.values())
    return "v2:" + sha256(json.dumps(fields, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


def record_package(user, entries, body, version, skipped):
    snapshot = {str(e.pk): _revision(e) for e, _ in entries}
    # 仅最新一份需要逐项比对，历史只留统计和用户确认状态。
    user.backup_receipts.exclude(snapshot={}).update(snapshot={})
    BackupReceipt.objects.create(
        user=user, version=version, count=len(entries), skipped=skipped, snapshot=snapshot,
        digest=sha256(body).hexdigest(),
    )


def backup_status(user):
    latest = user.backup_receipts.first()
    previous = latest.snapshot if latest else {}
    entries = TOTPEntry.objects.filter(user=user, team=None).order_by()
    total = entries.count()
    if not latest:
        return {"latest": None, "total": total, "new_count": total, "changed_count": 0,
                "removed_count": 0, "due": bool(total)}
    # 新增项只需要总数。只读取上次备份包含的条目，避免全量载入密文与备注。
    # 按主键分批，兼容 SQLite 参数数量上限和旧版时间戳摘要。
    matched = changed = 0
    keys = list(previous)
    rows = entries.select_related("group").only(
        "name", "updated_at", "group__name", "secret_encrypted", *TOKEN_FIELDS, *DETAIL_FIELDS,
    ).order_by("pk")
    for start in range(0, len(keys), 500):
        for entry in rows.filter(pk__in=keys[start:start + 500]).iterator(chunk_size=200):
            matched += 1
            old = previous[str(entry.pk)]
            changed += old != _revision(entry, legacy=not old.startswith("v2:"))
    # 两次读取之间可能有条目被恢复，避免在只读状态页持有 SQLite 写锁。
    total = max(total, matched)
    return {
        "latest": latest,
        "total": total,
        "new_count": total - matched,
        "changed_count": changed,
        "removed_count": len(previous) - matched,
        "due": bool(total and latest.generated_at < timezone.now() - timedelta(days=30)),
    }


@login_required
@never_cache
@require_http_methods(["GET", "POST"])
@sensitive_post_parameters("passphrase")
@sensitive_variables()
def center(request):
    user = request.user
    verified = error = None
    recent = _has_recent_reauth(request)
    if request.method == "POST":
        if request.POST.get("action") == "saved":
            pk = request.POST.get("receipt", "")
            if not pk.isascii() or not pk.isdigit() or len(pk) > 18:
                raise Http404
            receipt = user.backup_receipts.filter(pk=int(pk))
            if not receipt.filter(saved_at__isnull=True).update(saved_at=timezone.now()) and not receipt.exists():
                raise Http404
            messages.success(request, "已记录你对文件保存状态的确认。")
            return redirect("totp:backup_center")
        if not recent:
            return _reauth_redirect(request, next_url=reverse("totp:backup_center"))
        upload = request.FILES.get("file")
        try:
            verified = validate_backup(upload, request.POST.get("passphrase", ""))
        except ValueError as exc:
            error = str(exc)
        else:
            upload.seek(0)
            digest = sha256(upload.read()).hexdigest()
            verified["receipt"] = user.backup_receipts.filter(digest=digest).values_list("pk", flat=True).first()
            if verified["receipt"]:
                user.backup_receipts.filter(pk=verified["receipt"]).update(verified_at=timezone.now())
    return render(request, "totp/backup_center.html", {
        **backup_status(user), "receipts": user.backup_receipts.defer("snapshot")[:10],
        "recent": recent, "verified": verified, "error": error,
    })

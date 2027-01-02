"""个人账号批量整理。确认凭据只包含操作快照摘要，不持久化账号清单。"""
import re
from collections import Counter
from hashlib import sha256

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core import signing
from django.db import transaction
from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_POST

from . import views
from .models import EntryPreference, Group, OneTimeLink, TeamAudit, TOTPEntry, TOTPEntryAudit
from .preferences import back_to_list, with_preferences
from .querysets import entries_queryset_for_list
from .saved_views import smart_fields

LIMIT = 500
PREFS = {
    "favorite": ("favorite", True, "收藏"), "unfavorite": ("favorite", False, "取消收藏"),
    "pin": ("pinned", True, "置顶"), "unpin": ("pinned", False, "取消置顶"),
}
SIGNER = signing.TimestampSigner(salt="totp.personal.bulk.v1")
SPLIT = re.compile(r"[,，、;；\n]+")


def _ids(value):
    if not value:
        return set()
    parts = value.split(",")
    if len(parts) > LIMIT or any(
        not re.fullmatch("[1-9][0-9]{0,18}", p) or int(p) >= 2**63 for p in parts
    ):
        raise ValueError("所选账号无效，每次最多可整理 500 条。")
    return {int(p) for p in parts}


def _selection(request, lock):
    params = request.GET
    if request.POST.get("viewer", str(request.user.pk)) != str(request.user.pk):
        raise ValueError("登录账号已切换，请重新加载列表。")
    if params.get("space", "personal") != "personal":
        raise ValueError("批量整理仅适用于个人空间。")
    group_id = params.get("group", "")
    if group_id and (not re.fullmatch("[0-9]{1,19}", group_id) or int(group_id) >= 2**63):
        raise ValueError("分组无效。")
    qs, _ = entries_queryset_for_list(
        user=request.user, space="personal", selected_team=None, can_manage=True,
        q=params.get("q", "").strip(), group_id=group_id, smart=smart_fields(params),
    )
    qs = with_preferences(qs, request.user, params.get("favorites") == "1").only(
        "name", "updated_at", "group__name", "service", "tags",
    )
    ids = _ids(request.POST.get("ids", ""))
    all_matches = request.POST.get("all") == "1"
    qs = qs.exclude(pk__in=ids) if all_matches else qs.filter(pk__in=ids)
    if lock:
        qs = qs.select_for_update(of=("self",))
    rows = list(qs.order_by("pk")[:LIMIT + 1])
    if len(rows) > LIMIT:
        raise ValueError("每次最多可整理 500 条，请缩小筛选范围。")
    if not rows or (not all_matches and len(rows) != len(ids)):
        raise ValueError("所选账号已变化，请刷新后重新选择。")
    return rows


def _tags(value):
    unique = {}
    for tag in SPLIT.split(value):
        if tag.strip():
            unique.setdefault(tag.strip().casefold(), tag.strip())
    return unique


def _changes(user, rows, action, value):
    changes = []
    if action in PREFS:
        attr, enabled, title = PREFS[action]
        field = "is_" + attr
    elif action == "group":
        field = "group"
        group = None
        if value != "0":
            ids = _ids(value)
            group = Group.objects.filter(user=user, pk__in=ids).first() if len(ids) == 1 else None
            if not group:
                raise ValueError("请选择有效的个人分组。")
        title = "移动至「" + (group.name if group else "未分组") + "」"
    elif action in ("tag_add", "tag_remove"):
        field = "tags"
        tags = _tags(value)
        if not tags or len(value) > 128:
            raise ValueError("请输入标签，最多 128 个字符。")
        title = ("添加标签" if action == "tag_add" else "移除标签") + "「" + "、".join(tags.values()) + "」"
    elif action == "service" and value and len(value) <= 64:
        field = "service"
        title = f"服务名称改为「{value}」"
    elif action == "trash":
        return "移入回收站", rows
    else:
        raise ValueError("请核对操作类型和填写内容。")
    for row in rows:
        before = getattr(row, field)
        if action in PREFS:
            after = enabled
            before = bool(before)
        elif action == "group":
            after = group
        elif field == "tags":
            current = _tags(before)
            if action == "tag_add":
                if tags.keys() <= current.keys():
                    continue
                for key, tag in tags.items():
                    current.setdefault(key, tag)
                after = "、".join(current.values())
            else:
                if not current.keys() & tags.keys():
                    continue
                after = "、".join(v for k, v in current.items() if k not in tags)
            if len(after) > 128:
                raise ValueError(f"「{row.name}」的标签将超过 128 个字符，请减少标签。")
        else:
            after = value
        if before != after:
            row.previous_group = row.group.name if row.group_id else ""
            setattr(row, field, after)
            changes.append(row)
    return title, changes


def _save(user, action, changes, shares, links):
    now = timezone.now()
    ids = [row.pk for row in changes]
    if action in PREFS:
        field, enabled, _ = PREFS[action]
        if enabled:
            EntryPreference.objects.bulk_create(
                [EntryPreference(user=user, entry=row, **{field: True}) for row in changes],
                update_conflicts=True, update_fields=[field], unique_fields=["user", "entry"],
            )
        else:
            prefs = EntryPreference.objects.filter(user=user, entry_id__in=ids)
            prefs.update(**{field: False})
            prefs.filter(favorite=False, pinned=False, rank=None).delete()
        return

    audits = []
    kind = TOTPEntryAudit.Action
    if action == "trash":
        events = {row.pk: row for row in changes}
        views._revoke_trashed_links(ids, now)
        TeamAudit.objects.bulk_create([
            TeamAudit(team_id=team, actor=user, action=TeamAudit.Action.ACCOUNT_UNSHARED,
                      old_value=events[pk].name, metadata={"entry_id": pk, "reason": "trash"})
            for pk, team in shares
        ])
        TOTPEntry.shared_teams.through.objects.filter(totpentry_id__in=ids).delete()
        TOTPEntry.objects.filter(pk__in=ids).update(is_deleted=True, deleted_at=now, updated_at=now)
    else:
        field = {"service": "service", "group": "group"}.get(action, "tags")
        for row in changes:
            row.updated_at = now
        TOTPEntry.objects.bulk_update(changes, [field, "updated_at"], batch_size=100)
    for row in changes:
        details = {"space": "personal", "bulk": True}
        old = new = ""
        event = kind.DETAILS_UPDATED
        if action == "trash":
            event, old = kind.TRASHED, row.name
            details["revoked_links"] = links[row.pk]
        elif action == "group":
            event, old, new = kind.GROUP_CHANGED, row.previous_group, row.group.name if row.group_id else ""
        audits.append(TOTPEntryAudit(entry=row, actor=user, action=event, old_value=old, new_value=new, metadata=details))
    TOTPEntryAudit.objects.bulk_create(audits)


def _plan(request, action, expected=None):
    rows = _selection(request, expected is not None)
    before = [(r.pk, r.updated_at, r.name, r.group_id, r.is_favorite, r.is_pinned) for r in rows]
    value = request.POST.get("value", "").strip()
    if "\x00" in value:
        raise ValueError("输入内容无效。")
    title, changes = _changes(request.user, rows, action, value)
    if not changes:
        raise ValueError("所选账号无需变更。")
    shares, links = [], []
    if action == "trash":
        ids = [row.pk for row in changes]
        shares = list(TOTPEntry.shared_teams.through.objects.filter(
            totpentry_id__in=ids,
        ).order_by("pk").values_list("totpentry_id", "team_id"))
        links = list(OneTimeLink.active.filter(entry_id__in=ids).order_by("pk").values_list("pk", "entry_id"))
    snapshot = (request.user.pk, action, value, title, before, shares, links)
    fingerprint = sha256(repr(snapshot).encode()).hexdigest()
    if expected is None:
        return JsonResponse({
            "ok": True, "preview": SIGNER.sign(fingerprint), "target": "batch-" + fingerprint,
            "selected": len(rows), "title": title, "names": [r.name for r in changes],
            "links": len(links), "shares": len(shares),
        })
    if expected != fingerprint:
        raise ValueError("账号、共享范围或筛选结果已变化，请重新预览。")
    _save(request.user, action, changes, shares, Counter(pk for _, pk in links))
    messages.success(request, f"已将 {len(changes)} 条账号移入回收站。" if action == "trash" else f"已更新 {len(changes)} 条账号。")
    return JsonResponse({"ok": True, "count": len(changes),
                         "redirect": back_to_list(request, keep_position=True).url})


@login_required
@require_POST
@never_cache
@sensitive_post_parameters()
def manage(request):
    action = request.POST.get("operation")
    try:
        if "preview" not in request.POST:
            return _plan(request, action)
        fingerprint = SIGNER.unsign(request.POST["preview"], max_age=300)
        if action == "trash":
            failure = views._verify_deletion(request, "batch-" + fingerprint)
            if failure:
                return failure
        with transaction.atomic():
            return _plan(request, action, fingerprint)
    except signing.BadSignature:
        return JsonResponse({"ok": False, "message": "预览已失效，请重新预览。"}, status=409)
    except ValueError as exc:
        return JsonResponse({"ok": False, "message": str(exc)}, status=409 if "preview" in request.POST else 400)

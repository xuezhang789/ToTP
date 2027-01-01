import csv
import hashlib
import io
import json
import logging
import secrets
from datetime import timedelta

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.cache import cache
from django.core.mail import get_connection
from django.core.paginator import Paginator
from django.db import IntegrityError, transaction
from django.db.models import Count, F, Q
from django.http import Http404, JsonResponse, StreamingHttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from django.views.decorators.http import (
    require_GET,
    require_http_methods,
    require_POST,
    require_safe,
)

from accounts import auth_service
from project.mail import mail_available, send_message
from project.utils import client_ip, csv_text

from .models import (
    OneTimeLink,
    TeamAudit,
    TeamMembership,
    TOTPEntryAudit,
    log_entry_audit,
    log_team_audit,
)
from .querysets import creator_links
from .recipients import check_recipient, recipient_fields
from .utils import decrypt_str, normalize_google_secret, totp_code_base32
from .views import (
    _active_one_time_links_queryset,
    _get_entry_for_user,
    _get_team_membership,
    _has_recent_reauth,
    _reauth_json,
    _record_space,
)

logger = logging.getLogger(__name__)
ONE_TIME_UNAVAILABLE_LOG_TTL_SECONDS = 300


def _log_one_time_secret_failure_once(link_id: int, exc: Exception):
    cache_key = f"totp:one_time_view:decrypt_warn:v1:{link_id}:{type(exc).__name__}"
    if cache.add(cache_key, 1, ONE_TIME_UNAVAILABLE_LOG_TTL_SECONDS):
        logger.warning(
            "failed to render one-time link secret for link_id=%s: %s",
            link_id,
            type(exc).__name__,
        )


def _link_ids(request, *, limit=50):
    """撤销与提醒接受相同的 JSON 数组、重复表单字段或逗号分隔的 ID。"""
    if request.content_type == "application/json":
        try:
            data = json.loads(request.body.decode("utf-8"))
        except (ValueError, RecursionError):
            return []
        raw = data.get("ids") if isinstance(data, dict) else None
    else:
        raw = request.POST.getlist("ids")
        if len(raw) == 1:
            raw = raw[0]
    if isinstance(raw, str):
        raw = raw.split(",")
    if not isinstance(raw, list):
        return []
    ids = {}
    for item in raw:
        if not isinstance(item, (int, str)):
            continue
        value = str(item).strip()
        if len(value) <= 19 and value.isdecimal() and 0 < (pk := int(value)) < 2**63:
            ids[pk] = None
            if len(ids) >= limit:
                break
    return list(ids)


def _resolve_days_value(days_raw: str):
    if days_raw not in {"7", "30", "90"}:
        return None
    return int(days_raw)


def _filter_one_time_link_queryset(
    queryset,
    *,
    now,
    status="",
    q="",
    days_raw="",
    unvisited="",
    team_id=None,
    creator=None,
    space="",
):
    if q:
        recipient = Q(audience="user", recipient_user__username__icontains=q)
        if creator is None:
            queryset = queryset.filter(
                recipient | Q(entry__name__icontains=q)
                | Q(note__icontains=q)
                | Q(entry__team__name__icontains=q)
            )
        else:
            queryset = queryset.filter(
                recipient | Q(entry__name__icontains=q)
                | Q(note__icontains=q)
                | Q(created_by__username__icontains=q)
                | Q(created_by__email__icontains=q)
            )
    days_value = _resolve_days_value(days_raw)
    if days_value:
        since = now - timedelta(days=days_value)
        queryset = queryset.filter(created_at__gte=since)
    if unvisited in ("1", "true", "yes"):
        queryset = queryset.filter(first_viewed_at__isnull=True)
    if creator:
        if not creator.isdecimal() or len(creator) > 19 or int(creator) >= 2**63:
            return queryset.none(), days_value
        queryset = queryset.filter(created_by_id=int(creator))
    if space == "personal":
        queryset = queryset.filter(entry__team__isnull=True)
    elif space == "team":
        queryset = queryset.filter(entry__team__isnull=False)
        if team_id:
            if not team_id.isdecimal() or len(team_id) > 19 or int(team_id) >= 2**63:
                return queryset.none(), days_value
            queryset = queryset.filter(entry__team_id=int(team_id))
    # 与页面显示的状态优先级一致，避免已删除、已撤销和已用尽交叉计数。
    if status in {"used", "expired", "revoked"}:
        queryset = queryset.filter(entry__is_deleted=False)
    if status == "active":
        queryset = _active_one_time_links_queryset(queryset, now=now)
    elif status == "revoked":
        queryset = queryset.filter(OneTimeLink.revoked_condition())
    elif status == "deleted":
        queryset = queryset.filter(entry__is_deleted=True)
    elif status == "used":
        queryset = queryset.exclude(OneTimeLink.revoked_condition()).filter(expires_at__gt=now, view_count__gte=F("max_views"))
    elif status == "expired":
        queryset = queryset.exclude(OneTimeLink.revoked_condition()).filter(expires_at__lte=now)
    return queryset, days_value


def _link_listing(queryset, *, team=False):
    # 列表不需要链接摘要、密文、账号资料或用户凭据。导出沿用单独的字段范围。
    fields = [
        "audience", "recipient_email", "recipient_user__username", "expires_at", "created_at",
        "note", "max_views", "view_count", "revoked_at", "first_viewed_at", "last_viewed_at",
        "last_view_ip", "last_view_user_agent", "entry__is_deleted", "entry__name",
        "entry__team__name", "entry__asset__name", "entry__group__name",
    ]
    if team:
        fields.append("created_by__username")
    return queryset.select_related("recipient_user").only(*fields).order_by("-created_at", "-pk")


def _link_page(queryset, number, now):
    # 在同一个筛选范围和时间点统计两种总数，避免对每条链接重复核对权限。
    counts = queryset.aggregate(
        total=Count("pk"), active=Count("pk", filter=OneTimeLink.active_condition(now)),
    )
    paginator = Paginator(queryset, 20)
    paginator.count = counts["total"]
    return paginator.get_page(number), counts["active"]


def _build_link_records(page_obj):
    status_labels = {
        "active": "可用",
        "expired": "已过期",
        "used": "已用尽",
        "revoked": "已撤销",
        "deleted": "关联密钥已删除",
    }
    badge_classes = {
        "active": "success",
        "expired": "secondary",
        "used": "warning",
        "revoked": "danger",
        "deleted": "danger",
    }
    records = []
    for link in page_obj.object_list:
        status_key = "active" if link.is_active else _resolve_link_inactive_reason(link)
        entry = link.entry
        if entry.team_id:
            assignment = f"{entry.team.name} · {entry.asset.name if entry.asset_id else '未归属资产'}"
        else:
            assignment = entry.group.name if entry.group_id else "未分组"
        records.append(
            {
                "link": link,
                "assignment": assignment,
                "status_key": status_key,
                "status_label": status_labels.get(status_key, "未知状态"),
                "badge_class": badge_classes.get(status_key, "secondary"),
                "remaining_views": max(0, link.max_views - link.view_count),
            }
        )
    return records


@login_required
@never_cache
def one_time_link_audit(request):
    """展示当前用户创建的一次性访问链接审计信息。"""

    now = timezone.now()
    status = (request.GET.get("status") or "").strip()
    space, team_id = _record_space(request.GET)
    q = (request.GET.get("q") or "").strip()
    days_raw = (request.GET.get("days") or "").strip()
    unvisited = (request.GET.get("unvisited") or "").strip()

    queryset = creator_links(request.user).select_related(
        "entry",
        "entry__group",
        "entry__asset",
        "entry__team",
    )
    queryset, days_value = _filter_one_time_link_queryset(
        queryset,
        now=now,
        status=status,
        q=q,
        days_raw=days_raw,
        unvisited=unvisited,
        space=space,
        team_id=team_id,
    )
    queryset = _link_listing(queryset)

    page_obj, active_count = _link_page(queryset, request.GET.get("page"), now)
    paginator = page_obj.paginator
    records = _build_link_records(page_obj)

    params = request.GET.copy()
    params.pop("page", None)
    params["space"] = space
    if not team_id:
        params.pop("team", None)
    querystring = params.urlencode()
    memberships = TeamMembership.objects.filter(
        user=request.user, team__dissolved_at__isnull=True
    ).select_related("team").only("team__name").order_by("team__name") if space == "team" else []
    is_filtered = bool(status or team_id or q or days_value or unvisited)

    team_label_map = {str(m.team_id): m.team.name for m in memberships}
    status_label_map = {
        "active": "可用",
        "expired": "已过期",
        "used": "已用尽",
        "revoked": "已撤销",
        "deleted": "关联密钥已删除",
    }

    def build_remove_url(keys):
        next_params = params.copy()
        next_params.pop("page", None)
        for key in keys:
            next_params.pop(key, None)
        base = reverse("totp:one_time_audit")
        qs = next_params.urlencode()
        return f"{base}?{qs}" if qs else base

    filter_chips = []
    if status and status in status_label_map:
        filter_chips.append(
            {"label": f"状态：{status_label_map.get(status)}", "remove_url": build_remove_url(["status"])}
        )
    if team_id and team_id in team_label_map:
        filter_chips.append(
            {"label": f"团队：{team_label_map.get(team_id)}", "remove_url": build_remove_url(["team"])}
        )
    if days_value:
        filter_chips.append(
            {"label": f"最近 {days_value} 天", "remove_url": build_remove_url(["days"])}
        )
    if unvisited in ("1", "true", "yes"):
        filter_chips.append({"label": "未访问", "remove_url": build_remove_url(["unvisited"])})
    if q:
        filter_chips.append({"label": f"搜索：{q}", "remove_url": build_remove_url(["q"])})

    quick_params = params.copy()
    quick_params.pop("page", None)
    active_params = quick_params.copy()
    active_params["status"] = "active"
    last7_params = quick_params.copy()
    last7_params["days"] = "7"
    unvisited_params = quick_params.copy()
    unvisited_params["unvisited"] = "1"

    return render(
        request,
        "totp/one_time_links.html",
        {
            "records": records,
            "page_obj": page_obj,
            "total_count": paginator.count,
            "active_count": active_count,
            "filters": {
                "status": status,
                "space": space,
                "team": team_id,
                "q": q,
                "days": str(days_value) if days_value else "",
                "unvisited": "1" if unvisited in ("1", "true", "yes") else "",
            },
            "querystring": querystring,
            "team_memberships": list(memberships),
            "missing_team": team_id and team_id not in team_label_map,
            "is_team_audit": False,
            "export_url": reverse("totp:one_time_audit_export"),
            "batch_invalidate_url": reverse("totp:one_time_batch_invalidate"),
            "batch_remind_url": "",
            "filter_chips": filter_chips,
            "quick_links": {
                "active": f'{reverse("totp:one_time_audit")}?{active_params.urlencode()}',
                "last7": f'{reverse("totp:one_time_audit")}?{last7_params.urlencode()}',
                "unvisited": f'{reverse("totp:one_time_audit")}?{unvisited_params.urlencode()}',
            },
            "is_filtered": is_filtered,
            "page_range": paginator.get_elided_page_range(page_obj.number, on_each_side=1, on_ends=1),
        },
    )


@login_required
@never_cache
@require_GET
def one_time_link_audit_export(request):
    now = timezone.now()
    status = (request.GET.get("status") or "").strip()
    space, team_id = _record_space(request.GET)
    q = (request.GET.get("q") or "").strip()
    days_raw = (request.GET.get("days") or "").strip()
    unvisited = (request.GET.get("unvisited") or "").strip()

    queryset = creator_links(request.user).select_related(
        "entry",
        "entry__team",
    )
    queryset, _days_value = _filter_one_time_link_queryset(
        queryset,
        now=now,
        status=status,
        q=q,
        days_raw=days_raw,
        unvisited=unvisited,
        space=space,
        team_id=team_id,
    )
    queryset = queryset.select_related("recipient_user").defer("entry__secret_encrypted").order_by("-created_at", "-pk")

    def stream_rows():
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(
            [
                "link_id",
                "entry_name",
                "space",
                "team",
                "status",
                "created_at",
                "expires_at",
                "max_views",
                "view_count",
                "remaining_views",
                "note",
                "first_viewed_at",
                "last_viewed_at",
                "last_view_ip",
                "last_view_user_agent",
                "revoked_at",
                "audience",
                "recipient_label",
            ]
        )
        yield buffer.getvalue()
        buffer.seek(0)
        buffer.truncate(0)

        for link in queryset.iterator(chunk_size=200):
            status_key = "active" if link.is_active else _resolve_link_inactive_reason(link)
            writer.writerow(
                [
                    link.id,
                    csv_text(link.entry.name),
                    "team" if link.entry.team_id else "personal",
                    csv_text(link.entry.team.name if link.entry.team_id else ""),
                    status_key,
                    link.created_at.isoformat(),
                    link.expires_at.isoformat(),
                    link.max_views,
                    link.view_count,
                    max(0, link.max_views - link.view_count),
                    csv_text(link.note or ""),
                    link.first_viewed_at.isoformat() if link.first_viewed_at else "",
                    link.last_viewed_at.isoformat() if link.last_viewed_at else "",
                    csv_text(link.last_view_ip or ""),
                    csv_text(link.last_view_user_agent or ""),
                    link.revoked_at.isoformat() if link.revoked_at else "",
                    csv_text(link.audience),
                    csv_text(link.recipient_label),
                ]
            )
            yield buffer.getvalue()
            buffer.seek(0)
            buffer.truncate(0)

    response = StreamingHttpResponse(
        stream_rows(),
        content_type="text/csv; charset=utf-8",
    )
    response["Content-Disposition"] = 'attachment; filename="one_time_links_audit.csv"'
    return response


@login_required
@never_cache
def one_time_link_team_audit(request, team_id: int):
    membership = _get_team_membership(request.user, team_id, require_manage=True)
    team = membership.team
    now = timezone.now()
    status = (request.GET.get("status") or "").strip()
    creator = (request.GET.get("creator") or "").strip()
    q = (request.GET.get("q") or "").strip()
    days_raw = (request.GET.get("days") or "").strip()
    unvisited = (request.GET.get("unvisited") or "").strip()

    queryset = OneTimeLink.objects.filter(entry__team_id=team_id).select_related(
        "entry",
        "entry__group",
        "entry__asset",
        "entry__team",
        "created_by",
    )
    queryset, days_value = _filter_one_time_link_queryset(
        queryset,
        now=now,
        status=status,
        q=q,
        days_raw=days_raw,
        unvisited=unvisited,
        creator=creator,
        team_id=team_id,
    )
    queryset = _link_listing(queryset, team=True)

    page_obj, active_count = _link_page(queryset, request.GET.get("page"), now)
    paginator = page_obj.paginator
    records = _build_link_records(page_obj)

    params = request.GET.copy()
    params.pop("page", None)
    querystring = params.urlencode()
    creator_memberships = (
        TeamMembership.objects.filter(team_id=team_id)
        .select_related("user").only("role", "user__username")
        .order_by("user__username")
    )
    is_filtered = bool(status or creator or q or days_value or unvisited)

    creator_label_map = {str(m.user_id): m.user.username for m in creator_memberships}
    status_label_map = {
        "active": "可用",
        "expired": "已过期",
        "used": "已用尽",
        "revoked": "已撤销",
        "deleted": "关联密钥已删除",
    }

    def build_remove_url(keys):
        next_params = request.GET.copy()
        next_params.pop("page", None)
        for key in keys:
            next_params.pop(key, None)
        base = reverse("totp:one_time_team_audit", args=[team_id])
        qs = next_params.urlencode()
        return f"{base}?{qs}" if qs else base

    filter_chips = []
    if status and status in status_label_map:
        filter_chips.append(
            {"label": f"状态：{status_label_map.get(status)}", "remove_url": build_remove_url(["status"])}
        )
    if creator and creator in creator_label_map:
        filter_chips.append(
            {"label": f"创建人：{creator_label_map.get(creator)}", "remove_url": build_remove_url(["creator"])}
        )
    if days_value:
        filter_chips.append(
            {"label": f"最近 {days_value} 天", "remove_url": build_remove_url(["days"])}
        )
    if unvisited in ("1", "true", "yes"):
        filter_chips.append({"label": "未访问", "remove_url": build_remove_url(["unvisited"])})
    if q:
        filter_chips.append({"label": f"搜索：{q}", "remove_url": build_remove_url(["q"])})

    quick_params = request.GET.copy()
    quick_params.pop("page", None)
    active_params = quick_params.copy()
    active_params["status"] = "active"
    last7_params = quick_params.copy()
    last7_params["days"] = "7"
    unvisited_params = quick_params.copy()
    unvisited_params["unvisited"] = "1"

    return render(
        request,
        "totp/one_time_links.html",
        {
            "records": records,
            "page_obj": page_obj,
            "total_count": paginator.count,
            "active_count": active_count,
            "filters": {
                "status": status,
                "q": q,
                "creator": creator,
                "days": str(days_value) if days_value else "",
                "unvisited": "1" if unvisited in ("1", "true", "yes") else "",
            },
            "querystring": querystring,
            "is_team_audit": True,
            "membership": membership,
            "team": team,
            "creator_memberships": creator_memberships,
            "export_url": reverse("totp:one_time_team_audit_export", args=[team_id]),
            "batch_invalidate_url": reverse("totp:one_time_team_batch_invalidate", args=[team_id]),
            "batch_remind_url": reverse("totp:one_time_team_batch_remind", args=[team_id]) if mail_available() else "",
            "filter_chips": filter_chips,
            "quick_links": {
                "active": f'{reverse("totp:one_time_team_audit", args=[team_id])}?{active_params.urlencode()}',
                "last7": f'{reverse("totp:one_time_team_audit", args=[team_id])}?{last7_params.urlencode()}',
                "unvisited": f'{reverse("totp:one_time_team_audit", args=[team_id])}?{unvisited_params.urlencode()}',
            },
            "is_filtered": is_filtered,
            "page_range": paginator.get_elided_page_range(page_obj.number, on_each_side=1, on_ends=1),
        },
    )


@login_required
@never_cache
@require_GET
def one_time_link_team_audit_export(request, team_id: int):
    _get_team_membership(request.user, team_id, require_manage=True)
    now = timezone.now()
    status = (request.GET.get("status") or "").strip()
    creator = (request.GET.get("creator") or "").strip()
    q = (request.GET.get("q") or "").strip()
    days_raw = (request.GET.get("days") or "").strip()
    unvisited = (request.GET.get("unvisited") or "").strip()

    queryset = OneTimeLink.objects.filter(entry__team_id=team_id).select_related(
        "entry",
        "entry__team",
        "created_by",
    )
    queryset, _days_value = _filter_one_time_link_queryset(
        queryset,
        now=now,
        status=status,
        q=q,
        days_raw=days_raw,
        unvisited=unvisited,
        creator=creator,
        team_id=team_id,
    )
    queryset = queryset.select_related("recipient_user").defer("entry__secret_encrypted").order_by("-created_at", "-pk")

    def stream_rows():
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(
            [
                "link_id",
                "created_by",
                "created_by_email",
                "entry_name",
                "team",
                "status",
                "created_at",
                "expires_at",
                "max_views",
                "view_count",
                "remaining_views",
                "note",
                "first_viewed_at",
                "last_viewed_at",
                "last_view_ip",
                "last_view_user_agent",
                "revoked_at",
                "audience",
                "recipient_label",
            ]
        )
        yield buffer.getvalue()
        buffer.seek(0)
        buffer.truncate(0)

        for link in queryset.iterator(chunk_size=200):
            status_key = "active" if link.is_active else _resolve_link_inactive_reason(link)
            writer.writerow(
                [
                    link.id,
                    csv_text(link.created_by.username),
                    csv_text(link.created_by.email or ""),
                    csv_text(link.entry.name),
                    csv_text(link.entry.team.name if link.entry.team_id else ""),
                    status_key,
                    link.created_at.isoformat(),
                    link.expires_at.isoformat(),
                    link.max_views,
                    link.view_count,
                    max(0, link.max_views - link.view_count),
                    csv_text(link.note or ""),
                    link.first_viewed_at.isoformat() if link.first_viewed_at else "",
                    link.last_viewed_at.isoformat() if link.last_viewed_at else "",
                    csv_text(link.last_view_ip or ""),
                    csv_text(link.last_view_user_agent or ""),
                    link.revoked_at.isoformat() if link.revoked_at else "",
                    csv_text(link.audience),
                    csv_text(link.recipient_label),
                ]
            )
            yield buffer.getvalue()
            buffer.seek(0)
            buffer.truncate(0)

    response = StreamingHttpResponse(
        stream_rows(),
        content_type="text/csv; charset=utf-8",
    )
    response["Content-Disposition"] = 'attachment; filename="one_time_links_team_audit.csv"'
    return response


@login_required
@require_POST
@transaction.atomic
def batch_invalidate_one_time_links_team(request, team_id: int):
    _get_team_membership(request.user, team_id, require_manage=True)
    return _revoke_selected(request, OneTimeLink.objects.filter(entry__team_id=team_id))


@login_required
@require_POST
def batch_remind_one_time_links_team(request, team_id: int):
    membership = _get_team_membership(request.user, team_id, require_manage=True)
    team = membership.team
    if not _has_recent_reauth(request):
        return _reauth_json(request)

    ids = _link_ids(request)
    if not ids:
        return JsonResponse({"ok": False, "message": "请选择要提醒的链接"}, status=400)

    if not mail_available():
        return JsonResponse({"ok": False, "message": "邮件服务尚未启用，请联系管理员。"}, status=503)

    # 只通知仍在团队中的有效账号。不读取密钥密文，也不把自由填写的备注放进邮件。
    creators = team.memberships.filter(user__is_active=True).values("user_id")
    links = _active_one_time_links_queryset(
        OneTimeLink.objects.filter(entry__team_id=team_id, id__in=ids, created_by_id__in=creators)
    ).select_related("entry", "created_by").defer("entry__secret_encrypted", "note")
    by_user: dict[int, list[OneTimeLink]] = {}
    for link in links:
        by_user.setdefault(link.created_by_id, []).append(link)
    if not by_user:
        return JsonResponse({"ok": False, "message": "链接已失效或创建人已离开团队。"}, status=400)

    # 创建人即使已降为普通成员，也能在自己的分享记录中查看并撤销链接。
    path = reverse("totp:one_time_audit") + f"?space=team&team={team_id}"
    audit_url = (
        f"https://{settings.PASSWORD_RESET_DOMAIN}{path}"
        if settings.DJANGO_ENV == "production" and settings.PASSWORD_RESET_DOMAIN
        else request.build_absolute_uri(path)
    )
    recipients = [items for items in by_user.values() if items[0].created_by.email]
    skipped_no_email = len(by_user) - len(recipients)
    reminded_users = reminded_links = 0
    if recipients:
        try:
            with get_connection() as connection:
                for items in recipients:
                    user = items[0].created_by
                    if not _send_link_reminder(connection, team, items, audit_url):
                        continue
                    log_team_audit(
                        team, request.user, TeamAudit.Action.LINKS_REVOKE_REMINDER_SENT, target_user=user,
                        metadata={"count": len(items), "link_ids": [link.id for link in items]},
                    )
                    reminded_users += 1
                    reminded_links += len(items)
        except (OSError, RuntimeError) as exc:
            logger.warning("提醒邮件连接失败 (%s)", type(exc).__name__)

    failed = len(recipients) - reminded_users
    result = {
        "ok": bool(reminded_users), "reminded_users": reminded_users, "reminded_links": reminded_links,
        "skipped_no_email": skipped_no_email, "failed_users": failed,
    }
    if not reminded_users:
        result["message"] = "邮件发送失败，请稍后重试或联系管理员。" if failed else "创建人未设置邮箱，无法发送提醒。"
        return JsonResponse(result, status=503 if failed else 400)
    notice = f"已向 {reminded_users} 位创建人发送 {reminded_links} 条链接的提醒。"
    if skipped_no_email:
        notice += f"{skipped_no_email} 位未设置邮箱。"
    if failed:
        notice += f"{failed} 位发送失败，请查看操作记录后重试。"
    messages.add_message(request, messages.WARNING if failed or skipped_no_email else messages.SUCCESS, notice)
    return JsonResponse(result)


def _send_link_reminder(connection, team, items, audit_url):
    lines = [f"团队：{team.name}", "以下分享链接仍有效，请确认是否需要撤销。", ""]
    for link in items:
        expires = timezone.localtime(link.expires_at).strftime("%Y-%m-%d %H:%M %Z")
        name = " ".join(link.entry.name.splitlines())
        lines.append(f"- #{link.id}  {name}  到期时间：{expires}  剩余次数：{link.max_views - link.view_count}")
    lines.extend(["", f"查看我的分享记录：{audit_url}"])
    return send_message(
        "[totp.pro] 请检查团队分享链接", "\n".join(lines), items[0].created_by.email, connection=connection,
    )


@login_required
@require_POST
@transaction.atomic
def batch_invalidate_one_time_links(request):
    return _revoke_selected(request, creator_links(request.user))


def _revoke_selected(request, accessible):
    if not _has_recent_reauth(request):
        return _reauth_json(request)

    ids = _link_ids(request)
    if not ids:
        return JsonResponse({"ok": False, "message": "请选择要撤销的链接"}, status=400)

    now = timezone.now()
    links = list(
        accessible.filter(id__in=ids).select_related("entry", "entry__team").defer("entry__secret_encrypted")
    )
    if not links:
        return JsonResponse({"ok": False, "message": "未找到可处理的链接"}, status=404)

    active_ids = {link.pk for link in links if link.is_active}
    if not active_ids:
        messages.info(request, "所选链接已失效，列表已更新。")
        return JsonResponse({"ok": True, "updated": 0, "requested": len(ids)})

    accessible.filter(id__in=active_ids).update(
        expires_at=now,
        revoked_at=now,
        updated_at=now,
    )
    for link in links:
        if link.id not in active_ids:
            continue
        log_entry_audit(
            link.entry,
            request.user,
            TOTPEntryAudit.Action.ONE_TIME_LINK_REVOKED,
            old_value=link.entry.name,
            metadata={
                "space": "team" if link.entry.team_id else "personal",
                "one_time_link_id": link.id,
                "batch": True,
            },
        )

    messages.success(request, f"已撤销 {len(active_ids)} 条分享链接。")
    return JsonResponse({"ok": True, "updated": len(active_ids), "requested": len(ids)})


@login_required
@never_cache
@require_POST
@transaction.atomic
@sensitive_variables("candidate", "token", "path")
def create_one_time_link(request, pk: int):
    """为指定密钥生成一次性只读访问链接。"""

    if request.headers.get("X-List-Viewer", str(request.user.pk)) != str(request.user.pk):
        raise Http404
    entry = _get_entry_for_user(request.user, pk, require_manage=True)
    version = entry.updated_at.isoformat()
    ajax = request.headers.get("X-Requested-With") == "fetch"
    if request.POST.get("version", "" if ajax else version) != version:
        return JsonResponse({"ok": False, "error": "stale", "message": "账号已变化，请核对后重新生成链接。"}, status=409)
    if entry.is_deleted:
        return JsonResponse(
            {"ok": False, "error": "deleted", "message": "条目已删除"},
            status=400,
        )
    from . import views as root_views

    try:
        duration_minutes = int(request.POST.get("duration") or 10)
    except (TypeError, ValueError):
        duration_minutes = 10
    duration_minutes = max(
        1,
        min(duration_minutes, root_views.TEAM_ONE_TIME_LINK_MAX_DURATION_MINUTES),
    )

    try:
        max_views = int(request.POST.get("max_views") or 3)
    except (TypeError, ValueError):
        max_views = 3
    max_views = max(1, min(max_views, 10))

    note = (request.POST.get("note") or "").strip()
    if len(note) > 120:
        note = note[:120]

    now = timezone.now()
    active_links = OneTimeLink.active.filter(entry=entry).count()
    if active_links >= 5:
        return JsonResponse(
            {
                "ok": False,
                "error": "link_limit_reached",
                "message": "此账号已有 5 条有效链接，请先撤销旧链接。",
            },
            status=400,
        )
    if entry.team_id:
        team_active_links = OneTimeLink.active.filter(entry__team=entry.team).count()
        if team_active_links >= root_views.TEAM_ONE_TIME_LINK_ACTIVE_LIMIT:
            return JsonResponse(
                {
                    "ok": False,
                    "error": "team_link_limit_reached",
                    "message": "团队当前有效分享链接过多，请先撤销旧链接后再试。",
                },
                status=400,
            )

    try:
        fields = recipient_fields(request.POST)
    except ValueError as exc:
        return JsonResponse({"ok": False, "error": "invalid_recipient", "message": str(exc)}, status=400)
    expires_at = now + timedelta(minutes=duration_minutes)

    token = None
    link = None
    for _ in range(6):
        candidate = secrets.token_urlsafe(32)
        try:
            with transaction.atomic():
                link = OneTimeLink.objects.create(
                    entry=entry,
                    created_by=request.user,
                    token_hash=hashlib.sha256(candidate.encode()).hexdigest(),
                    expires_at=expires_at,
                    max_views=max_views,
                    note=note,
                    **fields,
                )
        except IntegrityError:
            continue
        token = candidate
        break
    if not token or link is None:
        return JsonResponse({"ok": False, "error": "token_generation_failed"}, status=500)

    path = reverse("totp:one_time_view", args=[token])
    log_entry_audit(
        entry,
        request.user,
        TOTPEntryAudit.Action.ONE_TIME_LINK_CREATED,
        old_value=entry.name,
        metadata={
            "space": "team" if entry.team_id else "personal",
            "one_time_link_id": link.id,
            "audience": link.audience,
            "expires_at": expires_at.isoformat(),
            "max_views": link.max_views,
            "note": note,
        },
    )
    return JsonResponse(
        {
            "ok": True,
            "id": link.id,
            "path": path,
            "url": request.build_absolute_uri(path),
            "created_at": link.created_at.isoformat(),
            "created_at_timestamp": int(link.created_at.timestamp()),
            "expires_at": expires_at.isoformat(),
            "expires_at_timestamp": int(expires_at.timestamp()),
            "duration_minutes": duration_minutes,
            "audience": link.audience,
            "recipient_label": link.recipient_label,
            "max_views": link.max_views,
            "remaining_views": link.max_views - link.view_count,
            "note": note,
        }
    )


@login_required
@require_POST
@transaction.atomic
def invalidate_one_time_link(request, pk: int):
    """立即失效指定的一次性访问链接。"""

    if not _has_recent_reauth(request):
        return _reauth_json(request)

    link = get_object_or_404(
        creator_links(request.user).select_related("entry", "entry__team"),
        pk=pk,
    )
    if not link.is_active:
        return JsonResponse({"ok": True, "updated": 0})
    log_entry_audit(
        link.entry,
        request.user,
        TOTPEntryAudit.Action.ONE_TIME_LINK_REVOKED,
        old_value=link.entry.name,
        metadata={
            "space": "team" if link.entry.team_id else "personal",
            "one_time_link_id": link.id,
        },
    )
    link.invalidate()
    return JsonResponse({"ok": True})


@never_cache
@csrf_exempt
@require_POST
@sensitive_post_parameters("secret")
@sensitive_variables("raw_body", "data", "secret_raw", "secret", "code")
def external_totp(request):
    """按提交的密钥生成临时验证码。"""

    if not getattr(settings, "EXTERNAL_TOOL_ENABLED", False):
        return JsonResponse({"ok": False, "message": "该功能已关闭"}, status=404)

    if not _external_totp_rate_limit_allow(request):
        return JsonResponse(
            {"ok": False, "message": "请求过于频繁，请稍后再试"},
            status=429,
        )

    max_body_bytes = int(getattr(settings, "EXTERNAL_TOTP_MAX_BODY_BYTES", 4096) or 4096)
    raw_body = request.body or b""
    if max_body_bytes > 0 and len(raw_body) > max_body_bytes:
        return JsonResponse(
            {"ok": False, "message": "请求体过大，请精简后重试"},
            status=413,
        )

    if request.GET.get("secret"):
        return JsonResponse(
            {"ok": False, "message": "请在临时验证码页面输入密钥，不要将密钥放在网址中。"},
            status=400,
        )

    try:
        data = (
            json.loads(raw_body.decode("utf-8") or "{}")
            if (request.content_type or "").startswith("application/json")
            else request.POST
        )
    except (ValueError, RecursionError):
        return JsonResponse({"ok": False, "message": "请求格式无效"}, status=400)
    if not isinstance(data, dict) or not isinstance(data.get("secret", ""), str):
        return JsonResponse({"ok": False, "message": "请求格式无效"}, status=400)

    secret_raw = (data.get("secret") or "").strip()
    if not secret_raw:
        return JsonResponse({"ok": False, "message": "请输入密钥。"}, status=400)
    max_secret_length = int(getattr(settings, "EXTERNAL_TOTP_MAX_SECRET_LENGTH", 256) or 256)
    if max_secret_length > 0 and len(secret_raw) > max_secret_length:
        return JsonResponse({"ok": False, "message": "密钥长度超出限制"}, status=400)

    secret = normalize_google_secret(secret_raw)
    if not secret:
        return JsonResponse({"ok": False, "message": "密钥格式无效，请检查 Base32 密钥是否完整。"}, status=400)

    # 不悄悄改写用户指定的参数。保留此前可用的整数位数和秒数。
    digits = str(data.get("digits", 6)).strip()
    period = str(data.get("period", 30)).strip()
    if str(data.get("algorithm", "SHA1")).upper() != "SHA1":
        return JsonResponse({"ok": False, "message": "临时验证码仅支持 SHA1 算法。"}, status=400)
    if len(digits) != 1 or digits not in "45678":
        return JsonResponse({"ok": False, "message": "请选择 4 到 8 位验证码。"}, status=400)
    if not period.isdecimal() or len(period) > 3 or not 15 <= int(period) <= 120:
        return JsonResponse({"ok": False, "message": "有效期应为 15 到 120 秒的整数。"}, status=400)
    digits_int, period_int = int(digits), int(period)

    timestamp_ms = int(timezone.now().timestamp() * 1000)
    timestamp = timestamp_ms // 1000
    code, remaining = totp_code_base32(
        secret,
        digits=digits_int,
        period=period_int,
        timestamp=timestamp,
    )
    return JsonResponse(
        {
            "ok": True,
            "code": code,
            "remaining": remaining,
            "remaining_ms": remaining * 1000 - timestamp_ms % 1000,
            "period": period_int,
            "digits": digits_int,
            "timestamp": timestamp,
        },
        status=200,
    )


@never_cache
@require_safe
def external_totp_tool(request, legacy=False):
    """展示一个外部验证码生成工具页面。"""

    if not getattr(settings, "EXTERNAL_TOOL_ENABLED", False):
        raise Http404("Not found")

    digits = ["4", "5", "6", "7", "8"]
    periods = ["15", "20", "30", "45", "60", "90", "120"]
    options = {key: value for key, allowed in (("digits", digits), ("period", periods))
               if (value := request.GET.get(key, "").strip()) in allowed}
    # 旧链接仅转发有效的显示选项。显式开启旧版密钥预填时原地处理，不将密钥写入 Location。
    if legacy and not (settings.EXTERNAL_TOOL_ALLOW_SECRET_PREFILL and "secret" in request.GET):
        return redirect(reverse("totp:external_totp_tool", query=options), permanent=True)

    max_secret_length = int(getattr(settings, "EXTERNAL_TOTP_MAX_SECRET_LENGTH", 256) or 256)
    return render(
        request,
        "totp/external_tool.html",
        {
            "prefill_secret": (
                (request.GET.get("secret") or "").strip()[:max_secret_length]
                if getattr(settings, "EXTERNAL_TOOL_ALLOW_SECRET_PREFILL", False)
                else ""
            ),
            "prefill_digits": options.get("digits", "6"),
            "prefill_period": options.get("period", "30"),
            "digits_choices": digits,
            "period_choices": periods,
        },
    )


@never_cache
@require_http_methods(["GET", "POST"])
@sensitive_post_parameters("code")
@sensitive_variables("token", "secret", "code")
def one_time_view(request, token: str):
    """展示一次性访问链接的验证码。"""

    token = (token or "").strip()
    if not token:
        return _render_one_time_invalid(request, reason="not_found")

    # 发邮件时不占用查看计次事务。验证后重定向，GET 仍须复核权限和有效期。
    digest = hashlib.sha256(token.encode()).hexdigest()
    if request.method == "POST":
        link = OneTimeLink.objects.select_related("entry", "created_by").defer(
            "entry__secret_encrypted"
        ).filter(token_hash=digest).first()
        if not link:
            return _render_one_time_invalid(request, reason="not_found")
        if not link.is_active:
            return _render_one_time_invalid(request, reason=_resolve_link_inactive_reason(link))
        if not link.created_by.is_active or not link.entry.user_can_manage(link.created_by):
            return _render_one_time_invalid(request, reason="revoked")
        return check_recipient(request, link)
    try:
        with transaction.atomic():
            link = (
                OneTimeLink.objects.select_for_update()
                .select_related("entry", "created_by")
                .get(token_hash=digest)
            )
            if not link.is_active:
                return _render_one_time_invalid(
                    request,
                    reason=_resolve_link_inactive_reason(link),
                )
            # 链接签发后账号或团队权限可能变化，读取前按当前授权复核。
            if not link.created_by.is_active or not link.entry.user_can_manage(link.created_by):
                return _render_one_time_invalid(request, reason="revoked")
            gate = check_recipient(request, link)
            if gate is not None:
                return gate
            try:
                secret = decrypt_str(link.entry.secret_encrypted)
                timestamp_ms = int(timezone.now().timestamp() * 1000)
                code, remaining = totp_code_base32(secret, timestamp=timestamp_ms // 1000)
            except Exception as exc:
                _log_one_time_secret_failure_once(link.id, exc)
                return _render_one_time_invalid(request, reason="unavailable")
            try:
                link.mark_view(request)
            except ValueError:
                return _render_one_time_invalid(
                    request,
                    reason=_resolve_link_inactive_reason(link),
                )
    except OneTimeLink.DoesNotExist:
        return _render_one_time_invalid(request, reason="not_found")

    code_ms = remaining * 1000 - timestamp_ms % 1000
    link_ms = int(link.expires_at.timestamp() * 1000) - timestamp_ms
    return render(
        request,
        "totp/one_time_link.html",
        {
            "link": link,
            "entry": link.entry,
            "code": code,
            "remaining": (min(code_ms, link_ms) + 999) // 1000,
            "remaining_ms": min(code_ms, link_ms),
            "link_remaining_ms": link_ms,
            "owner": link.created_by,
            "remaining_views": max(0, link.max_views - link.view_count),
            "expires_at": link.expires_at,
        },
    )


def _render_one_time_invalid(request, reason: str, status: int | None = None):
    status_map = {
        "not_found": 404,
        "deleted": 410,
        "expired": 410,
        "used": 410,
        "revoked": 410,
        "unavailable": 503,
    }
    return render(
        request,
        "totp/one_time_link.html",
        {"reason": reason},
        status=status or status_map.get(reason, 404),
    )


def _resolve_link_inactive_reason(link: OneTimeLink) -> str:
    now = timezone.now()
    if link.entry.is_deleted:
        return "deleted"
    if link.is_revoked:
        return "revoked"
    if link.expires_at <= now:
        return "expired"
    if link.view_count >= link.max_views:
        return "used"
    return "revoked"


def _external_totp_rate_limit_allow(request) -> bool:
    """简单的 IP 级频率限制，限制单位时间内的访问次数。"""

    ip = client_ip(request)
    short_key = f"totp:external_totp:rl:short:{ip}"
    long_key = f"totp:external_totp:rl:long:{ip}"

    short_window = int(getattr(settings, "EXTERNAL_TOTP_RATE_WINDOW_SECONDS", 60))
    short_limit = int(getattr(settings, "EXTERNAL_TOTP_RATE_LIMIT", 10))
    long_window = int(getattr(settings, "EXTERNAL_TOTP_RATE_WINDOW_SECONDS_LONG", 600))
    long_limit = int(getattr(settings, "EXTERNAL_TOTP_RATE_LIMIT_LONG", 60))

    if not settings.REDIS_URL:
        return not auth_service.database_retry_after(
            (short_key, short_limit, short_window), (long_key, long_limit, long_window),
        )
    short_ok = auth_service.rate_limit_allow(short_key, limit=short_limit, window_seconds=short_window)
    long_ok = auth_service.rate_limit_allow(long_key, limit=long_limit, window_seconds=long_window)
    return short_ok and long_ok

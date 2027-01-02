import json
import re
from datetime import timedelta
from hashlib import blake2s
from importlib import import_module
from urllib.parse import quote, urlencode

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.cache import cache
from django.core.paginator import Paginator
from django.db import IntegrityError, transaction
from django.db.models import Count, F, Max, Prefetch, Q, prefetch_related_objects
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.cache import cache_control, never_cache
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from django.views.decorators.http import require_POST, require_safe

from accounts import auth_service
from accounts.models import AuthAudit
from project.mail import mail_available

from . import saved_views, team_policy
from .details import DETAIL_FIELDS, DetailError, clean_details
from .models import (
    Group,
    OneTimeLink,
    SavedView,
    Team,
    TeamAsset,
    TeamAudit,
    TeamInvitation,
    TeamMembership,
    TOTPEntry,
    TOTPEntryAudit,
    log_entry_audit,
    log_team_audit,
)
from .preferences import back_to_list, personal_order, with_preferences
from .querysets import (
    creator_links,
    entries_queryset_for_list,
    list_asset_choices,
    personal_page,
    team_page,
)
from .utils import (
    TOKEN_FIELDS,
    encrypt_str,
    normalize_google_secret,
    parse_otpauth,
    token_parameters,
)

EXPORT_REAUTH_MAX_AGE_SECONDS = 5 * 60
TEAM_ONE_TIME_LINK_ACTIVE_LIMIT = 50
TEAM_ONE_TIME_LINK_MAX_DURATION_MINUTES = 12 * 60

TEAM_MANAGER_ROLES = (
    TeamMembership.Role.OWNER,
    TeamMembership.Role.ADMIN,
)

PURGE_TRASH_THROTTLE_SECONDS = 60 * 60  # 每位用户至多每小时触发一次回收站清理
ENTRY_NAME_MAX_LENGTH = TOTPEntry._meta.get_field("name").max_length
GROUP_NAME_MAX_LENGTH = Group._meta.get_field("name").max_length
TEAM_NAME_MAX_LENGTH = Team._meta.get_field("name").max_length
TEAM_ASSET_NAME_MAX_LENGTH = TeamAsset._meta.get_field("name").max_length


def _purge_trash_throttled(user):
    """控制调用频率的回收站清理，避免高频页面引发重复删除查询。"""

    if not user or not getattr(user, "is_authenticated", False):
        return
    cache_key = f"totp:purge_trash:v1:{user.pk}"
    if not cache.add(cache_key, True, PURGE_TRASH_THROTTLE_SECONDS):
        return
    try:
        TOTPEntry.purge_expired_trash(user=user)
    except Exception:
        cache.delete(cache_key)
        raise


def _page_revision(*values):
    """只比较当前用户可见的页面数据，不包含密钥，也不作为授权凭据。"""
    return blake2s(repr(values).encode(), digest_size=16).hexdigest()


def _list_protocol(request, fragment, revision):
    """仅旧列表首次正常同步时附带升级组件，不改变行版本或权限判断。"""
    client = request.headers.get("X-List-Client")
    current = "3." + revision
    previous = request.headers.get("X-List-Revision", "")
    if not fragment or client == "3" or previous == current:
        return current, False
    # 搜索和翻页没有旧摘要，编辑中的同步没有行清单。等下次完整同步再交接。
    if (request.method == "GET" and request.headers.get("X-List-Viewer") == str(request.user.pk)
            and request.headers.get("X-List-Page") and "X-List-Rows" in request.headers
            and re.fullmatch(r"(?:[23]\.)?[0-9a-f]{32}", previous)):
        # 旧窗口暂缓更新期间如有数据变更，列表会重绘。新片段继续携带空闲检查。
        return current, True
    # 旧版片段尚未交接，保留原摘要格式，避免下次同步被误判为已交接。
    return ("2." + revision if client == "2" or previous.startswith("2.") else revision), False


def _membership_options(memberships, invitations):
    return _page_revision(
        [(m.team_id, m.role, m.team.name) for m in memberships],
        [(i.pk, i.role, i.team.name, i.inviter.username) for i in invitations],
    )


def _team_memberships_for_user(user):
    return list(
        TeamMembership.objects.filter(user=user, team__dissolved_at__isnull=True)
        .select_related("team").only("role", "team__name")
        .order_by("team__name", "team_id")
    )


def _has_recent_reauth(request) -> bool:
    ts = request.session.get("reauth_at")
    if not ts:
        return False
    try:
        value = int(ts)
    except (TypeError, ValueError):
        return False
    now_ts = int(timezone.now().timestamp())
    return 0 <= now_ts - value <= EXPORT_REAUTH_MAX_AGE_SECONDS


def _reauth_redirect(request, *, next_url: str | None = None, fallback: str | None = None):
    if fallback is None:
        fallback = reverse("totp:list")
    candidate = next_url
    if not candidate:
        if request.method == "GET":
            candidate = request.get_full_path()
        else:
            candidate = request.META.get("HTTP_REFERER") or fallback
    if not url_has_allowed_host_and_scheme(
        candidate,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        candidate = fallback
    return redirect(f"{reverse('accounts:reauth')}?next={quote(candidate)}")


def _reauth_json(request):
    next_url = request.META.get("HTTP_REFERER") or reverse("totp:list")
    if not url_has_allowed_host_and_scheme(
        next_url,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        next_url = reverse("totp:list")
    return JsonResponse(
        {
            "ok": False,
            "error": "reauth_required",
            "redirect": f"{reverse('accounts:reauth')}?next={quote(next_url)}",
        },
        status=403,
    )


def _get_team_membership(user, team_id, *, require_manage=False, for_update=False):
    try:
        team_id = int(team_id)
    except (ValueError, TypeError):
        raise Http404("Team not found")
    if not 0 < team_id < 2**63:
        raise Http404("Team not found")
    queryset = TeamMembership.objects.select_related("team").filter(
        team_id=team_id, user=user, team__dissolved_at__isnull=True
    )
    if for_update:
        queryset = queryset.select_for_update()
    else:
        queryset = queryset.select_related("team__security_policy")
    membership = queryset.first()
    if membership is None:
        raise Http404("Team not found")
    if require_manage and membership.role not in TEAM_MANAGER_ROLES:
        raise Http404("Team not found")
    return membership


def _resolve_import_target(user, space_value, *, for_update=False):
    """解析批量导入目标空间，返回 (normalized_space, membership, label)。"""

    space_raw = (space_value or "personal").strip()
    if space_raw.startswith("team:"):
        try:
            team_id = int(space_raw.split(":", 1)[1])
        except (ValueError, IndexError):
            raise ValueError("无效的团队空间")
        try:
            membership = _get_team_membership(
                user, team_id, require_manage=True, for_update=for_update
            )
        except Http404 as exc:
            raise ValueError("无法访问指定团队或缺少权限") from exc
        return (
            f"team:{membership.team_id}",
            membership,
            f"{membership.team.name} 团队",
        )
    if space_raw != "personal":
        raise ValueError("空间无效，请重新选择导入位置")
    return "personal", None, "个人空间"


def _get_entry_for_user(user, pk, *, include_deleted=False, require_manage=False):
    """获取当前用户可访问的条目，必要时校验管理权限。"""

    manager = TOTPEntry.all_objects if include_deleted else TOTPEntry.objects
    try:
        entry = manager.select_related("team", "user").get(pk=pk)
    except TOTPEntry.DoesNotExist as exc:
        raise Http404("Entry not found") from exc

    if not entry.user_can_view(user):
        raise Http404("Entry not found")
    if require_manage and not entry.user_can_manage(user):
        raise Http404("Entry not found")
    return entry


def _active_one_time_links_queryset(queryset, *, now=None):
    return queryset.filter(OneTimeLink.active_condition(now or timezone.now()))


@require_safe
@cache_control(no_cache=True)
def dashboard(request):
    if request.user.is_authenticated:
        return list_view(request)
    if request.session.get("login_ended"):
        return redirect("accounts:login")
    return render(request, "totp/dashboard.html", {"welcome": True})


@login_required
@never_cache
def list_view(request):
    """列出用户的所有 TOTP 条目。"""
    fragment = request.headers.get("X-Requested-With") == "entry-search"
    viewer = request.headers.get("X-List-Viewer")
    if fragment and viewer is not None and viewer != str(request.user.pk):
        return JsonResponse({"ok": False}, status=403)
    # 在展示列表前先顺带清理一下过期的回收站数据，保证统计准确。
    _purge_trash_throttled(request.user)

    memberships = _team_memberships_for_user(request.user)
    q = (request.GET.get("q") or "").strip()
    space = request.GET.get("space", "personal").strip()
    # 仅在重新打开首页时恢复空间。旧书签和操作返回地址继续按显式参数解析。
    if not fragment and not request.GET and request.path == reverse("dashboard"):
        startup = saved_views.launch(request)
        if startup:
            return startup
        last = request.session.get("totp_space")
        if last and last in {f"team:{m.team_id}" for m in memberships}:
            space = last
        elif last == "teams" and memberships:
            space = last
        elif last and last != "personal":
            messages.info(request, "上次使用的团队已不可访问，已返回个人空间。")
        if space != "personal":
            # 分页、表单及身份复验返回地址也要保留恢复的空间。
            request.GET = request.GET.copy()
            request.GET["space"] = space
    selected_team = None
    selected_membership = None

    if space.startswith("team:"):
        try:
            team_id = int(space.split(":", 1)[1])
        except (ValueError, IndexError):
            raise Http404("Team not found")
        selected_membership = next((m for m in memberships if m.team_id == team_id), None)
        if selected_membership is None:
            raise Http404("Team not found")
        selected_team = selected_membership.team
        space = f"team:{team_id}"
    elif space != "teams":
        space = "personal"
    can_manage = space == "personal" or bool(selected_membership and selected_membership.can_manage_entries)
    if request.headers.get("X-Requested-With") == "entry-activity":
        if not can_manage or request.headers.get("X-List-Viewer") != str(request.user.pk):
            raise Http404
        scope = {"entry__team": selected_team} if selected_team else {
            "entry__team__isnull": True, "entry__user": request.user,
        }
        recent_audits = (
            TOTPEntryAudit.objects.filter(entry__is_deleted=False, **scope)
            .select_related("entry", "actor")
            .only("action", "old_value", "new_value", "created_at", "entry__name", "actor__username")
            .order_by("-created_at")[:10]
        )
        return render(request, "totp/_activity.html", {"recent_audits": recent_audits})

    # 未加入团队时也可查看团队空状态，下次打开首页不应提示团队访问权丢失。
    remembered_space = space if memberships else "personal"
    if not fragment and request.session.get("totp_space") != remembered_space:
        request.session["totp_space"] = remembered_space
    writable = [m for m in memberships if m.can_manage_entries]
    category_id = "" if space == "teams" else request.GET.get("asset" if selected_team else "group", "").strip()
    if category_id and (not category_id.isdecimal() or len(category_id) > 19 or int(category_id) >= 2**63):
        raise Http404("分类不存在")
    if category_id:
        category_id = str(int(category_id))
    group_id = "" if selected_team else category_id
    asset_id = category_id if selected_team else ""
    try:
        smart = saved_views.smart_fields(request.GET)
    except ValueError as exc:
        raise Http404 from exc
    filters = dict(
        smart=smart,
        user=request.user,
        selected_team=selected_team,
        can_manage=can_manage,
        space=space,
        q=q,
        group_id=group_id,
        asset_id=asset_id,
    )
    entry_qs, groups = entries_queryset_for_list(**filters)
    available_team_assets = list_asset_choices(selected_team, request.user) if selected_team else []

    categories = available_team_assets if selected_team else groups
    missing_category = category_id not in ("", "0") and not any(
        str(item.pk) == category_id for item in categories
    )
    pending_link = None
    revoke_id = request.GET.get("revoke", "")
    if not fragment and revoke_id.isdecimal() and len(revoke_id) <= 19 and int(revoke_id) < 2**63 and _has_recent_reauth(request):
        pending_link = _active_one_time_links_queryset(
            creator_links(request.user)
        ).filter(pk=revoke_id).values("id", "entry__name").first()

    ordered, sort_mode, favorites = personal_order(request, entry_qs)
    number = request.GET.get("page")
    if space == "personal" and (q or favorites) and sort_mode == "new":
        # 搜索和收藏先对编号分页，再复查当前页。窗口排序不携带备注等详情。
        page_obj = team_page(ordered, number, per_page=10, load_details=lambda ids: ordered.filter(pk__in=ids))
    elif space == "personal":
        page_obj = personal_page(
            entry_qs, ordered, number, user=request.user, favorites=favorites, per_page=10,
            candidate_order=sort_mode if not q else None, grouped=bool(group_id),
        )
    elif q or asset_id or favorites:
        page_obj = team_page(ordered, number, per_page=10)
    else:
        def load_details(ids):
            details, _ = entries_queryset_for_list(**filters, ids=ids)
            return with_preferences(details, request.user, favorites)

        page_obj = team_page(ordered, number, per_page=10, load_details=load_details)
    paginator = page_obj.paginator
    if space == "personal" and writable:
        # 个人列表仅需共享目标 ID。直接读取当前页的关联表，不实例化团队和逐行的关联管理器。
        shared_ids = {entry.pk: [] for entry in page_obj}
        pairs = TOTPEntry.shared_teams.through.objects.filter(totpentry_id__in=shared_ids).values_list(
            "totpentry_id", "team_id",
        )
        for entry_id, team_id in pairs:
            shared_ids[entry_id].append(team_id)
    elif space == "teams":
        # 团队自有条目已经带有来源，仅共享的个人条目需要查询可见团队。
        prefetch_related_objects(
            [entry for entry in page_obj if entry.team_id is None],
            Prefetch("shared_teams", to_attr="visible_teams", queryset=Team.objects.filter(
                memberships__user=request.user, dissolved_at=None,
            ).only("name")),
        )
    invitations = TeamInvitation.pending(invitee=request.user).select_related("team", "inviter").only(
        "role", "created_at", "team__name", "inviter__username",
    )
    privacy = getattr(request.user, "privacy", None)
    policy = team_policy.for_team(selected_team) if selected_team and can_manage else None
    options = _page_revision(
        policy.updated_at if policy else None, request.user.username, request.user.has_usable_password(),
        sort_mode, (privacy.configured_at, privacy.mask_codes, privacy.idle_minutes) if privacy else None,
        _membership_options(memberships, invitations),
        [tuple(c) for c in available_team_assets] if selected_team else [(g.pk, g.name) for g in groups],
    )
    # 复用分页、筛选和共享预取结果。即使列表为空也检查权限和新增记录。
    known_rows = set(request.headers.get("X-List-Rows", "").split(",")) if fragment else set()
    rows = []
    for entry in page_obj:
        if space == "personal" and writable:
            share_ids = entry.shared_team_ids = sorted(shared_ids[entry.pk])
        else:
            share_ids = sorted(t.pk for t in getattr(entry, "visible_teams", ()))
        if space == "teams":
            # 关键词仅命中团队名时，进入单个团队后应清除。共享账号仅按名称匹配。
            # 初次渲染和复用旧行都返回相同的来源链接参数。
            keep_query = q.lower() not in entry.team.name.lower() if entry.team_id else q.lower() in entry.name.lower()
            entry.source_query = q if keep_query else ""
        source = entry.user.username if selected_team and not entry.team_id else None
        # 仅在本次授权查询命中后比较版本。共享范围、来源或权限改变时不复用旧行。
        entry.row_revision = _page_revision(
            request.user.pk, space, options, entry.pk, entry.name, entry.updated_at, entry.team_id,
            entry.is_favorite, entry.is_pinned, entry.personal_rank,
            entry.group_id if space == "personal" else entry.asset_id, source, share_ids,
        )
        entry.unchanged = entry.row_revision in known_rows
        rows.append(entry.row_revision)
    counts = {group.pk: group.entry_count for group in groups}
    revision = _page_revision(request.user.pk, space, q, smart, options, counts, paginator.count, page_obj.number, rows)
    revision, pwa_transition = _list_protocol(request, fragment, revision)
    if fragment and request.headers.get("X-List-Revision") == revision:
        return HttpResponse(status=204)

    pagination_key = f"{page_obj.number}/{paginator.num_pages}"
    return render(
        request,
        "totp/_results.html" if fragment else "totp/list.html",
        {
            "entries": page_obj,
            "list_query": request.GET.urlencode(),
            "smart": smart,
            "saved_views": [] if fragment else SavedView.objects.filter(user=request.user).only("name", "is_default"),
            "favorites": favorites, "sort_mode": sort_mode,
            "fragment": fragment,
            "pwa_transition": pwa_transition,
            "pagination_key": pagination_key,
            "keep_pagination": fragment and request.headers.get("X-List-Page") == pagination_key,
            "can_manage": can_manage,
            "pending_link": pending_link,
            "add_groups": Group.objects.filter(user=request.user).order_by("name") if selected_team else groups,
            "page_obj": page_obj,
            "page_range": paginator.get_elided_page_range(page_obj.number, on_each_side=1, on_ends=1),
            "q": q,
            "groups": groups,
            "group_id": group_id,
            "missing_category": missing_category,
            "asset_id": asset_id,
            "team_assets": available_team_assets,
            "team_memberships": memberships,
            "writable_teams": writable,
            "incoming_invitations": invitations,
            "list_revision": revision,
            "list_options": options,
            "share_mail_ready": can_manage and not fragment and mail_available(),
            "group_counts": json.dumps(counts),
            "selected_space": space,
            "team_space": f"team:{memberships[0].team_id}" if len(memberships) == 1 else "teams",
            "all_teams": space == "teams",
            "needs_reauth": not _has_recent_reauth(request),
            "selected_team": selected_team,
            "selected_membership": selected_membership,
            "link_policy": policy,
            "has_password": request.user.has_usable_password(),
        },
    )


def _team_active_link_panel_stats(*, team: Team):
    """聚合风险面板所需的分享链接统计，避免对同一 queryset 多次往返。"""

    stats = OneTimeLink.active.filter(entry__team=team).aggregate(
        active_share_links=Count("id"),
        last_id=Max("pk"),
        latest_link_created_at=Max("created_at"),
        latest_link_viewed_at=Max("last_viewed_at"),
        viewed_links=Count("id", filter=Q(last_viewed_at__isnull=False)),
    )
    return {
        "link_revision": _page_revision(team.pk, stats["active_share_links"], stats["last_id"]),
        "active_share_links": stats.get("active_share_links") or 0,
        "latest_link_created_at": stats.get("latest_link_created_at"),
        "latest_link_viewed_at": stats.get("latest_link_viewed_at"),
        "has_link_views": bool(stats.get("viewed_links")),
    }


def _cleanup_team_asset_user_roles(*, team: Team, user_id: int):
    """成员离队后同步移除其在团队资产上的负责人/关注人标记。"""

    TeamAsset.owners.through.objects.filter(teamasset__team=team, user_id=user_id).delete()
    TeamAsset.watchers.through.objects.filter(teamasset__team=team, user_id=user_id).delete()


def _team_audit_ui_meta(action: str):
    if action in (TeamAudit.Action.POLICY_CHANGED, TeamAudit.Action.REVIEWED):
        return {"group": "安全", "variant": "warning" if action == TeamAudit.Action.POLICY_CHANGED else "info", "icon": "bi-shield-check"}
    if action == TeamAudit.Action.ASSET_ACCESS:
        return {"group": "资产", "variant": "warning", "icon": "bi-shield-lock"}
    if action in {
        TeamAudit.Action.ASSET_CREATED, TeamAudit.Action.ASSET_UPDATED,
        TeamAudit.Action.ASSET_CHANGED, TeamAudit.Action.DETAILS_UPDATED,
    }:
        return {"group": "资产", "variant": "info", "icon": "bi-folder"}
    if action == TeamAudit.Action.ASSET_DELETED:
        return {"group": "资产", "variant": "warning", "icon": "bi-folder-minus"}
    if action == TeamAudit.Action.LINK_REVOKED:
        return {"group": "链接", "variant": "secondary", "icon": "bi-link-45deg"}
    if action in {
        TeamAudit.Action.LINK_CREATED,
        TeamAudit.Action.LINKS_REVOKED_ALL,
        TeamAudit.Action.LINKS_REVOKE_REMINDER_SENT,
    }:
        return {"group": "链接", "variant": "danger", "icon": "bi-link-45deg"}
    if action in {
        TeamAudit.Action.MEMBER_ROLE_CHANGED,
        TeamAudit.Action.MEMBER_REMOVED,
        TeamAudit.Action.MEMBER_LEFT,
    }:
        return {"group": "成员", "variant": "warning", "icon": "bi-people"}
    if action in {
        TeamAudit.Action.INVITE_SENT,
        TeamAudit.Action.INVITE_UPDATED,
        TeamAudit.Action.INVITE_CANCELLED,
        TeamAudit.Action.INVITE_ACCEPTED,
        TeamAudit.Action.INVITE_DECLINED,
    }:
        return {"group": "邀请", "variant": "info", "icon": "bi-envelope"}
    if action in {TeamAudit.Action.TRANSFERRED, TeamAudit.Action.DISSOLVED, TeamAudit.Action.ACCOUNT_SHARED}:
        return {"group": "团队", "variant": "warning", "icon": "bi-shield-lock"}
    if action in {TeamAudit.Action.TEAM_CREATED, TeamAudit.Action.TEAM_RENAMED, TeamAudit.Action.ACCOUNT_UNSHARED}:
        return {"group": "团队", "variant": "secondary", "icon": "bi-building"}
    return {"group": "其他", "variant": "secondary", "icon": "bi-info-circle"}


@login_required
@never_cache
@sensitive_post_parameters("secret")
@sensitive_variables()
def add_entry(request):
    """添加单个 TOTP 条目。"""
    inline = request.headers.get("X-Requested-With") == "fetch"

    def invalid(message, field):
        if inline:
            return JsonResponse({"ok": False, "message": message, "field": field}, status=400)
        messages.error(request, message)
        return redirect("totp:list")

    if request.method == "POST":
        name = (request.POST.get("name") or "").strip()
        group_id = request.POST.get("group_id") or ""
        team_id = (request.POST.get("team_id") or "").strip()
        asset_id = (request.POST.get("asset_id") or "").strip()
        secret = (request.POST.get("secret") or "").strip()
        # 旧表单仅传 team_id。新表单同时校验空间，避免漏选团队时保存到个人空间。
        target = request.POST.get("target_space")
        if target is not None and target != ("team" if team_id else "personal"):
            return invalid("请重新选择保存空间和团队。", "team_id")

        try:
            details = clean_details(request.POST)
        except DetailError as exc:
            return invalid(str(exc), exc.field)
        if not name:
            name = " ".join(filter(None, (details["service"], details["account"])))
        if secret.lower().startswith("otpauth://"):
            try:
                label, secret, options = parse_otpauth(secret)
            except ValueError:
                return invalid("设置链接无效。请核对算法、位数和周期，或使用基于时间的二维码。", "secret")
            name = name or label
        else:
            try:
                options = token_parameters(request.POST)
            except ValueError as exc:
                return invalid(str(exc), "period")
        secret = normalize_google_secret(secret)
        if not name or "\x00" in name:
            return invalid("请输入有效的名称。", "name")
        if not secret:
            return invalid("密钥无效，请核对 Base32 密钥或重新选择二维码。", "secret")
        if len(name) > ENTRY_NAME_MAX_LENGTH:
            return invalid("名称不能超过 64 个字符。", "name")

        team = None
        group = None
        asset = None
        if team_id:
            membership = _get_team_membership(
                request.user, team_id, require_manage=True
            )
            team = membership.team
        if group_id and team is None:
            try:
                group = Group.objects.get(pk=int(group_id), user=request.user)
            except (Group.DoesNotExist, ValueError, TypeError, OverflowError):
                return invalid("分组已不可用，请重新选择。", "group_id")

        if team is None:
            duplicate_qs = TOTPEntry.objects.filter(
                user=request.user, team__isnull=True, name=name
            )
        else:
            duplicate_qs = TOTPEntry.objects.filter(team=team, name=name)
        if duplicate_qs.exists():
            # 针对同一用户维持名称唯一，避免后续展示或分享时产生混淆
            return invalid("此空间已有同名密钥，请换一个名称。", "name")

        enc = encrypt_str(secret)
        try:
            with transaction.atomic():
                if team and not TeamMembership.objects.select_for_update().filter(
                    team=team, user=request.user, team__dissolved_at=None, role__in=TEAM_MANAGER_ROLES,
                ).exists():
                    return invalid("团队权限已变化，请重新选择空间。", "team_id")
                if team and asset_id:
                    try:
                        asset = TeamAsset.objects.select_for_update().get(pk=int(asset_id), team=team)
                    except (TeamAsset.DoesNotExist, ValueError, TypeError, OverflowError):
                        return invalid("资产已不可用，请重新选择。", "asset_id")
                    if "asset_version" in request.POST and request.POST["asset_version"] != asset.updated_at.isoformat():
                        return invalid("资产或访问范围已变更，请重新选择并核对。", "asset_id")
                entry = TOTPEntry.objects.create(
                    user=request.user,
                    team=team,
                    name=name,
                    group=group,
                    asset=asset,
                    secret_encrypted=enc,
                    **options,
                    **details,
                )
        except IntegrityError:
            return invalid("此空间已有同名密钥，请换一个名称。", "name")
        log_entry_audit(
            entry,
            request.user,
            TOTPEntryAudit.Action.CREATED,
            new_value=name,
            metadata={
                "space": "team" if entry.team_id else "personal",
                "group": group.name if group else "",
                "asset": asset.name if asset else "",
            },
        )
        destination = f"team:{entry.team_id}" if entry.team_id else "personal"
        if inline and request.headers.get("X-List-Space") == destination:
            return JsonResponse({"ok": True, "refresh": True, "message": "密钥已添加"})
        messages.success(request, "密钥已添加")
        if inline:
            url = reverse("totp:list")
            if entry.team_id:
                url += f"?space=team:{entry.team_id}"
            return JsonResponse({"ok": True, "redirect": url})
        if entry.team_id:
            return redirect(f"{reverse('totp:list')}?space=team:{entry.team_id}")
        return redirect("totp:list")
    return redirect("totp:list")


@login_required
def add_group(request):
    """添加一个新的分组。"""
    if request.method == "POST":
        name = (request.POST.get("name") or "").strip()
        if not name:
            messages.error(request, "分组名称必填")
            return back_to_list(request, keep_position=True)
        if len(name) > GROUP_NAME_MAX_LENGTH:
            messages.error(request, "分组名称过长")
            return back_to_list(request, keep_position=True)
        if Group.objects.filter(user=request.user, name=name).exists():
            messages.error(request, "分组名称已存在")
            return back_to_list(request, keep_position=True)
        try:
            with transaction.atomic():
                Group.objects.create(user=request.user, name=name)
        except IntegrityError:
            messages.error(request, "分组名称已存在")
            return back_to_list(request, keep_position=True)
        messages.success(request, "分组已添加")
    return back_to_list(request, keep_position=True)


@login_required
@require_POST
def rename_group(request, pk: int):
    """更新分组名称。"""

    group = get_object_or_404(Group, pk=pk, user=request.user)
    new_name = (request.POST.get("name") or "").strip()
    if not new_name:
        return JsonResponse(
            {
                "ok": False,
                "error": "empty_name",
                "message": "分组名称不能为空",
            },
            status=400,
        )
    if len(new_name) > GROUP_NAME_MAX_LENGTH:
        return JsonResponse(
            {
                "ok": False,
                "error": "name_too_long",
                "message": "分组名称过长",
            },
            status=400,
        )

    exists = (
        Group.objects.filter(user=request.user, name=new_name)
        .exclude(pk=group.pk)
        .exists()
    )
    if exists:
        return JsonResponse(
            {
                "ok": False,
                "error": "duplicate_name",
                "message": "分组名称已存在",
            },
            status=400,
        )

    group.name = new_name
    try:
        with transaction.atomic():
            group.save(update_fields=["name", "updated_at"])
    except IntegrityError:
        return JsonResponse(
            {
                "ok": False,
                "error": "duplicate_name",
                "message": "分组名称已存在",
            },
            status=400,
        )

    return JsonResponse({"ok": True, "id": group.pk, "name": group.name})


@login_required
@require_POST
def delete_group(request, pk: int):
    """删除指定分组并将关联条目标记为未分组。"""

    group = get_object_or_404(Group, pk=pk, user=request.user)
    entry_count = (
        TOTPEntry.objects.filter(user=request.user, group=group, is_deleted=False)
        .count()
    )
    group.delete()

    return JsonResponse({
        "ok": True,
        "id": pk,
        "released_entries": entry_count,
    })


def _revoke_trashed_links(entry_ids, now):
    # 恢复旧数据时也执行，避免历史分享链接随条目恢复而重新生效。
    return OneTimeLink.objects.filter(
        entry_id__in=entry_ids,
        revoked_at__isnull=True,
        expires_at__gt=now,
        view_count__lt=F("max_views"),
    ).update(revoked_at=now, updated_at=now)


@sensitive_variables("password")
def _verify_deletion(request, target):
    # 每次删除单独验证，不读取或续期通用的五分钟免验证状态。
    def error(message, status=403):
        return JsonResponse({"ok": False, "message": message}, status=status)

    if not request.user.has_usable_password():
        if not auth_service.google_client_id() or not auth_service.consume_action_token(
            request, target, "ticket", request.POST.get("delete_ticket")
        ):
            return error("请重新使用当前 Google 账号验证。")
        return None
    password = request.POST.get("password")
    if not password:
        return error("请输入当前账号密码。")
    key = auth_service.reauth_rate_limit_key(request)
    if not auth_service.rate_limit_allow(
        key, limit=auth_service.REAUTH_RATE_LIMIT, window_seconds=auth_service.REAUTH_RATE_WINDOW_SECONDS,
    ):
        status = AuthAudit.Status.RATE_LIMITED
    elif request.user.check_password(password):
        auth_service.reset_rate_limit(key)
        status = AuthAudit.Status.SUCCESS
    else:
        status = AuthAudit.Status.FAILED
    auth_service.audit_auth_event(
        AuthAudit.Action.REAUTH, request, user=request.user, method=AuthAudit.Method.PASSWORD,
        identifier=request.user.username, status=status, metadata={"purpose": "delete"},
    )
    if status == AuthAudit.Status.RATE_LIMITED:
        return error("验证次数过多，请 5 分钟后再试。", 429)
    if status != AuthAudit.Status.SUCCESS:
        return error("密码错误，请重新输入。")
    return None


def _delete_result(request, url, *, conflict=""):
    if conflict:
        messages.warning(request, conflict)
    if request.headers.get("X-Requested-With") == "fetch":
        if conflict:
            return JsonResponse({"ok": False, "message": conflict, "redirect": url}, status=409)
        return JsonResponse({"ok": True, "redirect": url})
    return redirect(url)


@login_required
@require_POST
@never_cache
@sensitive_post_parameters()
def delete_entry(request, pk: int):
    entry = _get_entry_for_user(request.user, pk, include_deleted=True, require_manage=True)
    error = _verify_deletion(request, f"trash-{pk}")
    if error:
        return error
    return _move_to_trash(request, pk, request.POST.get("version", entry.updated_at.isoformat()))


@transaction.atomic
def _move_to_trash(request, pk, version):
    """删除指定的 TOTP 条目。"""
    # 另一台设备可能在确认身份期间删除又恢复了同名记录。
    e = get_object_or_404(TOTPEntry.all_objects.select_for_update().defer("secret_encrypted"), pk=pk)
    if not e.user_can_manage(request.user):
        raise Http404("Entry not found")
    filters = request.GET.copy()
    for key in list(filters):
        if key not in {"q", "page", "group", "asset", "sort", "favorites", *saved_views.SMART_FIELDS}:
            del filters[key]
    if e.team_id:
        filters["space"] = f"team:{e.team_id}"
    elif request.GET.get("space") == "personal":
        filters["space"] = "personal"
    return_url = reverse("totp:list")
    if filters:
        return_url += f"?{filters.urlencode(safe=':')}"
    if e.is_deleted:
        return _delete_result(request, return_url, conflict="密钥已移入回收站，无需重复删除。")
    if request.POST.get("previous", e.name) != e.name or version != e.updated_at.isoformat():
        return _delete_result(request, return_url, conflict="密钥已发生变化，本次未删除。请核对最新列表。")
    e.is_deleted = True
    e.deleted_at = timezone.now()
    revoked = _revoke_trashed_links([e.pk], e.deleted_at)
    if not e.team_id:
        for team in e.shared_teams.all():
            log_team_audit(team, request.user, TeamAudit.Action.ACCOUNT_UNSHARED,
                           old_value=e.name, metadata={"entry_id": e.id, "reason": "trash"})
        e.shared_teams.clear()
    e.save(update_fields=["is_deleted", "deleted_at", "updated_at"])
    log_entry_audit(
        e,
        request.user,
        TOTPEntryAudit.Action.TRASHED,
        old_value=e.name,
        metadata={
            "space": "team" if e.team_id else "personal",
            "revoked_links": revoked,
        },
    )
    if request.headers.get("X-List-Space") == (f"team:{e.team_id}" if e.team_id else "personal"):
        return JsonResponse({"ok": True, "refresh": True, "message": "已移入回收站，可在 30 天内恢复"})
    messages.success(request, "已移入回收站，可在 30 天内恢复")
    return _delete_result(request, return_url)


def _record_space(params):
    # 旧链接可能只提供 team 参数，明确选择个人空间时忽略残留团队筛选。
    team = params.get("team", "").strip()
    space = params.get("space", "").strip()
    if space == "personal" or (not team and space not in ("team", "teams")):
        return "personal", ""
    if team and (not team.isdecimal() or len(team) > 19 or not 0 < int(team) < 2**63):
        raise Http404("团队不存在")
    return "team", str(int(team)) if team else ""


def _trash_filters(params):
    """列表、复验返回和批量操作使用相同的筛选条件。"""
    filters = {}
    q = params.get("q", "").strip()[:80]
    if q:
        filters["q"] = q
    if params.get("expiring") == "1":
        filters["expiring"] = "1"
    return filters


def _trash_entries(user, space, team_id, filters):
    managed = TeamMembership.objects.filter(
        user=user, role__in=TEAM_MANAGER_ROLES, team__dissolved_at__isnull=True,
    ).values("team_id")
    entries = TOTPEntry.all_objects.filter(is_deleted=True)
    if space == "personal":
        entries = entries.filter(user=user, team__isnull=True)
    else:
        entries = entries.filter(team_id__in=managed)
        if team_id:
            entries = entries.filter(team_id=team_id)
    cutoff = timezone.now() - TOTPEntry.TRASH_RETENTION
    entries = entries.exclude(deleted_at__lt=cutoff)
    if "expiring" in filters:
        entries = entries.filter(deleted_at__lte=cutoff + timedelta(days=7))
    if q := filters.get("q"):
        match = Q(name__icontains=q)
        # 只检索列表上可见的名称。使用子查询，提交时无需锁定可为空的关联表。
        if space == "team":
            match |= Q(team_id__in=Team.objects.filter(name__icontains=q))
            match |= Q(asset_id__in=TeamAsset.objects.filter(name__icontains=q))
        else:
            match |= Q(group_id__in=Group.objects.filter(name__icontains=q))
        entries = entries.filter(match)
    return entries.order_by("-deleted_at", "-pk")


def _trash_version(entry, asset):
    # 恢复后沿用资产当前的访问范围。删除批次或授权发生变化时需要重新核对。
    fields = (entry.pk, entry.deleted_at, entry.name, entry.team_id, entry.asset_id, entry.group_id)
    return _page_revision(*fields, asset.access, asset.updated_at) if asset else _page_revision(*fields)


@login_required
@never_cache
def trash_view(request):
    """展示回收站，后台同步只返回当前页版本。"""
    syncing = request.headers.get("X-Requested-With") == "trash-sync"
    if not syncing:
        TOTPEntry.purge_expired_trash(user=request.user)

    space, team_id = _record_space(request.GET)
    filters = _trash_filters(request.GET)
    teams = [m for m in _team_memberships_for_user(request.user) if m.can_manage_entries] if space == "team" else []
    entry_qs = _trash_entries(request.user, space, team_id, filters).select_related("group", "team", "asset").only(
        "name", "service", "is_deleted", "deleted_at", "group__name", "team__name",
        "asset__name", "asset__access", "asset__updated_at",
    )
    paginator = Paginator(entry_qs, 15)
    page_number = request.GET.get("page")
    page_obj = paginator.get_page(page_number)
    rows = []
    for entry in page_obj:
        entry.trash_version = _trash_version(entry, entry.asset)
        entry.days_left = entry.recycle_remaining_days
        entry.expires_at = entry.deleted_at + TOTPEntry.TRASH_RETENTION if entry.deleted_at else None
        rows.append((
            entry.trash_version, entry.days_left, entry.service,
            entry.team and entry.team.name, entry.asset and entry.asset.name, entry.group and entry.group.name,
        ))
    access = _page_revision(request.user.pk, request.user.has_usable_password(), space, team_id, [(m.team_id, m.team.name) for m in teams])
    revision = _page_revision(access, page_obj.number, paginator.count, rows)
    if syncing:
        headers = {"X-Trash-Revision": revision, "X-Trash-Access": access}
        if request.headers.get("X-Trash-Revision", revision) != revision:
            # 只返回当前页可见的版本摘要，供弹窗判断所选记录是否仍有效。
            headers["X-Trash-Versions"] = ",".join(e.trash_version for e in page_obj)
        return HttpResponse(status=204, headers=headers)

    selected = []
    # 不同空间、分页或筛选下的标签页不能提前取走待核对的恢复选择。
    pending = request.session.get("trash_reviews", {})
    scope = _page_revision(space, team_id, page_obj.number, filters)
    if scope in pending and _has_recent_reauth(request):
        selection = pending.pop(scope)
        request.session["trash_reviews"] = pending
        selected = [
            e.pk for e in page_obj if str(e.pk) in selection
            and selection[str(e.pk)] in (None, e.trash_version)
        ]
        if len(selected) != len(selection):
            selected = []
            messages.warning(request, "所选密钥或权限已变化，请重新选择要恢复的密钥。")
    return render(
        request,
        "totp/trash.html",
        {
            "entries": page_obj,
            "page_obj": page_obj,
            "page_range": paginator.get_elided_page_range(page_obj.number, on_each_side=1, on_ends=1),
            "selected": selected,
            "filters": filters,
            "retention_days": TOTPEntry.TRASH_RETENTION.days,
            "trash_access": access,
            "revision": revision,
            "space": space,
            "team_id": team_id,
            "team_memberships": teams,
            "missing_team": team_id and not any(str(m.team_id) == team_id for m in teams),
        },
    )


@login_required
@require_POST
@never_cache
@sensitive_post_parameters()
def trash_bulk_action(request):
    action = request.POST.get("action", "").strip()
    ids = request.POST.getlist("selected")
    if (action not in {"restore", "delete"} or not 1 <= len(ids) <= 15 or len(set(ids)) != len(ids)
            or any(not pk.isascii() or not pk.isdecimal() or len(pk) > 19 or pk.startswith("0")
                   or int(pk) >= 2**63 for pk in ids)):
        return JsonResponse({"ok": False, "message": "请重新选择当前页的密钥。"}, status=400)
    if action == "delete":
        error = _verify_deletion(request, "purge-" + ",".join(ids))
        if error:
            return error
    return _apply_trash_action(request, action, [int(pk) for pk in ids])


@transaction.atomic
def _apply_trash_action(request, action, selected_ids):
    """针对回收站条目执行批量操作。"""

    page = request.POST.get("page", "")
    space, team_id = _record_space(request.POST)
    filters = _trash_filters(request.POST)
    params = {"space": "team"} if space == "team" else {}
    if team_id:
        params["team"] = team_id
    params.update(filters)
    if page.isdecimal() and len(page) <= 9 and int(page) > 1:
        params["page"] = int(page)
    trash_url = reverse("totp:trash") + ("?" + urlencode(params) if params else "")

    selected = _trash_entries(request.user, space, team_id, filters).filter(pk__in=selected_ids)
    # 与资产编辑、移动密钥保持相同的加锁顺序，整批使用同一份资产快照。
    assets = {}
    if space == "team":
        assets = {
            a.pk: a for a in TeamAsset.objects.select_for_update().filter(
                pk__in=selected.order_by().values("asset_id")
            ).only("access", "updated_at").order_by("pk")
        }
    entries = list(selected.select_for_update().only("pk", "team_id", "name", "deleted_at", "asset_id", "group_id"))
    versions = {str(e.pk): _trash_version(e, assets.get(e.asset_id)) for e in entries}
    if len(entries) != len(selected_ids) or any(
        (entry.asset_id and entry.asset_id not in assets)
        or request.POST.get(f"version_{entry.pk}") not in (None, versions[str(entry.pk)])
        for entry in entries
    ):
        return _delete_result(request, trash_url, conflict="所选密钥或权限已变化，本次未操作。请重新选择。")

    if action == "restore":
        if not _has_recent_reauth(request):
            pending = request.session.get("trash_reviews", {})
            scope = _page_revision(space, team_id, params.get("page", 1), filters)
            pending.pop(scope, None)
            pending[scope] = versions
            request.session["trash_reviews"] = dict(list(pending.items())[-4:])
            messages.info(request, "请先确认身份，返回后核对勾选的密钥再恢复。")
            return _reauth_redirect(request, next_url=trash_url)
        conflicts = []
        now = timezone.now()
        personal_names = {e.name for e in entries if not e.team_id}
        team_names: set[str] = {e.name for e in entries if e.team_id}
        team_ids: set[int] = {e.team_id for e in entries if e.team_id}

        personal_conflicts: set[str] = set()
        if personal_names:
            personal_conflicts = set(
                TOTPEntry.objects.filter(
                    user=request.user,
                    team__isnull=True,
                    is_deleted=False,
                    name__in=personal_names,
                ).values_list("name", flat=True)
            )

        team_conflicts: set[tuple[int, str]] = set()
        if team_ids and team_names:
            team_conflicts = set(
                TOTPEntry.objects.filter(
                    team_id__in=team_ids,
                    is_deleted=False,
                    name__in=team_names,
                ).values_list("team_id", "name")
            )

        ids_to_restore: list[int] = []
        audit_rows = []
        for entry in entries:
            if entry.team_id:
                duplicate_exists = (entry.team_id, entry.name) in team_conflicts
            else:
                duplicate_exists = entry.name in personal_conflicts
            if duplicate_exists:
                conflicts.append(entry.name)
                continue
            if entry.team_id:
                team_conflicts.add((entry.team_id, entry.name))
            else:
                personal_conflicts.add(entry.name)
            ids_to_restore.append(entry.pk)
            audit_rows.append(
                TOTPEntryAudit(
                    entry_id=entry.pk,
                    actor=request.user,
                    action=TOTPEntryAudit.Action.RESTORED,
                    new_value=entry.name,
                    metadata={
                        "space": "team" if entry.team_id else "personal",
                        "bulk": True,
                    },
                )
            )

        restored = 0
        if ids_to_restore:
            with transaction.atomic():
                _revoke_trashed_links(ids_to_restore, now)
                restored = (
                    TOTPEntry.all_objects.filter(pk__in=ids_to_restore, is_deleted=True)
                    .update(is_deleted=False, deleted_at=None, updated_at=now)
                )
                if audit_rows:
                    TOTPEntryAudit.objects.bulk_create(audit_rows)

        if restored:
            messages.success(request, f"已恢复 {restored} 条密钥")
        if conflicts:
            displayed = ", ".join(conflicts[:5])
            suffix = "" if len(conflicts) <= 5 else " 等"
            messages.warning(
                request,
                f"{len(conflicts)} 条因名称冲突未恢复：{displayed}{suffix}",
            )
        return _delete_result(request, trash_url)

    if action == "delete":
        ids = [entry.pk for entry in entries]
        count = len(ids)
        audit_rows = [
            TOTPEntryAudit(
                entry_id=entry.pk,
                actor=request.user,
                action=TOTPEntryAudit.Action.DELETED,
                old_value=entry.name,
                metadata={
                    "space": "team" if entry.team_id else "personal",
                    "bulk": True,
                },
            )
            for entry in entries
        ]
        with transaction.atomic():
            if audit_rows:
                TOTPEntryAudit.objects.bulk_create(audit_rows)
            TOTPEntry.all_objects.filter(pk__in=ids, is_deleted=True).delete()
        messages.success(request, f"已永久删除 {count} 条密钥")
        return _delete_result(request, trash_url)


@login_required
@require_POST
@transaction.atomic
def restore_entry(request, pk: int):
    """从回收站恢复指定的 TOTP 条目。"""

    if not _has_recent_reauth(request):
        messages.info(request, "请先确认身份，再恢复密钥。")
        return _reauth_redirect(request)

    entry = _get_entry_for_user(
        request.user, pk, include_deleted=True, require_manage=True
    )
    if not entry.is_deleted:
        messages.info(request, "该条目已在列表中")
        if entry.team_id:
            return redirect(f"{reverse('totp:list')}?space=team:{entry.team_id}")
        return redirect("totp:list")

    if entry.deleted_at and entry.deleted_at < timezone.now() - TOTPEntry.TRASH_RETENTION:
        messages.info(request, "已超过 30 天保留期，无法恢复。")
        return redirect("totp:trash")

    # 如果已有同名有效密钥，恢复会因唯一性约束失败，这里提前做校验并给出提示。
    if entry.is_team_entry:
        duplicate_exists = TOTPEntry.objects.filter(
            team=entry.team, name=entry.name, is_deleted=False
        ).exclude(pk=entry.pk).exists()
    else:
        duplicate_exists = TOTPEntry.objects.filter(
            user=request.user,
            team__isnull=True,
            name=entry.name,
            is_deleted=False,
        ).exclude(pk=entry.pk).exists()
    if duplicate_exists:
        messages.error(request, "已存在同名密钥，无法恢复，请先修改现有密钥的名称")
        return redirect("totp:trash")

    _revoke_trashed_links([entry.pk], timezone.now())
    entry.is_deleted = False
    entry.deleted_at = None
    entry.save(update_fields=["is_deleted", "deleted_at", "updated_at"])
    log_entry_audit(
        entry,
        request.user,
        TOTPEntryAudit.Action.RESTORED,
        new_value=entry.name,
        metadata={
            "space": "team" if entry.team_id else "personal",
        },
    )
    messages.success(request, "密钥已成功恢复")
    if entry.team_id:
        return redirect(f"{reverse('totp:list')}?space=team:{entry.team_id}")
    return redirect("totp:list")


def _edit_conflict():
    return JsonResponse({"ok": False, "message": "账号已在其他页面变更，请刷新后再编辑。"}, status=409)


def _save_entry_change(request, entry, field, value, **details):
    """兼容旧客户端。按原值更新单个字段，避免覆盖其他设备的改动。"""
    current = getattr(entry, field)
    if request.POST.get("previous", str(current or "")) != str(current or ""):
        return False
    previous_version = entry.updated_at
    if request.POST.get("version", previous_version.isoformat()) != previous_version.isoformat():
        return False
    if current == value and all(getattr(entry, key) == val for key, val in details.items()):
        return True
    entry.updated_at = timezone.now()
    return TOTPEntry.objects.filter(pk=entry.pk, updated_at=previous_version, **{field: current}).update(
        **{field: value}, **details, updated_at=entry.updated_at,
    )


@login_required
@transaction.atomic
def update_entry_group(request, pk: int):
    """更新指定条目的分组。"""

    if request.method != "POST":
        return JsonResponse({"error": "method_not_allowed"}, status=405)

    entry = _get_entry_for_user(request.user, pk, require_manage=True)
    if entry.is_team_entry:
        return JsonResponse(
            {"error": "team_entry_not_supported", "message": "团队条目不支持个人分组"},
            status=400,
        )
    group_id = (request.POST.get("group_id") or "").strip()
    group = None
    if group_id:
        try:
            group = Group.objects.get(pk=int(group_id), user=request.user)
        except (Group.DoesNotExist, ValueError, TypeError, OverflowError):
            return JsonResponse({"error": "invalid_group"}, status=400)

    old_group = entry.group.name if entry.group else ""
    if not _save_entry_change(request, entry, "group_id", group.pk if group else None):
        return _edit_conflict()
    if entry.group_id != (group.pk if group else None):
        log_entry_audit(
            entry,
            request.user,
            TOTPEntryAudit.Action.GROUP_CHANGED,
            old_value=old_group,
            new_value=group.name if group else "",
            metadata={"space": "personal"},
        )

    return JsonResponse(
        {
            "success": True,
            "group_name": group.name if group else "未分组",
            "version": entry.updated_at.isoformat(),
        }
    )


@login_required
@transaction.atomic
def update_entry_asset(request, pk: int):
    if request.method != "POST":
        return JsonResponse({"error": "method_not_allowed"}, status=405)

    entry = _get_entry_for_user(request.user, pk, require_manage=True)
    if not entry.is_team_entry:
        return JsonResponse(
            {"error": "personal_entry_not_supported", "message": "个人条目不支持资产归属"},
            status=400,
        )
    if challenge := team_policy.verify_change(request, entry.team, ajax=True):
        return challenge
    asset_id = (request.POST.get("asset_id") or "").strip()
    asset = None
    if asset_id:
        try:
            asset = TeamAsset.objects.get(pk=int(asset_id), team=entry.team)
        except (TeamAsset.DoesNotExist, ValueError, TypeError, OverflowError):
            return JsonResponse({"error": "invalid_asset"}, status=400)

    for item in (entry.asset, asset):
        if item and request.POST.get(f"asset_version_{item.pk}", item.updated_at.isoformat()) != item.updated_at.isoformat():
            return _edit_conflict()
    old_asset = entry.asset.name if entry.asset else ""
    if not _save_entry_change(request, entry, "asset_id", asset.pk if asset else None):
        return _edit_conflict()
    if entry.asset_id != (asset.pk if asset else None):
        revoked = 0
        if any(a and a.access != TeamAsset.Access.ALL for a in (entry.asset, asset)):
            revoked = OneTimeLink.active.filter(entry=entry).update(revoked_at=timezone.now())
        log_entry_audit(
            entry,
            request.user,
            TOTPEntryAudit.Action.ASSET_CHANGED,
            old_value=old_asset,
            new_value=asset.name if asset else "",
            metadata={"space": "team", "team_id": entry.team_id, "revoked_links": revoked},
        )
    return JsonResponse(
        {
            "success": True,
            "asset_name": asset.name if asset else "未归属",
            "version": entry.updated_at.isoformat(),
        }
    )


@login_required
@require_POST
@transaction.atomic
def rename_entry(request, pk: int):
    """修改指定 TOTP 条目的名称。"""

    entry = _get_entry_for_user(request.user, pk, require_manage=True)
    if entry.is_deleted:
        return JsonResponse(
            {"ok": False, "error": "deleted", "message": "条目已被删除"},
            status=400,
        )
    new_name = (request.POST.get("name") or "").strip()
    if not new_name:
        return JsonResponse(
            {
                "ok": False,
                "error": "empty_name",
                "message": "名称不能为空",
            },
            status=400,
        )
    try:
        details = clean_details({k: request.POST.get(k, getattr(entry, k)) for k in DETAIL_FIELDS})
    except DetailError as exc:
        return JsonResponse({"ok": False, "message": str(exc), "field": exc.field}, status=400)
    if any(key in request.POST for key in TOKEN_FIELDS):
        try:
            details.update(token_parameters({k: request.POST.get(k, getattr(entry, k)) for k in TOKEN_FIELDS}))
        except ValueError as exc:
            return JsonResponse({"ok": False, "message": str(exc), "field": "period"}, status=400)
    if len(new_name) > ENTRY_NAME_MAX_LENGTH or "\x00" in new_name:
        return JsonResponse(
            {
                "ok": False,
                "error": "name_too_long",
                "message": "名称过长",
            },
            status=400,
        )

    if entry.is_team_entry:
        exists = (
            TOTPEntry.objects.filter(
                team=entry.team,
                name=new_name,
                is_deleted=False,
            )
            .exclude(pk=entry.pk)
            .exists()
        )
    else:
        exists = (
            TOTPEntry.objects.filter(
                user=request.user,
                team__isnull=True,
                name=new_name,
                is_deleted=False,
            )
            .exclude(pk=entry.pk)
            .exists()
        )
    if exists:
        return JsonResponse(
            {
                "ok": False,
                "error": "duplicate_name",
                "message": "名称已存在，请使用其他名称",
            },
            status=400,
        )

    old_name = entry.name
    changed_fields = [key for key, value in details.items() if value != getattr(entry, key)]
    try:
        with transaction.atomic():
            if not _save_entry_change(request, entry, "name", new_name, **details):
                return _edit_conflict()
            if old_name != new_name or changed_fields:
                renamed = old_name != new_name
                log_entry_audit(
                    entry, request.user,
                    TOTPEntryAudit.Action.RENAMED if renamed else TOTPEntryAudit.Action.DETAILS_UPDATED,
                    old_value=old_name if renamed else "", new_value=new_name if renamed else "",
                    metadata={"space": "team" if entry.team_id else "personal", "fields": changed_fields},
                )
    except IntegrityError:
        return JsonResponse(
            {
                "ok": False,
                "error": "duplicate_name",
                "message": "名称已存在，请使用其他名称",
            },
            status=400,
        )
    return JsonResponse({"ok": True, "name": new_name, "details": details, "version": entry.updated_at.isoformat()})

_views_assets = import_module(".views_assets", __package__)
team_asset_assign_entries = _views_assets.team_asset_assign_entries
team_asset_create = _views_assets.team_asset_create
team_asset_delete = _views_assets.team_asset_delete
team_asset_detail = _views_assets.team_asset_detail
team_asset_edit = _views_assets.team_asset_edit
team_asset_entry_edit = _views_assets.team_asset_entry_edit
team_asset_options = _views_assets.team_asset_options
team_asset_remove_entries = _views_assets.team_asset_remove_entries
team_assets = _views_assets.team_assets

_views_import_export = import_module(".views_import_export", __package__)
batch_import_apply = _views_import_export.batch_import_apply
batch_import_preview = _views_import_export.batch_import_preview
export_download = _views_import_export.export_download
export_encrypted_package = _views_import_export.export_encrypted_package
export_entries = _views_import_export.export_entries
export_offline_package = _views_import_export.export_offline_package

_views_sharing = import_module(".views_sharing", __package__)
batch_invalidate_one_time_links = _views_sharing.batch_invalidate_one_time_links
batch_invalidate_one_time_links_team = _views_sharing.batch_invalidate_one_time_links_team
batch_remind_one_time_links_team = _views_sharing.batch_remind_one_time_links_team
create_one_time_link = _views_sharing.create_one_time_link
external_totp = _views_sharing.external_totp
external_totp_tool = _views_sharing.external_totp_tool
invalidate_one_time_link = _views_sharing.invalidate_one_time_link
one_time_link_audit = _views_sharing.one_time_link_audit
one_time_link_audit_export = _views_sharing.one_time_link_audit_export
one_time_link_team_audit = _views_sharing.one_time_link_team_audit
one_time_link_team_audit_export = _views_sharing.one_time_link_team_audit_export
one_time_view = _views_sharing.one_time_view

_views_team = import_module(".views_team", __package__)
team_actions_panel = _views_team.team_actions_panel
team_add_member = _views_team.team_add_member
team_audit = _views_team.team_audit
team_audit_export = _views_team.team_audit_export
team_create = _views_team.team_create
team_ownership = _views_team.team_ownership
team_share = _views_team.team_share
team_home = _views_team.team_home
team_invitation_accept = _views_team.team_invitation_accept
team_invitation_cancel = _views_team.team_invitation_cancel
team_invitation_decline = _views_team.team_invitation_decline
team_remove_member = _views_team.team_remove_member
team_rename = _views_team.team_rename
team_revoke_all_share_links = _views_team.team_revoke_all_share_links
team_update_member_role = _views_team.team_update_member_role
teams_overview = _views_team.teams_overview

del _views_assets
del _views_import_export
del _views_sharing
del _views_team

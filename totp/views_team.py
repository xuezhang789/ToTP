import csv
import json
from datetime import timedelta
from urllib.parse import quote, urlencode

from django.contrib import messages
from django.contrib.auth import get_user_model
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.db import IntegrityError, transaction
from django.db.models import Case, Count, Max, Q, When
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_POST

from project.utils import csv_text

from . import team_policy
from .models import (
    OneTimeLink,
    Team,
    TeamAccessRequest,
    TeamAudit,
    TeamInvitation,
    TeamMembership,
    TOTPEntry,
    log_team_audit,
)
from .querysets import team_page
from .views import (
    TEAM_MANAGER_ROLES,
    TEAM_NAME_MAX_LENGTH,
    _cleanup_team_asset_user_roles,
    _get_team_membership,
    _has_recent_reauth,
    _membership_options,
    _page_revision,
    _reauth_json,
    _reauth_redirect,
    _team_active_link_panel_stats,
    _team_audit_ui_meta,
)

UserModel = get_user_model()
HIGH_RISK_ACTIONS = [
    TeamAudit.Action.POLICY_CHANGED,
    TeamAudit.Action.ASSET_ACCESS,
    TeamAudit.Action.ASSET_DELETED,
    TeamAudit.Action.LINK_CREATED,
    TeamAudit.Action.LINKS_REVOKED_ALL,
    TeamAudit.Action.TRANSFERRED,
    TeamAudit.Action.DISSOLVED,
    TeamAudit.Action.ACCOUNT_SHARED,
    TeamAudit.Action.MEMBER_ROLE_CHANGED,
    TeamAudit.Action.MEMBER_REMOVED,
    TeamAudit.Action.INVITE_SENT,
    TeamAudit.Action.INVITE_UPDATED,
    TeamAudit.Action.INVITE_CANCELLED,
]


@login_required
@never_cache
def teams_overview(request):
    q = request.GET.get("q", "").strip()
    memberships = (
        TeamMembership.objects.filter(user=request.user, team__dissolved_at__isnull=True)
        .select_related("team").only("role", "joined_at", "team__name")
        .order_by("team__name", "team_id")
    )
    if q:
        memberships = memberships.filter(team__name__icontains=q)
    invitations = TeamInvitation.pending(invitee=request.user).select_related("team", "inviter").only(
        "role", "created_at", "team__name", "inviter__username",
    )
    page = team_page(memberships, request.GET.get("page"), per_page=20)
    paginator = page.paginator
    revision = _page_revision(
        request.user.pk, paginator.count, page.number, _membership_options(page, invitations),
    )
    if request.headers.get("X-Requested-With") == "team-sync":
        return HttpResponse(status=204, headers={"X-Team-Revision": revision})
    invite_id = request.GET.get("invite")
    if invite_id and not any(str(i.id) == invite_id for i in invitations):
        messages.info(request, "邀请已失效或已处理，请确认登录账号，或请管理员重新邀请。")
    return render(request, "totp/teams.html", {
        "revision": revision, "memberships": page.object_list, "incoming_invitations": invitations, "q": q,
        "page_obj": page,
        "page_range": paginator.get_elided_page_range(page.number, on_each_side=1, on_ends=1),
    })


@login_required
@require_GET
@never_cache
def team_home(request, team_id: int):
    membership = _get_team_membership(request.user, team_id)
    if request.headers.get("X-Requested-With") == "team-access":
        headers = {"X-Team-Role": membership.role, "X-Team-Viewer": str(request.user.pk)}
        if membership.can_manage_entries and "X-Audit-Latest" in request.headers:
            headers["X-Audit-Latest"] = str(membership.team.audits.aggregate(last=Max("pk"))["last"] or 0)
        return HttpResponse(status=204, headers=headers)
    team = membership.team
    q = request.GET.get("q", "").strip()
    members = (
        TeamMembership.objects.filter(team=team)
        .select_related("user").only("role", "user__username", "user__email")
        .order_by(Case(When(role="owner", then=0), When(role="admin", then=1), default=2), "user__username")
    )
    if not membership.can_manage_entries:
        members = members.defer("user__email")
    if q:
        lookup = Q(user__username__icontains=q)
        if membership.can_manage_entries:
            lookup |= Q(user__email__icontains=q)
        members = members.filter(lookup)
    page = team_page(members, request.GET.get("page"), per_page=20)
    paginator = page.paginator
    for member in page:
        member.can_remove = member.role != TeamMembership.Role.OWNER and (
            membership.role == TeamMembership.Role.OWNER
            or (membership.role == TeamMembership.Role.ADMIN and member.role == TeamMembership.Role.MEMBER)
        )
    pending = TeamInvitation.pending(team=team).select_related("invitee").only(
        "role", "created_at", "invitee__username",
    ) if membership.can_manage_entries else []
    pending_access = TeamAccessRequest.objects.filter(
        member__team=team, state=TeamAccessRequest.State.PENDING, ends_at__gt=timezone.now(),
    ).count() if membership.can_manage_entries else 0
    policy = team_policy.for_team(team) if membership.can_manage_entries else None
    due = team_policy.review_deadline(policy) if policy else None
    overdue = bool(due and due <= timezone.now())
    revision = _page_revision(
        overdue, membership.pk, membership.role, team.name, team.updated_at, paginator.count, page.number, pending_access,
        [(m.pk, m.role, m.user.username, m.user.email if membership.can_manage_entries else "") for m in page],
        [(i.pk, i.role, i.invitee.username) for i in pending],
    )
    if request.headers.get("X-Requested-With") == "team-sync":
        return HttpResponse(status=204, headers={"X-Team-Revision": revision, "X-Team-Role": membership.role})
    return render(request, "totp/team_home.html", {
        "revision": revision,
        "team": team,
        "membership": membership,
        "review_due": overdue,
        "needs_reauth": not _has_recent_reauth(request),
        "can_manage": membership.can_manage_entries,
        "q": q,
        "page_obj": page,
        "page_range": paginator.get_elided_page_range(page.number, on_each_side=1, on_ends=1),
        "pending_invites": pending, "pending_access": pending_access,
    })


@login_required
@require_GET
@never_cache
def team_actions_panel(request, team_id: int):
    team = _get_team_membership(request.user, team_id, require_manage=True).team
    link_stats = _team_active_link_panel_stats(team=team)
    link_creators = []
    if link_stats["active_share_links"]:
        active_links = OneTimeLink.active.filter(entry__team=team)
        link_creators = list(
            active_links
            .values("created_by__username")
            .annotate(cnt=Count("id"), latest=Max("created_at"))
            .order_by("-latest", "created_by__username")[:5]
        )
    audits = list(
        TeamAudit.objects.filter(team=team)
        .select_related("actor", "target_user")
        .only("action", "created_at", "actor__username", "target_user__username")
        .order_by("-created_at", "-pk")[:30]
    )
    for audit in audits:
        audit.ui_meta = _team_audit_ui_meta(audit.action)
    # 与审计页的计数和「只看高风险」筛选保持一致。
    recent_high_risk = [a for a in audits if a.action in HIGH_RISK_ACTIONS][:4]
    recent_normal = [a for a in audits if a.action not in HIGH_RISK_ACTIONS][:6]
    return render(
        request,
        "totp/_team_actions_panel.html",
        {
            "team": team,
            "needs_reauth": not _has_recent_reauth(request),
            **link_stats,
            "link_creators": link_creators,
            "pending_invites_count": TeamInvitation.pending(team=team).count(),
            "unassigned_entries_count": team.entries.filter(is_deleted=False, asset__isnull=True).count(),
            "recent_high_risk": recent_high_risk,
            "recent_audits": recent_normal,
        },
    )


@login_required
@require_POST
def team_create(request):
    """创建新的团队空间。"""

    name = (request.POST.get("name") or "").strip()
    if not name:
        messages.error(request, "团队名称不能为空")
        return redirect("totp:teams")
    if len(name) > TEAM_NAME_MAX_LENGTH:
        messages.error(request, "团队名称过长")
        return redirect("totp:teams")

    if Team.objects.filter(owner=request.user, name=name).exists():
        messages.error(request, "已有同名团队（含已解散团队），请更换名称")
        return redirect("totp:teams")

    try:
        with transaction.atomic():
            team = Team.objects.create(owner=request.user, name=name)
            TeamMembership.objects.create(
                team=team,
                user=request.user,
                role=TeamMembership.Role.OWNER,
            )
            log_team_audit(
                team,
                request.user,
                TeamAudit.Action.TEAM_CREATED,
                old_value="",
                new_value=team.name,
                metadata={"team_id": team.id},
            )
    except IntegrityError:
        messages.error(request, "已存在同名团队，请更换名称")
        return redirect("totp:teams")

    messages.success(request, "团队已创建")
    return redirect(f"{reverse('totp:list')}?space=team:{team.pk}")


@login_required
@require_POST
@transaction.atomic
def team_rename(request, team_id: int):
    membership = _get_team_membership(request.user, team_id, require_manage=True, for_update=True)
    team = membership.team

    version = team.updated_at.isoformat()
    if request.POST.get("team_version", version) != version:
        messages.warning(request, "团队信息已变化，未修改名称。请核对最新名称后再试。")
        return _return_to_members(request, team_id)

    name = (request.POST.get("name") or "").strip()
    if not name:
        messages.error(request, "团队名称不能为空")
        return _return_to_members(request, team_id)
    if len(name) > TEAM_NAME_MAX_LENGTH:
        messages.error(request, "团队名称过长")
        return _return_to_members(request, team_id)

    if Team.objects.filter(owner=team.owner, name=name).exclude(pk=team.pk).exists():
        messages.error(request, "已存在同名团队，请更换名称")
        return _return_to_members(request, team_id)

    if team.name == name:
        messages.info(request, "团队名称未发生变化")
        return _return_to_members(request, team_id)

    old_name = team.name
    team.name = name
    try:
        with transaction.atomic():
            team.save(update_fields=["name", "updated_at"])
    except IntegrityError:
        messages.error(request, "已存在同名团队，请更换名称")
        return _return_to_members(request, team_id)

    log_team_audit(
        team,
        request.user,
        TeamAudit.Action.TEAM_RENAMED,
        old_value=old_name,
        new_value=name,
        metadata={"team_id": team.id},
    )
    messages.success(request, "团队名称已更新")
    return _return_to_members(request, team_id)


@login_required
@require_POST
@transaction.atomic
def team_add_member(request, team_id: int):
    """发送站内邀请，只有拥有者可以邀请管理员。"""

    membership = _get_team_membership(request.user, team_id, for_update=True)
    if not membership.can_manage_entries:
        messages.error(request, "你已无邀请权限，未发送邀请。")
        return _return_to_members(request, team_id)
    if challenge := team_policy.verify_change(request, membership.team):
        return challenge
    identifier = (request.POST.get("identifier") or "").strip()
    if not identifier:
        messages.error(request, "请输入要邀请的用户名或邮箱")
        return _return_to_members(request, team_id)

    matches = list(UserModel.objects.filter(
        Q(username__iexact=identifier) | Q(email__iexact=identifier), is_active=True,
    )[:2])
    if len(matches) != 1:
        messages.error(request, "匹配到多个账号，请使用唯一用户名" if matches else "未找到对应的用户")
        return _return_to_members(request, team_id)
    target_user = matches[0]

    desired_role = request.POST.get("role") or TeamMembership.Role.MEMBER
    if desired_role not in (TeamMembership.Role.MEMBER, TeamMembership.Role.ADMIN):
        messages.error(request, "邀请角色只能是成员或管理员")
        return _return_to_members(request, team_id)

    if desired_role == TeamMembership.Role.ADMIN and membership.role != TeamMembership.Role.OWNER:
        messages.error(request, "只有团队拥有者可以邀请管理员，未发送邀请。")
        return _return_to_members(request, team_id)

    team = membership.team
    existing_member = TeamMembership.objects.filter(team=team, user=target_user).first()
    if existing_member:
        messages.info(request, f"{target_user} 已在团队中")
        return _return_to_members(request, team_id)

    TeamInvitation.objects.filter(
        Q(created_at__lte=timezone.now() - TeamInvitation.valid_for) | Q(inviter__is_active=False),
        team=team, invitee=target_user, status=TeamInvitation.Status.PENDING,
    ).update(status=TeamInvitation.Status.CANCELLED, responded_at=timezone.now())
    pending_invite = TeamInvitation.objects.select_for_update().filter(
        team=team, invitee=target_user, status=TeamInvitation.Status.PENDING,
    ).first()
    if pending_invite:
        if membership.role != TeamMembership.Role.OWNER or pending_invite.role == desired_role:
            messages.info(request, f"已存在发送给 {target_user} 的待确认邀请")
            return _return_to_members(request, team_id)
        # 邀请角色改变后必须重新确认，旧页面上的加入、拒绝和撤回均只针对原邀请。
        pending_invite.status = TeamInvitation.Status.CANCELLED
        pending_invite.responded_at = timezone.now()
        pending_invite.save(update_fields=["status", "responded_at"])

    invitation = TeamInvitation.objects.create(
        team=team,
        inviter=request.user,
        invitee=target_user,
        role=desired_role,
    )
    log_team_audit(
        team,
        request.user,
        TeamAudit.Action.INVITE_UPDATED if pending_invite else TeamAudit.Action.INVITE_SENT,
        target_user=target_user,
        old_value=pending_invite.role if pending_invite else "",
        new_value=desired_role,
        metadata={"invitation_id": invitation.id},
    )
    if pending_invite:
        messages.success(request, f"已更新对 {target_user} 的邀请角色，旧邀请已失效。")
    else:
        messages.success(request, f"已向 {target_user} 发送团队邀请，等待对方确认")
    return _return_to_members(request, team_id)


def _end_delegated_access(member, *, departing=False):
    """收回当前团队内的授权。离队时同时撤销明确指定该成员账号的链接。"""
    now = timezone.now()
    match = Q(created_by_id=member.user_id)
    if departing:
        match |= Q(audience="user", recipient_user_id=member.user_id)
    links = OneTimeLink.active.filter(match, entry__team_id=member.team_id)
    pending = TeamInvitation.objects.filter(
        team_id=member.team_id, inviter_id=member.user_id, status=TeamInvitation.Status.PENDING,
    )
    shares = TOTPEntry.shared_teams.through.objects.filter(team_id=member.team_id, totpentry__user_id=member.user_id)
    TOTPEntry.objects.filter(pk__in=shares.values("totpentry_id")).update(updated_at=now)
    return {
        "revoked_shares": shares.delete()[0],
        "revoked_links": links.update(revoked_at=now),
        "cancelled_invites": pending.update(status=TeamInvitation.Status.CANCELLED, responded_at=now),
    }


@login_required
@require_POST
@transaction.atomic
def team_update_member_role(request, team_id: int, member_id: int):
    membership = _get_team_membership(request.user, team_id, require_manage=True, for_update=True)
    if membership.role != TeamMembership.Role.OWNER:
        messages.error(request, "只有团队拥有者可以调整角色")
        return redirect("totp:team_home", team_id)
    if challenge := team_policy.verify_change(request, membership.team):
        return challenge

    target = TeamMembership.objects.select_for_update().select_related("user").filter(
        pk=member_id, team=membership.team,
    ).first()
    if not target:
        messages.info(request, "该成员已不在团队中，成员列表已更新。")
        return _return_to_members(request, team_id)
    if target.role == TeamMembership.Role.OWNER:
        messages.error(request, "无法修改拥有者的角色")
        return redirect("totp:team_home", team_id)

    new_role = request.POST.get("role")
    if new_role not in (TeamMembership.Role.MEMBER, TeamMembership.Role.ADMIN):
        messages.error(request, "只能设为成员或管理员")
        return redirect("totp:team_home", team_id)

    if target.role == new_role:
        messages.info(request, "角色未发生变化")
        return redirect("totp:team_home", team_id)

    old_role = target.role
    changes = _end_delegated_access(target) if new_role == TeamMembership.Role.MEMBER else {}
    # 角色变更结束之前身份下的限时申请，保留明确授予的长期个人和成员组权限。
    cancelled = TeamAccessRequest.cancel_open(target.access_requests, request.user)
    if cancelled:
        changes["revoked_requests"] = cancelled
    target.role = new_role
    target.save(update_fields=["role"])
    log_team_audit(
        membership.team,
        request.user,
        TeamAudit.Action.MEMBER_ROLE_CHANGED,
        target_user=target.user,
        old_value=old_role,
        new_value=new_role,
        metadata={"membership_id": target.id, **changes},
    )
    messages.success(request, f"{target.user} 的角色已更新")
    return _return_to_members(request, team_id)


def _return_to_members(request, team_id):
    url = reverse("totp:team_home", args=[team_id])
    params = {key: request.GET[key] for key in ("q", "page") if request.GET.get(key)}
    return redirect(f"{url}?{urlencode(params)}#members" if params else url)


@login_required
@require_POST
@transaction.atomic
def team_remove_member(request, team_id: int, member_id: int):
    leaving = request.POST.get("action") == "leave"
    try:
        membership = _get_team_membership(request.user, team_id, for_update=True)
    except Http404:
        if not leaving:
            raise
        # 管理员可能在退出确认期间先移除了本人。
        messages.info(request, "你已不在该团队中。")
        return redirect(f"{reverse('totp:list')}?space=personal")

    if leaving and membership.pk != member_id:
        messages.info(request, "成员身份已变化，请重新确认。")
        return _return_to_members(request, team_id)
    target = TeamMembership.objects.select_for_update().select_related("user").filter(
        pk=member_id, team=membership.team,
    ).first()
    if not target:
        messages.info(request, "该成员已不在团队中，成员列表已更新。")
        return _return_to_members(request, team_id)
    if target.role == TeamMembership.Role.OWNER:
        messages.error(request, "无法移除团队拥有者")
        return redirect("totp:team_home", team_id)

    if target.user_id == request.user.id:
        if request.POST.get("previous_role", target.role) != target.role:
            messages.warning(request, "你的角色已变化，请核对后再退出。")
            return _return_to_members(request, team_id)
        _cleanup_team_asset_user_roles(team=membership.team, user_id=request.user.id)
        log_team_audit(
            membership.team,
            request.user,
            TeamAudit.Action.MEMBER_LEFT,
            target_user=request.user,
            metadata={"membership_id": target.id, **_end_delegated_access(target, departing=True)},
        )
        team_policy.expire_departing(membership.team, target.user_id)
        target.delete()
        messages.success(request, "已退出团队")
        return redirect(f"{reverse('totp:list')}?space=personal")

    if membership.role not in TEAM_MANAGER_ROLES:
        messages.error(request, "只有团队管理员或拥有者可以移除其他成员")
        return redirect("totp:team_home", team_id)

    if challenge := team_policy.verify_change(request, membership.team):
        return challenge
    if membership.role != TeamMembership.Role.OWNER and target.role != TeamMembership.Role.MEMBER:
        messages.error(request, "管理员只能移除普通成员")
        return redirect("totp:team_home", team_id)

    if request.POST.get("previous_role", target.role) != target.role:
        messages.info(request, "成员角色已变化，请核对后再移除。")
        return _return_to_members(request, team_id)

    transferred = {}
    if "handoff_version" in request.POST or "successor" in request.POST:
        from .member_access import handoff
        try:
            transferred = handoff(target, request.POST)
        except ValueError as error:
            messages.warning(request, str(error))
            return redirect("totp:member_access", team_id, member_id)
    _cleanup_team_asset_user_roles(team=membership.team, user_id=target.user_id)
    log_team_audit(
        membership.team,
        request.user,
        TeamAudit.Action.MEMBER_REMOVED,
        target_user=target.user,
        old_value=target.role,
        metadata={"membership_id": target.id, **transferred, **_end_delegated_access(target, departing=True)},
    )
    team_policy.expire_departing(membership.team, target.user_id)
    target.delete()
    messages.success(request, f"{target.user} 已被移出团队")
    return _return_to_members(request, team_id)


@login_required
@require_POST
@transaction.atomic
def team_invitation_accept(request, invitation_id: int):
    invitation = get_object_or_404(
        TeamInvitation.objects.select_for_update().select_related("team"),
        pk=invitation_id,
        invitee=request.user,
    )
    if not invitation.is_pending:
        messages.info(request, "此邀请已失效或已处理，请查看最新邀请。")
        return redirect("totp:teams")

    allowed = {TeamMembership.Role.MEMBER, TeamMembership.Role.ADMIN}
    inviter = invitation.team.get_membership(invitation.inviter)
    if (
        invitation.role not in allowed
        or not invitation.inviter.is_active
        or not inviter
        or not inviter.can_manage_entries
        or (invitation.role == TeamMembership.Role.ADMIN and inviter.role != TeamMembership.Role.OWNER)
    ):
        messages.error(request, "邀请权限已失效，请联系团队拥有者重新邀请")
        return redirect("totp:teams")

    membership, joined = TeamMembership.objects.get_or_create(
        team=invitation.team, user=request.user, defaults={"role": invitation.role},
    )
    invitation.status = TeamInvitation.Status.ACCEPTED
    invitation.responded_at = timezone.now()
    invitation.save(update_fields=["status", "responded_at"])

    log_team_audit(
        invitation.team,
        request.user,
        TeamAudit.Action.INVITE_ACCEPTED,
        target_user=request.user,
        new_value=membership.role,
        metadata={"invitation_id": invitation.id},
    )
    messages.success(request, f"已加入 {invitation.team.name}" if joined else f"你已经是 {invitation.team.name} 的成员")
    return redirect(f"{reverse('totp:list')}?space=team:{invitation.team_id}")


@login_required
@require_POST
@transaction.atomic
def team_invitation_decline(request, invitation_id: int):
    invitation = get_object_or_404(
        TeamInvitation.objects.select_for_update().select_related("team"),
        pk=invitation_id,
        invitee=request.user,
    )
    if not invitation.is_pending:
        messages.info(request, "邀请已过期或已处理。")
        return redirect("totp:teams")
    invitation.status = TeamInvitation.Status.DECLINED
    invitation.responded_at = timezone.now()
    invitation.save(update_fields=["status", "responded_at"])
    log_team_audit(
        invitation.team,
        request.user,
        TeamAudit.Action.INVITE_DECLINED,
        target_user=request.user,
        new_value=invitation.role,
        metadata={"invitation_id": invitation.id},
    )
    messages.info(request, f"已拒绝加入 {invitation.team.name}")
    return redirect("totp:teams")


@login_required
@require_POST
@transaction.atomic
def team_invitation_cancel(request, invitation_id: int):
    invitation = get_object_or_404(
        TeamInvitation.objects.select_for_update().select_related("team"),
        pk=invitation_id,
    )
    manager = _get_team_membership(request.user, invitation.team_id, require_manage=True)
    if invitation.role == TeamMembership.Role.ADMIN and manager.role != TeamMembership.Role.OWNER:
        raise Http404
    if not invitation.is_pending:
        messages.info(request, "该邀请已处理")
        return _return_to_members(request, invitation.team_id)
    invitation.status = TeamInvitation.Status.CANCELLED
    invitation.responded_at = timezone.now()
    invitation.save(update_fields=["status", "responded_at"])
    log_team_audit(
        invitation.team,
        request.user,
        TeamAudit.Action.INVITE_CANCELLED,
        target_user=invitation.invitee,
        new_value=invitation.role,
        metadata={"invitation_id": invitation.id},
    )
    messages.success(request, "已取消邀请")
    return _return_to_members(request, invitation.team_id)


ROLE_AUDIT_ACTIONS = (
    TeamAudit.Action.INVITE_SENT, TeamAudit.Action.INVITE_UPDATED, TeamAudit.Action.INVITE_ACCEPTED,
    TeamAudit.Action.INVITE_DECLINED, TeamAudit.Action.INVITE_CANCELLED,
    TeamAudit.Action.MEMBER_ROLE_CHANGED, TeamAudit.Action.MEMBER_REMOVED,
)


def _filtered_audits(team, params):
    """审计列表与 CSV 使用同一套筛选条件。"""
    filters = {key: params.get(key, "").strip() for key in ("action", "q", "actor", "target", "risk", "days")}
    queryset = TeamAudit.objects.filter(team=team).select_related("actor", "target_user").order_by("-created_at", "-pk")
    if filters["risk"] == "high":
        queryset = queryset.filter(action__in=HIGH_RISK_ACTIONS)
    if filters["days"] in {"7", "30", "90"}:
        queryset = queryset.filter(created_at__gte=timezone.now() - timedelta(days=int(filters["days"])))
    else:
        filters["days"] = ""
    if filters["action"] in TeamAudit.Action.values:
        queryset = queryset.filter(action=filters["action"])
    for key, field in (("actor", "actor_id"), ("target", "target_user_id")):
        value = filters[key]
        if value.isdecimal() and len(value) <= 19 and int(value) < 2**63:
            queryset = queryset.filter(**{field: int(value)})
    q = filters["q"]
    if q:
        match = (
            Q(actor__username__icontains=q)
            | Q(actor__email__icontains=q)
            | Q(target_user__username__icontains=q)
            | Q(target_user__email__icontains=q)
            | Q(old_value__icontains=q)
            | Q(new_value__icontains=q)
            | Q(action__in=[key for key, label in TeamAudit.Action.choices if q in label])
        )
        roles = [key for key, label in TeamMembership.Role.choices if q in label]
        if roles:
            match |= Q(action__in=ROLE_AUDIT_ACTIONS) & (Q(old_value__in=roles) | Q(new_value__in=roles))
        if q in "未归属":
            match |= Q(action=TeamAudit.Action.ASSET_CHANGED) & (Q(old_value="") | Q(new_value=""))
        queryset = queryset.filter(match)

    return queryset, filters


def _audit_people(team, field):
    # 先按团队筛出用户 ID，再按主键读取用户信息。避免为每条历史记录关联并排序姓名、邮箱。
    # 历史操作人可能已经离队，不能用当前成员名单替代。
    ids = team.audits.filter(**{f"{field}__isnull": False}).order_by().values(field)
    people = UserModel.objects.filter(pk__in=ids).order_by("username").values_list("pk", "username", "email")
    return {
        str(pk): f"{name}（{email}）" if email else name
        for pk, name, email in people
    }


@login_required
@never_cache
def team_audit(request, team_id: int):
    membership = _get_team_membership(request.user, team_id, require_manage=True)
    team = membership.team
    queryset, filters = _filtered_audits(team, request.GET)
    action, q, risk = filters["action"], filters["q"], filters["risk"]
    actor_raw, target_raw = filters["actor"], filters["target"]
    days_value = int(filters["days"]) if filters["days"] else None
    totals = team.audits.aggregate(
        total=Count("pk"), latest=Max("pk"), high=Count("pk", filter=Q(action__in=HIGH_RISK_ACTIONS)),
    )
    paginator = Paginator(queryset.only(
        "action", "created_at", "metadata", "old_value", "new_value", "actor__username", "target_user__username",
    ), 30)
    # 全部和仅高风险的数量已在上方取得，其余筛选仍由分页器精确计数。
    if not (action or q or actor_raw or target_raw or days_value):
        paginator.count = totals["high" if risk == "high" else "total"]
    page_obj = paginator.get_page(request.GET.get("page"))
    roles = dict(TeamMembership.Role.choices)
    for record in page_obj.object_list:
        record.metadata_text = json.dumps(record.metadata or {}, ensure_ascii=False)
        record.ui_meta = _team_audit_ui_meta(record.action)
        if record.action in ROLE_AUDIT_ACTIONS:
            record.old_value = roles.get(record.old_value, record.old_value)
            record.new_value = roles.get(record.new_value, record.new_value)
        elif record.action == TeamAudit.Action.ASSET_CHANGED:
            record.old_value = record.old_value or "未归属"
            record.new_value = record.new_value or "未归属"
    actor_options = _audit_people(team, "actor_id")
    target_options = _audit_people(team, "target_user_id")
    params = request.GET.copy()
    params.pop("page", None)
    querystring = params.urlencode()
    is_filtered = bool(action or q or actor_raw or target_raw or risk or days_value)

    total_pages = page_obj.paginator.num_pages
    current_page = page_obj.number
    start = max(1, current_page - 2)
    end = min(total_pages, current_page + 2)
    page_window = list(range(start, end + 1))

    action_label_map = dict(TeamAudit.Action.choices)

    def build_remove_url(keys):
        next_params = request.GET.copy()
        next_params.pop("page", None)
        for k in keys:
            next_params.pop(k, None)
        base = reverse("totp:team_audit", args=[team.id])
        qs = next_params.urlencode()
        return f"{base}?{qs}" if qs else base

    filter_chips = []
    if risk == "high":
        filter_chips.append({"label": "高风险", "remove_url": build_remove_url(["risk"])})
    if days_value:
        filter_chips.append(
            {"label": f"最近 {days_value} 天", "remove_url": build_remove_url(["days"])}
        )
    if action and action in action_label_map:
        filter_chips.append(
            {
                "label": f"动作：{action_label_map.get(action)}",
                "remove_url": build_remove_url(["action"]),
            }
        )
    if actor_raw in actor_options:
        filter_chips.append(
            {
                "label": f"操作人：{actor_options[actor_raw]}",
                "remove_url": build_remove_url(["actor"]),
            }
        )
    if target_raw in target_options:
        filter_chips.append(
            {
                "label": f"目标：{target_options[target_raw]}",
                "remove_url": build_remove_url(["target"]),
            }
        )
    if q:
        filter_chips.append({"label": f"搜索：{q}", "remove_url": build_remove_url(["q"])})

    quick_params = request.GET.copy()
    quick_params.pop("page", None)
    quick_links = {}
    high_risk_params = quick_params.copy()
    high_risk_params["risk"] = "high"
    quick_links["high_risk"] = f'{reverse("totp:team_audit", args=[team.id])}?{high_risk_params.urlencode()}'
    last7_params = quick_params.copy()
    last7_params["days"] = "7"
    quick_links["last7"] = f'{reverse("totp:team_audit", args=[team.id])}?{last7_params.urlencode()}'
    last30_params = quick_params.copy()
    last30_params["days"] = "30"
    quick_links["last30"] = f'{reverse("totp:team_audit", args=[team.id])}?{last30_params.urlencode()}'
    return render(
        request,
        "totp/team_audit.html",
        {
            "team": team,
            "membership": membership,
            "page_obj": page_obj,
            "records": page_obj.object_list,
            "base_count": totals["total"],
            "latest_audit": totals["latest"] or 0,
            "filtered_count": paginator.count,
            "action_choices": TeamAudit.Action.choices,
            "selected_action": action,
            "q": q,
            "actor_options": actor_options,
            "target_options": target_options,
            "selected_actor": actor_raw,
            "selected_target": target_raw,
            "querystring": querystring,
            "is_filtered": is_filtered,
            "page_window": page_window,
            "show_start_ellipsis": start > 2,
            "show_end_ellipsis": end < total_pages - 1,
            "risk": risk,
            "days": days_value or "",
            "filter_chips": filter_chips,
            "quick_links": quick_links,
            "high_risk_count": totals["high"],
            "active_filter_count": len(filter_chips),
        },
    )


@login_required
@never_cache
@require_GET
def team_audit_export(request, team_id: int):
    membership = _get_team_membership(request.user, team_id, require_manage=True)
    team = membership.team

    queryset, _ = _filtered_audits(team, request.GET)
    queryset = queryset.values_list(
        "created_at", "action", "actor__username", "target_user__username", "old_value", "new_value", "metadata",
    )
    export_limit = 20000
    total_count = queryset.count()
    filename = timezone.now().strftime(f"team-audit-{team.id}-%Y%m%d-%H%M%S.csv")
    quoted = quote(filename)
    response = HttpResponse(content_type="text/csv; charset=utf-8")
    response["Content-Disposition"] = (
        f"attachment; filename=\"{filename}\"; filename*=UTF-8''{quoted}"
    )
    response["Cache-Control"] = "no-store"
    response["Pragma"] = "no-cache"
    response["X-Export-Limit"] = str(export_limit)
    response["X-Export-Total"] = str(total_count)
    if total_count > export_limit:
        response["X-Export-Truncated"] = "1"
    response.write("\ufeff")
    writer = csv.writer(response)
    writer.writerow(["时间", "动作", "操作人", "目标用户", "旧值", "新值", "详情"])
    if total_count > export_limit:
        writer.writerow(
            [
                "提示",
                f"导出上限 {export_limit} 条，本次已导出前 {export_limit} 条（共 {total_count} 条）。建议添加筛选后再次导出。",
                "",
                "",
                "",
                "",
                "",
            ]
        )
    actions = dict(TeamAudit.Action.choices)
    for created_at, action, actor, target, old, new, metadata in queryset[:export_limit].iterator(chunk_size=1000):
        writer.writerow(
            [
                timezone.localtime(created_at).strftime("%Y-%m-%d %H:%M:%S"),
                actions.get(action, action),
                csv_text(actor if actor is not None else "系统"),
                csv_text(target or ""),
                csv_text(old),
                csv_text(new),
                json.dumps(metadata or {}, ensure_ascii=False),
            ]
        )
    return response


@login_required
@require_POST
@transaction.atomic
def team_revoke_all_share_links(request, team_id: int):
    membership = _get_team_membership(request.user, team_id, require_manage=True)
    team = membership.team
    if not _has_recent_reauth(request):
        messages.info(request, "为保障安全，请先确认密码后再执行此操作")
        return _reauth_redirect(request)

    if "revision" in request.POST and request.POST["revision"] != _team_active_link_panel_stats(team=team)["link_revision"]:
        messages.warning(request, "有效链接已变化，请重新核对后再撤销。")
        return redirect(f"{reverse('totp:team_home', args=[team.pk])}?security=1")
    now = timezone.now()
    queryset = OneTimeLink.active.filter(entry__team=team)
    updated = queryset.update(revoked_at=now)
    if not updated:
        messages.info(request, "当前没有需要撤销的有效分享链接")
        return redirect("totp:team_home", team_id)
    log_team_audit(
        team,
        request.user,
        TeamAudit.Action.LINKS_REVOKED_ALL,
        metadata={"count": updated},
    )
    messages.success(request, f"已撤销 {updated} 条有效分享链接")
    return redirect("totp:team_home", team_id)


@login_required
@require_POST
@transaction.atomic
def team_share(request):
    """共享验证码的使用权，不移动、复制密钥或授予外部分享权限。"""
    ajax = request.headers.get("X-Requested-With") == "fetch"
    if request.headers.get("X-List-Viewer", str(request.user.pk)) != str(request.user.pk):
        raise Http404
    action = request.POST.get("action")
    if action not in {"share", "revoke"}:
        raise Http404
    team_id = request.POST.get("team_id", "")
    entry_id = request.POST.get("entry_id", "")
    if any(not v.isdecimal() or len(v) > 19 or not 0 < int(v) < 2**63 for v in (team_id, entry_id)):
        raise Http404
    membership = get_object_or_404(
        TeamMembership.objects.select_for_update().select_related("team"),
        team_id=int(team_id), user=request.user, role__in=TEAM_MANAGER_ROLES, team__dissolved_at=None,
    )
    team = membership.team
    entries = TOTPEntry.objects.select_for_update().filter(team__isnull=True)
    if action == "share":
        entries = entries.filter(user=request.user)
    else:
        entries = entries.filter(shared_teams=team)
    params = {k: request.GET[k] for k in ("page", "q", "asset", "group") if request.GET.get(k)}
    params["space"] = f"team:{team.pk}" if request.GET.get("space") == f"team:{team.pk}" else "personal"
    back = f"{reverse('totp:list')}?{urlencode(params)}"

    def result(message, level=messages.SUCCESS):
        if ajax:
            conflict = level == messages.WARNING
            return JsonResponse({"ok": not conflict, "message": message}, status=409 if conflict else 200)
        messages.add_message(request, level, message)
        return redirect(back)

    entry = entries.filter(pk=int(entry_id)).first()
    if entry is None:
        if action == "revoke":
            return result("此共享已失效。", messages.INFO)
        raise Http404
    if not _has_recent_reauth(request):
        messages.info(request, "请先验证身份，再确认共享范围。")
        if ajax:
            return _reauth_json(request)
        return _reauth_redirect(request, next_url=back)
    version = entry.updated_at.isoformat()
    if request.POST.get("version", "" if ajax else version) != version:
        return result("账号信息已变化，请重新核对共享范围。", messages.WARNING)
    if action == "share":
        if entry.shared_teams.filter(pk=team.pk).exists():
            return result("该账号已共享给此团队。", messages.INFO)
        entry.shared_teams.add(team)
        event = TeamAudit.Action.ACCOUNT_SHARED
        message = f"已共享给「{team.name}」全体成员。"
    else:
        entry.shared_teams.remove(team)
        event = TeamAudit.Action.ACCOUNT_UNSHARED
        message = f"已取消对「{team.name}」的共享。"
    # 多对多变更不会自动更新账号版本。使其他设备上未提交的旧确认失效。
    entry.save(update_fields=["updated_at"])
    log_team_audit(team, request.user, event, target_user=entry.user,
                   new_value=entry.name, metadata={"entry_id": entry.pk})
    return result(message)


@login_required
@require_POST
@transaction.atomic
def team_ownership(request, team_id):
    """所有权变更和解散均须由当前所有者在重新验证后明确确认。"""
    team = get_object_or_404(Team.objects.select_for_update(), pk=team_id, owner=request.user, dissolved_at=None)
    members = team.memberships.select_for_update()
    owner = get_object_or_404(members, user=request.user, role=TeamMembership.Role.OWNER)
    action = request.POST.get("action")
    if action not in {"transfer", "dissolve"}:
        raise Http404
    back = reverse("totp:team_home", args=[team.pk])
    if not _has_recent_reauth(request):
        return _reauth_redirect(request, next_url=back)
    # 同一人可能在另一端转出团队后又接回，旧页面的确认不再有效。
    version = team.updated_at.isoformat()
    if request.POST.get("team_version", version) != version:
        messages.warning(request, "团队信息已变化，未执行操作。请核对后重新确认。")
        return redirect(back)
    if action == "transfer":
        member_id = request.POST.get("member_id", "")
        if not member_id.isdecimal() or len(member_id) > 19 or int(member_id) >= 2**63:
            raise Http404
        target = members.exclude(pk=owner.pk).filter(pk=int(member_id), user__is_active=True).first()
        if not target:
            messages.warning(request, "接收人已不在团队或账号不可用，未转让团队。")
            return redirect(back)
        if (request.POST.get("recipient", target.user.username) != target.user.username
                or request.POST.get("previous_role", target.role) != target.role):
            messages.warning(request, "接收人信息已变化，请核对后再转让。")
            return redirect(back)
        try:
            with transaction.atomic():
                team.owner = target.user
                team.save(update_fields=["owner", "updated_at"])
        except IntegrityError:
            messages.error(request, "对方已拥有同名团队，请先修改团队名称。")
            return redirect(back)
        owner.role = TeamMembership.Role.ADMIN
        owner.save(update_fields=["role"])
        cancelled = TeamAccessRequest.cancel_open(target.access_requests, request.user)
        target.role = TeamMembership.Role.OWNER
        target.save(update_fields=["role"])
        team.invitations.filter(status=TeamInvitation.Status.PENDING, role=TeamMembership.Role.ADMIN).update(
            status=TeamInvitation.Status.CANCELLED, responded_at=timezone.now(),
        )
        log_team_audit(
            team, request.user, TeamAudit.Action.TRANSFERRED, target_user=target.user,
            metadata={"revoked_requests": cancelled} if cancelled else {},
        )
        messages.success(request, f"已将团队转让给 {target.user.username}，你现在是管理员。")
        return redirect(back)

    if request.POST.get("confirm_name", "").strip() != team.name:
        messages.error(request, "团队名称不匹配，未解散团队。")
        return redirect(back)
    now = timezone.now()
    links = OneTimeLink.active.filter(entry__team=team).update(revoked_at=now)
    team.invitations.filter(status=TeamInvitation.Status.PENDING).update(
        status=TeamInvitation.Status.CANCELLED, responded_at=now,
    )
    log_team_audit(team, request.user, TeamAudit.Action.DISSOLVED,
                   metadata={"members": members.count(), "revoked_links": links})
    team.shared_entries.update(updated_at=now)
    team.shared_entries.clear()
    team_policy.expire_departing(team)
    team.memberships.all().delete()
    team.dissolved_at = now
    team.save(update_fields=["dissolved_at", "updated_at"])
    messages.success(request, "团队已解散，成员访问与分享链接已撤销。")
    return redirect(f"{reverse('totp:list')}?space=personal")

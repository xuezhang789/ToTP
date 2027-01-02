"""成员视角的权限清单与团队内负责人交接。负责人标签本身不授予权限。"""
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.db.models import Count, Exists, OuterRef, Q
from django.http import Http404
from django.shortcuts import get_object_or_404, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET

from .models import (
    OneTimeLink,
    TeamAccessRequest,
    TeamAsset,
    TeamInvitation,
    TeamMembership,
    TOTPEntry,
)
from .views import _get_team_membership, _page_revision


def _responsibilities(target, *, lock=False):
    assets = TeamAsset.objects.filter(team_id=target.team_id, owners=target.user_id).order_by("pk")
    if lock:
        assets = assets.select_for_update()
    return list(assets.values_list("pk", "name", "updated_at"))


def _departure(target, assets):
    """交接页与离队事务按同一范围核对受影响对象，防止数量相同但对象已替换。"""
    now = timezone.now()
    team = target.team_id
    links = OneTimeLink.active.filter(entry__team=team)
    addressed = Q(audience="user", recipient_user=target.user_id)
    to_cancel = Q(created_by=target.user_id) | addressed
    revoked = sorted(links.filter(to_cancel).values_list("pk", flat=True))
    emails = sorted(links.filter(audience="email").exclude(to_cancel).values_list("pk", flat=True))
    requests = list(target.access_requests.filter(
        state__in=(TeamAccessRequest.State.PENDING, TeamAccessRequest.State.APPROVED),
        ends_at__gt=now,
    ).values_list("pk", "state"))
    invites = list(TeamInvitation.pending(team=team, inviter_id=target.user_id).order_by("pk").values_list("pk", flat=True))
    shares = list(TOTPEntry.objects.filter(
        team__isnull=True, shared_teams=team, user_id=target.user_id,
    ).order_by("pk").values_list("pk", flat=True))
    return {
        "handoff_version": _page_revision(
            target.pk, target.role, target.user.username, assets, revoked, emails, requests, invites, shares,
        ),
        "access_requests": len(requests), "links": {"revoked": len(revoked), "emails": len(emails)},
        "pending": len(invites), "own_shares": len(shares),
    }


def handoff(target, data):
    """由离队事务调用。已负责该资产的人选保留原有标签，其他负责人也不受影响。"""
    items = _responsibilities(target, lock=True)
    if data.get("handoff_version") != _departure(target, items)["handoff_version"]:
        raise ValueError("负责的资产或离队影响已变化，请重新核对后再移除。")
    if not data.get("successor"):
        return {}
    try:
        successor_id = int(data["successor"])
        if not 0 < successor_id < 2**63:
            raise ValueError
    except ValueError:
        raise ValueError("请选择本团队的其他成员。") from None
    successor = TeamMembership.objects.select_for_update().filter(
        team_id=target.team_id, user__is_active=True, pk=successor_id,
    ).exclude(pk=target.pk).first()
    if not successor or not items:
        raise ValueError("接手人或资产已变化，请重新核对。")
    ids = [pk for pk, _, _ in items]
    through = TeamAsset.owners.through
    assigned = set(through.objects.filter(
        teamasset_id__in=ids, user_id=successor.user_id,
    ).values_list("teamasset_id", flat=True))
    through.objects.bulk_create([
        through(teamasset_id=pk, user_id=successor.user_id) for pk in ids if pk not in assigned
    ])
    TeamAsset.objects.filter(team_id=target.team_id, pk__in=ids).update(updated_at=timezone.now())
    return {"successor_user_id": successor.user_id, "transferred_assets": ids}


def _describe_access(target, page):
    groups = target.access_groups.filter(team_id=target.team_id)
    ids = [asset.pk for asset in page]
    counts = dict(
        TOTPEntry.objects.filter(team_id=target.team_id, asset_id__in=ids)
        .values("asset_id").annotate(total=Count("pk")).values_list("asset_id", "total")
    )
    labels = {}
    editors = set()
    for field in ("usable_assets", "editable_assets"):
        for pk, name in groups.filter(**{field + "__in": ids}).values_list(field, "name"):
            labels.setdefault(pk, []).append("成员组 · " + name)
            if field == "editable_assets":
                editors.add(pk)
    now = timezone.now()
    for pk, end in target.access_requests.filter(
        asset_id__in=ids, starts_at__lte=now, ends_at__gt=now, state=TeamAccessRequest.State.APPROVED,
    ).values_list("asset_id", "ends_at"):
        labels.setdefault(pk, []).append("临时授权至 " + timezone.localtime(end).strftime("%m-%d %H:%M"))
    for asset in page:
        asset.codes = counts.get(asset.pk, 0)
        if target.can_manage_entries:
            asset.sources = [target.get_role_display()]
            asset.level = "管理"
            continue
        asset.sources = []
        if asset.access == TeamAsset.Access.ALL:
            asset.sources.append("全员可用")
        if asset.direct_editor or asset.direct_viewer:
            asset.sources.append("单独授权")
        asset.sources.extend(labels.get(asset.pk, ()))
        asset.level = "使用及编辑" if asset.direct_editor or asset.pk in editors else "使用"


@login_required
@never_cache
@require_GET
def member_access(request, team_id, member_id):
    membership = _get_team_membership(request.user, team_id, require_manage=True)
    team = membership.team
    if member_id >= 2**63:
        raise Http404
    target = get_object_or_404(
        TeamMembership.objects.select_related("user").only("role", "team_id", "user__username"),
        team=team, pk=member_id,
    )
    can_remove = target.role != TeamMembership.Role.OWNER and membership.pk != target.pk and (
        membership.role == TeamMembership.Role.OWNER or target.role == TeamMembership.Role.MEMBER
    )
    visible = TeamAsset.objects.visible_to(target.user).filter(team=team).only("name", "access").annotate(
        direct_editor=Exists(target.editable_assets.filter(pk=OuterRef("pk"))),
        direct_viewer=Exists(target.viewable_assets.filter(pk=OuterRef("pk"))),
    ).order_by("name")
    paginator = Paginator(visible, 20)
    page = paginator.get_page(request.GET.get("page"))
    _describe_access(target, page)
    owned = _responsibilities(target)
    shared = TOTPEntry.objects.filter(team__isnull=True, shared_teams=team)
    return render(request, "totp/member_access.html", {
        "membership": membership, "team": team, "target": target, "can_remove": can_remove,
        "groups": target.access_groups.filter(team=team),
        **(_departure(target, owned) if can_remove else {}),
        "page_obj": page, "page_range": paginator.get_elided_page_range(page.number, on_each_side=1, on_ends=1),
        "unassigned": TOTPEntry.objects.filter(team=team, asset__isnull=True).count(),
        "owned": owned, "shared": shared.count(),
        "successors": team.memberships.filter(user__is_active=True).exclude(pk=target.pk)
            .select_related("user").only("user__username").order_by("user__username"),
    })

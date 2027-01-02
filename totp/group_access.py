"""成员组变更先核对范围，再在同一个事务中保存并撤销受影响的分享链接。"""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core import signing
from django.db import IntegrityError, transaction
from django.db.models import Count, Q
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from . import team_policy
from .models import OneTimeLink, TeamAsset, TeamAudit, TeamMemberGroup, log_team_audit
from .views import _get_team_membership, _page_revision

FIELDS = ("members", "usable_assets", "editable_assets")
SALT = "totp.member-group-preview"


def _state(group):
    if not group.pk:
        return {key: [] for key in FIELDS}
    return {
        "members": sorted(group.members.filter(team_id=group.team_id).values_list("pk", flat=True)),
        "usable_assets": sorted(group.usable_assets.filter(
            team_id=group.team_id, access=TeamAsset.Access.SELECTED,
        ).values_list("pk", flat=True)),
        "editable_assets": sorted(group.editable_assets.filter(
            team_id=group.team_id,
        ).exclude(access=TeamAsset.Access.MANAGERS).values_list("pk", flat=True)),
    }


def _selected(data, choices):
    result = {}
    for key in FIELDS:
        raw = set(data.getlist(key))
        if not raw.issubset(choices[key]):
            raise ValueError("成员或资产发生变化，请重新核对授权。")
        result[key] = sorted(int(pk) for pk in raw)
    editors = set(result["editable_assets"])
    result["usable_assets"] = [pk for pk in result["usable_assets"] if pk not in editors]
    return result


def _impact(team, before, after):
    """只撤销权限或成员发生变化的资产的链接。重命名不影响分享。"""
    ids = set()
    for key in ("usable_assets", "editable_assets"):
        old, new = set(before[key]), set(after[key])
        ids |= (old | new) if before["members"] != after["members"] else (old ^ new)
    links = OneTimeLink.active.filter(entry__team=team, entry__asset_id__in=ids)
    return ids, links


def _save(group, actor, name, before, after, affected, links, delete):
    old_name = group.name
    if not delete:
        group.name = name
        group.save()
        for key in FIELDS:
            getattr(group, key).set(after[key])
    now = timezone.now()
    revoked = links.update(revoked_at=now)
    TeamAsset.objects.filter(team=group.team, pk__in=affected).update(updated_at=now)
    log_team_audit(
        group.team, actor, TeamAudit.Action.ASSET_ACCESS,
        old_value=f"成员组 · {old_name}" if old_name else "",
        new_value=f"成员组 · {name}" if not delete else "删除成员组",
        metadata={"group_id": group.pk, "before": before, "after": after, "revoked_links": revoked},
    )
    if delete:
        group.delete()


@login_required
@never_cache
@require_http_methods(["GET", "POST"])
def team_groups(request, team_id):
    if request.method == "GET":
        return _editor(request, team_id)
    try:
        with transaction.atomic():
            return _editor(request, team_id)
    except IntegrityError:
        messages.warning(request, "成员组名称已存在或授权发生变化，请刷新后重试。")
        return redirect("totp:team_groups", team_id)


def _editor(request, team_id):
    post = request.method == "POST"
    membership = _get_team_membership(request.user, team_id, require_manage=True, for_update=post)
    team = membership.team
    if post and (challenge := team_policy.verify_change(request, team, request.get_full_path())):
        return challenge
    groups = team.member_groups.all()
    pk = request.GET.get("group")
    if pk:
        if not pk.isascii() or not pk.isdecimal() or len(pk) > 19 or int(pk) >= 2**63:
            raise Http404
        group = get_object_or_404(groups.select_for_update() if post else groups, pk=int(pk))
    else:
        group = TeamMemberGroup(team=team)
    before = _state(group)
    revision = _page_revision(membership.pk, membership.role, group.pk, group.updated_at, before)
    members = list(team.memberships.select_related("user").only("user__username", "role").order_by("user__username"))
    assets = team.assets.exclude(access=TeamAsset.Access.MANAGERS).only("name", "access", "updated_at")
    assets = list(assets.select_for_update() if post else assets)
    choices = {
        "members": {str(m.pk): m.user.username for m in members},
        "usable_assets": {str(a.pk): a.name for a in assets if a.access == TeamAsset.Access.SELECTED},
        "editable_assets": {str(a.pk): a.name for a in assets},
    }
    context = {
        "team": team, "membership": membership, "group": group, "revision": revision,
        "groups": groups.annotate(size=Count("members", filter=Q(members__team=team))), "members": members, "assets": assets,
        "name": group.name, "selected": before,
    }

    def page(status=200):
        return render(request, "totp/team_groups.html", context, status=status)

    if not post:
        return page()
    data = request.POST
    action = data.get("action")
    delete = action in ("preview_delete", "delete")
    name = group.name if delete else data.get("name", "").strip()
    if data.get("revision") != revision:
        messages.warning(request, "成员组已更新。已载入最新数据，请重新核对。")
        return page(409)
    try:
        if action not in ("preview", "preview_delete", "save", "delete") or (delete and not group.pk):
            raise ValueError("请选择有效的操作。")
        after = _state(TeamMemberGroup()) if delete else _selected(data, choices)
        if not delete:
            context.update(name=name, selected=after)
        if not name or len(name) > 48 or "\0" in name:
            raise ValueError("请输入 1 至 48 个字符的成员组名称。")
        if not delete and groups.exclude(pk=group.pk).filter(name=name).exists():
            raise ValueError("已有同名成员组，请更换名称。")
    except ValueError as error:
        messages.error(request, str(error))
        return page(400)

    affected, links = _impact(team, before, after)
    linked = list(links.order_by("pk").values_list("pk", flat=True))
    people = set(before["members"] + after["members"])
    state = _page_revision(
        revision, delete, name, after, linked,
        [(a.pk, a.name, a.updated_at, a.access) for a in assets if a.pk in affected],
        [(m.pk, m.user.username, m.role) for m in members if m.pk in people],
    )
    if action in ("save", "delete"):
        try:
            if signing.loads(data.get("preview", ""), salt=SALT, max_age=600) != state:
                raise signing.BadSignature()
        except signing.BadSignature:
            messages.warning(request, "预览已失效或范围发生变化，请重新预览。")
            return page(409)
        _save(group, request.user, name, before, after, affected, links, delete)
        message = "成员组已删除。" if delete else "成员组已保存。"
        if revoked := len(linked):
            message += f" 已撤销 {revoked} 条相关分享链接。"
        messages.success(request, message)
        return redirect("totp:team_groups", team_id)

    labels = {"members": "成员", "usable_assets": "仅使用", "editable_assets": "使用及编辑"}
    changes = []
    for key in FIELDS:
        old, new = set(before[key]), set(after[key])
        for title, changed in (("新增", new - old), ("移除", old - new)):
            if changed:
                changes.append((title + labels[key], [choices[key][str(i)] for i in sorted(changed)]))
    context.update(
        preview=signing.dumps(state, salt=SALT), affected=len(affected), links=len(linked),
        delete=delete, changes=changes, affected_names=[a.name for a in assets if a.pk in affected],
    )
    return page()

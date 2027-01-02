from django.contrib import messages
from django.contrib.auth import get_user_model
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.db import IntegrityError, transaction
from django.db.models import Count, Exists, Max, OuterRef, Prefetch, Q
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from . import team_policy
from .details import DETAIL_FIELDS, clean_details
from .models import (
    OneTimeLink,
    TeamAccessRequest,
    TeamAsset,
    TeamAudit,
    TeamMembership,
    TOTPEntry,
    TOTPEntryAudit,
    log_entry_audit,
    log_team_audit,
)
from .views import TEAM_ASSET_NAME_MAX_LENGTH, _get_team_membership, _page_revision

ASSET_BATCH_LIMIT = 200


def _parse_int_list(values, *, limit=ASSET_BATCH_LIMIT):
    ids: list[int] = []
    for item in values or []:
        try:
            value = int(item)
        except (TypeError, ValueError):
            continue
        if 0 < value < 2**63:
            ids.append(value)
    ids = list(dict.fromkeys(ids))
    return ids[:limit]


def _asset_people():
    users = get_user_model().objects.only("username")
    return Prefetch("owners", queryset=users), Prefetch("watchers", queryset=users)


def _display_assets(queryset):
    # 回收站条目仍保留归属。展示与删除接口沿用同一规则。
    return queryset.prefetch_related(*_asset_people()).annotate(
        delete_blocked=~Q(access=TeamAsset.Access.ALL)
        & Exists(TOTPEntry.all_objects.filter(asset_id=OuterRef("pk"))),
    )


def _asset_entries(team, viewer, visible_assets):
    # 资产只接收团队自有密钥。以可见资产 ID 集合筛选，避免逐条重复核对同一资产的权限。
    # 未归属条目同样要在读取时重新检查成员资格，不能仅依赖上一步取得的成员对象。
    membership = TeamMembership.objects.filter(team=team, user=viewer, team__dissolved_at__isnull=True)
    return TOTPEntry.objects.filter(
        Exists(membership), Q(asset__isnull=True) | Q(asset__in=visible_assets), team=team,
    )


@login_required
@never_cache
def team_assets(request, team_id: int):
    membership = _get_team_membership(request.user, team_id, require_manage=False)
    team = membership.team
    q = (request.GET.get("q") or "").strip()
    all_assets = TeamAsset.objects.visible_to(request.user).filter(team=team)
    queryset = all_assets
    if q:
        # 分别匹配人员，避免把负责人、关注人和密钥三张表按组合展开。
        related = TeamAsset.objects.filter(pk=OuterRef("pk"))
        queryset = queryset.filter(
            Q(name__icontains=q)
            | Q(description__icontains=q)
            | Exists(related.filter(owners__username__icontains=q))
            | Exists(related.filter(watchers__username__icontains=q))
        )
    # 先按可见范围取当页 ID，再加载人员和统计，页外资产不参与关联计算。
    paginator = Paginator(queryset.order_by("name").values("pk"), 20)
    page = paginator.get_page(request.GET.get("page"))
    page.object_list = list(
        _display_assets(TeamAsset.objects.filter(pk__in=page.object_list)).annotate(
            entry_count=Count("entries", filter=Q(entries__is_deleted=False)),
            last_change=Max("entries__updated_at", filter=Q(entries__is_deleted=False)),
        ).order_by("name")
    )
    for asset in page:
        asset.delete_revision = _delete_revision(asset, asset.entry_count, asset.last_change)
    entry_summary = _asset_entries(team, request.user, all_assets).aggregate(
        entry_total=Count("id"),
        unassigned_entries=Count("id", filter=Q(asset__isnull=True)),
    )
    return render(
        request,
        "totp/team_assets.html",
        {
            "team": team,
            "membership": membership,
            "can_manage": membership.can_manage_entries,
            "q": q,
            "assets": page.object_list,
            "page_obj": page,
            "page_range": paginator.get_elided_page_range(page.number, on_each_side=1, on_ends=1),
            "asset_summary": {
                "asset_total": all_assets.count() if q else paginator.count,
                "member_total": TeamMembership.objects.filter(team=team).count(),
                "entry_total": entry_summary.get("entry_total") or 0,
                "unassigned_entries": entry_summary.get("unassigned_entries") or 0,
            },
        },
    )


@login_required
@never_cache
@require_GET
def team_asset_options(request, team_id: int):
    membership = _get_team_membership(request.user, team_id, require_manage=True)
    assets = [
        {"id": asset.pk, "name": asset.name, "access": asset.access,
         "version": asset.updated_at.isoformat(), "access_label": asset.get_access_display()}
        for asset in TeamAsset.objects.filter(team=membership.team).only("name", "access", "updated_at").order_by("name")
    ]
    return JsonResponse({"ok": True, "assets": assets})


def _asset_revision(asset):
    return _page_revision(
        asset.pk, asset.updated_at, asset.access, sorted(u.pk for u in asset.owners.all()), sorted(u.pk for u in asset.watchers.all()),
    )


def _delete_revision(asset, count, last_change):
    return _page_revision(_asset_revision(asset), count, last_change)


@login_required
@never_cache
@require_http_methods(["GET", "POST"])
def team_asset_create(request, team_id: int):
    return _asset_form(request, team_id)


@login_required
@never_cache
@require_http_methods(["GET", "POST"])
def team_asset_edit(request, team_id: int, asset_id: int):
    return _asset_form(request, team_id, asset_id)


def _asset_form(request, team_id, asset_id=None):
    membership = _get_team_membership(request.user, team_id, require_manage=True)
    team = membership.team
    members = (
        TeamMembership.objects.filter(team=team).select_related("user")
        .only("role", "user__username").order_by("user__username")
    )
    assets = TeamAsset.objects.filter(team=team).prefetch_related(*_asset_people())
    status = 200
    if request.method == "GET":
        asset = get_object_or_404(assets, pk=asset_id) if asset_id is not None else None
        revision = _asset_revision(asset) if asset else ""
        form = {
            "name": asset.name if asset else "",
            "description": asset.description if asset else "",
            "owners": [str(u.pk) for u in asset.owners.all()] if asset else [],
            "watchers": [str(u.pk) for u in asset.watchers.all()] if asset else [],
            "access": asset.access if asset else team_policy.for_team(team).asset_default,
            "viewers": [str(pk) for pk in asset.viewers.values_list("pk", flat=True)] if asset else [],
            "editors": [str(pk) for pk in asset.editors.values_list("pk", flat=True)] if asset else [],
        }
    else:
        form = {
            "name": request.POST.get("name", "").strip(),
            "description": request.POST.get("description", "").strip(),
            "owners": request.POST.getlist("owners"),
            "watchers": request.POST.getlist("watchers"),
            "access": request.POST.get("access"),
            "viewers": request.POST.getlist("viewers"),
            "editors": request.POST.getlist("editors"),
        }
        revision = request.POST.get("revision")
        # 校验版本、保存人员和记录审计共用事务。冲突时保留草稿，禁止覆盖新版本。
        with transaction.atomic():
            team = _get_team_membership(request.user, team_id, require_manage=True, for_update=True).team
            if challenge := team_policy.verify_change(request, team, request.path):
                return challenge
            asset = assets.select_for_update().filter(pk=asset_id).first() if asset_id is not None else None
            if asset_id is not None and not asset:
                messages.info(request, "资产已被删除，未保存修改。")
                return redirect("totp:team_assets", team_id)
            status = 400
            if form["access"] is None:
                # 旧版本表单没有权限字段，不能隐式向全队开放已有的受限资产。
                form["access"] = asset.access if asset else team_policy.for_team(team).asset_default
                if asset:
                    form["viewers"] = [str(pk) for pk in asset.viewers.values_list("pk", flat=True)]
                    form["editors"] = [str(pk) for pk in asset.editors.values_list("pk", flat=True)]
            if asset and revision is not None and revision != _asset_revision(asset):
                status = 409
            elif form["access"] not in TeamAsset.Access.values:
                messages.error(request, "请选择有效的访问范围。")
            elif not form["name"] or len(form["name"]) > TEAM_ASSET_NAME_MAX_LENGTH:
                messages.error(request, "资产名称不能为空" if not form["name"] else "资产名称过长")
            else:
                try:
                    saved = _save_asset(team, request.user, asset, form, members)
                except ValueError as error:
                    messages.error(request, str(error))
                except IntegrityError:
                    messages.error(request, "已存在同名资产，请更换名称")
                else:
                    if saved is None:
                        messages.info(request, "资产信息未变化。")
                        return redirect("totp:team_asset_detail", team_id, asset.pk)
                    messages.success(request, "资产已更新" if asset else "资产已创建")
                    return redirect("totp:team_asset_detail", team_id, saved.pk)
    return render(request, "totp/team_asset_form.html", {
        "team": team, "membership": membership, "members": members, "asset": asset, "form": form,
        "viewer_groups": asset.viewer_groups.filter(team=team) if asset else (),
        "editor_groups": asset.editor_groups.filter(team=team) if asset else (),
        "access_choices": TeamAsset.Access.choices,
        "revision": revision or (_asset_revision(asset) if asset else ""), "conflict": status == 409,
    }, status=status)


@transaction.atomic
def _save_asset(team, actor, asset, form, members):
    active = dict(members.select_for_update().values_list("pk", "user_id"))
    allowed = set(active.values())
    owners = allowed.intersection(_parse_int_list(form["owners"], limit=None))
    watchers = allowed.intersection(_parse_int_list(form["watchers"], limit=None))
    access = form["access"]
    viewers = set(form["viewers"]) if access == TeamAsset.Access.SELECTED else set()
    editors = set(form["editors"]) if access != TeamAsset.Access.MANAGERS else set()
    if not (editors | viewers).issubset({str(pk) for pk in active}):
        raise ValueError("成员列表已更新，请重新选择权限。")
    editors = {int(pk) for pk in editors}
    viewers = {int(pk) for pk in viewers} - editors
    before = {
        "access": asset.access, "viewers": sorted(asset.viewers.values_list("pk", flat=True)),
        "editors": sorted(asset.editors.values_list("pk", flat=True)),
    } if asset else None
    after = {"access": access, "viewers": sorted(viewers), "editors": sorted(editors)}
    if (asset and asset.name == form["name"] and asset.description == form["description"]
            and before == after
            and owners == {u.pk for u in asset.owners.all()} and watchers == {u.pk for u in asset.watchers.all()}):
        return None
    action = TeamAudit.Action.ASSET_UPDATED if asset else TeamAudit.Action.ASSET_CREATED
    asset = asset or TeamAsset(team=team)
    old_name = asset.name
    asset.name = form["name"]
    asset.access = access
    asset.description = form["description"]
    asset.save()
    asset.owners.set(owners)
    asset.watchers.set(watchers)
    asset.viewers.set(viewers)
    asset.editors.set(editors)
    cancelled_requests = 0
    if before and before["access"] != access:
        # 收紧范围时清除不再适用的授权，以免以后切回时恢复旧权限。
        if access != TeamAsset.Access.SELECTED:
            asset.viewer_groups.clear()
            cancelled_requests = TeamAccessRequest.cancel_open(asset.access_requests, actor)
        if access == TeamAsset.Access.MANAGERS:
            asset.editor_groups.clear()
    if before and old_name != asset.name:
        cancelled_requests += TeamAccessRequest.cancel_open(asset.access_requests, actor, pending_only=True)
        # 已批准的权限继续跟随同一资产，列表与重复申请校验同步使用新名称。原名仍保留在审计中。
        asset.access_requests.filter(
            member__team=team, state=TeamAccessRequest.State.APPROVED, ends_at__gt=timezone.now(),
        ).update(asset_name=asset.name)
    if before and before != after:
        # 旧分享链接绕过成员登录。权限修改与撤销分享在同一事务中完成。
        revoked = OneTimeLink.active.filter(entry__asset=asset).update(revoked_at=timezone.now())
        log_team_audit(
            team, actor, TeamAudit.Action.ASSET_ACCESS, old_value=old_name, new_value=asset.name,
            metadata={"asset_id": asset.pk, "before": before, "after": after, "revoked_links": revoked,
                      "revoked_requests": cancelled_requests},
        )
    log_team_audit(
        team, actor, action, old_value=old_name, new_value=asset.name,
        metadata={"asset_id": asset.pk, "owners": sorted(owners), "watchers": sorted(watchers), **after,
                  **({"revoked_requests": cancelled_requests} if cancelled_requests else {})},
    )
    return asset


def _log_assignment(entries, actor, team, old_name, new_name):
    TOTPEntryAudit.objects.bulk_create([
        TOTPEntryAudit(
            entry_id=pk, actor=actor, action=TOTPEntryAudit.Action.ASSET_CHANGED,
            old_value=old_name, new_value=new_name, metadata={"space": "team", "team_id": team.pk},
        ) for pk in entries
    ], batch_size=200)


@login_required
@never_cache
@require_POST
@transaction.atomic
def team_asset_delete(request, team_id: int, asset_id: int):
    team = _get_team_membership(request.user, team_id, require_manage=True).team
    if challenge := team_policy.verify_change(request, team):
        return challenge
    asset = TeamAsset.objects.select_for_update().filter(team=team, pk=asset_id).first()
    if not asset:
        messages.info(request, "资产已删除，列表已更新。")
        return redirect("totp:team_assets", team_id)
    if asset.access != TeamAsset.Access.ALL and TOTPEntry.all_objects.filter(asset=asset).exists():
        messages.warning(request, "受限资产仍有关联密钥，请先处理关联密钥（含回收站），避免其对全员开放。")
        return redirect("totp:team_asset_detail", team_id, asset_id)
    entries = dict(TOTPEntry.objects.filter(team=team, asset=asset).values_list("pk", "updated_at"))
    revision = _delete_revision(asset, len(entries), max(entries.values(), default=None))
    if request.POST.get("revision", revision) != revision:
        messages.warning(request, "资产或关联密钥已变化，请核对后再删除。")
        return redirect("totp:team_asset_detail", team_id, asset_id)
    _log_assignment(entries, request.user, team, asset.name, "")
    log_team_audit(team, request.user, TeamAudit.Action.ASSET_DELETED, old_value=asset.name,
                   metadata={"asset_id": asset_id, "unassigned": len(entries)})
    asset.delete()
    messages.success(request, f"资产已删除，{len(entries)} 条密钥已保留在团队中。")
    return redirect("totp:team_assets", team_id)


@login_required
@never_cache
def team_asset_detail(request, team_id: int, asset_id: int):
    membership = _get_team_membership(request.user, team_id, require_manage=False)
    team = membership.team
    sync = request.headers.get("X-Requested-With") == "asset-sync"
    if sync and request.headers.get("X-Team-Viewer") != str(request.user.pk):
        raise Http404
    visible = TeamAsset.objects.visible_to(request.user).filter(team=team, pk=asset_id)
    asset = _display_assets(visible).first()
    if not asset:
        if sync:
            return HttpResponse(status=410)
        raise Http404
    # 每侧一页恰好对应一次批量操作。删除确认始终绑定全部关联条目，不能随筛选、翻页而变化。
    source = _asset_entries(team, request.user, visible)
    q = request.GET.get("q", "").strip()[:64]
    assigned = Q(asset_id=asset.pk)
    available = Q(asset_id__isnull=True)
    aggregates = {
        "entry_total": Count("pk", filter=assigned),
        "unassigned_total": Count("pk", filter=available),
        "latest": Max("updated_at", filter=assigned),
    }
    ordered = source.order_by("name", "pk")
    if q:
        match = Q(name__icontains=q)
        ordered = ordered.filter(match)
        aggregates.update(
            assigned_matches=Count("pk", filter=assigned & match),
            available_matches=Count("pk", filter=available & match),
        )
    stats = source.aggregate(**aggregates)
    assigned_count = stats.get("assigned_matches", stats["entry_total"])
    available_count = stats.get("available_matches", stats["unassigned_total"])
    # 统计已包含两侧总数。用同一条 SQL 取两个分页的内容，避免并发改动时重复列出同一条目。
    assigned_page = Paginator(range(assigned_count), ASSET_BATCH_LIMIT).get_page(request.GET.get("assigned_page"))
    available_page = Paginator(range(available_count), ASSET_BATCH_LIMIT).get_page(request.GET.get("available_page"))
    if assigned_page.has_other_pages() or available_page.has_other_pages():
        scope = Q()
        for page, side in ((assigned_page, assigned), (available_page, available)):
            if page.has_other_pages():
                keys = ordered.filter(side).values("pk")[page.start_index() - 1:page.end_index()]
                scope |= Q(pk__in=keys)
            else:
                scope |= side
        ordered = ordered.filter(scope)
    rows = list(ordered.values_list("id", "asset_id", "name", "updated_at", named=True))
    entries, unassigned = [], []
    for entry in rows:
        (entries if entry.asset_id else unassigned).append(entry)
    asset.delete_revision = _delete_revision(asset, stats["entry_total"], stats["latest"])
    can_edit_details = asset.can_edit_details(membership)
    revision = _page_revision(
        membership.pk, membership.role, team.name, asset.delete_revision, asset.delete_blocked,
        can_edit_details, q, stats, assigned_page.number, available_page.number,
        [(e.id, e.asset_id, e.name, e.updated_at) for e in rows],
        [u.username for u in asset.owners.all()], [u.username for u in asset.watchers.all()],
    )
    if sync and request.headers.get("X-Asset-Revision") == revision:
        return HttpResponse(status=204)
    return render(
        request,
        "totp/_asset_detail.html" if sync else "totp/team_asset_detail.html",
        {
            "revision": revision,
            "team": team,
            "membership": membership,
            "can_manage": membership.can_manage_entries,
            "asset": asset,
            "can_edit_details": can_edit_details,
            "q": q,
            "paged": bool(q) or assigned_page.has_other_pages() or available_page.has_other_pages(),
            "assigned_page": assigned_page,
            "available_page": available_page,
            "entries": entries,
            "unassigned_entries": unassigned,
            "detail_summary": {
                "entry_total": stats["entry_total"],
                "unassigned_total": stats["unassigned_total"],
            },
        },
    )


@login_required
@never_cache
@require_http_methods(["GET", "POST"])
def team_asset_entry_edit(request, team_id, asset_id, entry_id):
    if request.method == "POST":
        return _update_asset_entry(request, team_id, asset_id, entry_id)

    # SQLite 在进入 atomic 时即申请写锁。只读请求在取资料的同一条 SQL 中复核
    # 成员身份、角色、资产归属和编辑授权，防止前一步读取后发生离队、降权或撤权。
    membership = _get_team_membership(request.user, team_id)
    entries = TOTPEntry.objects.filter(
        pk=entry_id, team=membership.team, asset_id=asset_id, asset__team=membership.team,
        team__dissolved_at__isnull=True, team__memberships=membership,
        team__memberships__role=membership.role, team__memberships__user=request.user,
    )
    if not membership.can_manage_entries:
        entries = entries.filter(asset__in=TeamAsset.objects.delegated_editable(membership))
    if request.headers.get("X-Requested-With") == "asset-entry-access":
        if request.headers.get("X-Team-Viewer") != str(request.user.pk) or not entries.exists():
            raise Http404
        return HttpResponse(status=204)
    entry = get_object_or_404(entries.select_related("asset").only(
        "name", "updated_at", "asset__name", *DETAIL_FIELDS,
    ))
    details = {key: getattr(entry, key) for key in DETAIL_FIELDS}
    return _render_asset_entry(request, membership, entry.asset, entry, entry.updated_at.isoformat(), details, 200)


@transaction.atomic
def _update_asset_entry(request, team_id, asset_id, entry_id):
    membership = _get_team_membership(request.user, team_id, for_update=True)
    assets = TeamAsset.objects.visible_to(request.user).filter(team=membership.team)
    asset = get_object_or_404(assets.select_for_update(), pk=asset_id)
    if not asset.can_edit_details(membership):
        raise Http404
    entries = TOTPEntry.objects.filter(team=membership.team, asset=asset).only("name", "updated_at", *DETAIL_FIELDS)
    entry = get_object_or_404(entries.select_for_update(), pk=entry_id)
    details = {key: getattr(entry, key) for key in DETAIL_FIELDS}
    submitted = {key: request.POST.get(key, details[key]) for key in DETAIL_FIELDS}
    # 旧表单即使还有字段错误，也不能在修正后带着别人的新版本号再次提交。
    version = request.POST.get("version", "")
    if version != entry.updated_at.isoformat():
        status = 409
    else:
        try:
            cleaned = clean_details(submitted)
        except ValueError as error:
            messages.error(request, str(error))
            status = 400
        else:
            changed = [key for key in DETAIL_FIELDS if cleaned[key] != details[key]]
            if changed:
                entries.filter(pk=entry.pk).update(**cleaned, updated_at=timezone.now())
                meta = {"asset_id": asset.pk, "entry_id": entry.pk, "fields": changed}
                log_entry_audit(entry, request.user, TOTPEntryAudit.Action.DETAILS_UPDATED, metadata=meta)
                log_team_audit(membership.team, request.user, TeamAudit.Action.DETAILS_UPDATED,
                               new_value=entry.name, metadata=meta)
            messages.success(request, "账号资料已保存。")
            return redirect("totp:team_asset_detail", team_id, asset_id)
    return _render_asset_entry(request, membership, asset, entry, version, submitted, status)


def _render_asset_entry(request, membership, asset, entry, version, details, status):
    return render(request, "totp/team_asset_entry_edit.html", {
        "team": membership.team, "membership": membership, "asset": asset, "entry": entry,
        "details": details, "version": version, "conflict": status == 409,
    }, status=status)


@login_required
@never_cache
@require_POST
def team_asset_assign_entries(request, team_id: int, asset_id: int):
    return _change_entries(request, team_id, asset_id, assign=True)


@login_required
@never_cache
@require_POST
def team_asset_remove_entries(request, team_id: int, asset_id: int):
    return _change_entries(request, team_id, asset_id, assign=False)


@transaction.atomic
def _change_entries(request, team_id, asset_id, *, assign):
    ajax = request.headers.get("X-Requested-With") == "fetch"
    if ajax and request.headers.get("X-Team-Viewer") != str(request.user.pk):
        raise Http404
    team = _get_team_membership(request.user, team_id, require_manage=True, for_update=True).team
    if challenge := team_policy.verify_change(request, team, ajax=ajax):
        return challenge
    asset = TeamAsset.objects.select_for_update().filter(team=team, pk=asset_id).first()
    if not asset:
        if ajax:
            raise Http404
        messages.info(request, "资产已被删除，未更改密钥归属。")
        return redirect("totp:team_assets", team_id)

    def result(message, level):
        if ajax:
            return JsonResponse({"ok": level == messages.SUCCESS, "message": message})
        messages.add_message(request, level, message)
        return redirect("totp:team_asset_detail", team_id, asset_id)

    version = asset.updated_at.isoformat()
    if request.POST.get("asset_version", "" if ajax else version) != version:
        return result("资产已变更，请核对后重新选择。", messages.WARNING)
    ids = _parse_int_list(request.POST.getlist("entry_ids"), limit=None)
    if not ids or len(ids) > ASSET_BATCH_LIMIT:
        return result(f"请选择密钥，每次最多处理 {ASSET_BATCH_LIMIT} 条。", messages.ERROR)
    old, new = (None, asset) if assign else (asset, None)
    eligible = TOTPEntry.objects.filter(team=team, asset=old, pk__in=ids)
    # 即使密钥已回到原位置，旧勾选也不能覆盖中途发生的变更。
    changed = [
        pk for pk, stamp in eligible.select_for_update().order_by("pk").values_list("pk", "updated_at")
        if request.POST.get(f"version_{pk}", "" if ajax else stamp.isoformat()) == stamp.isoformat()
    ]
    if changed:
        eligible.filter(pk__in=changed).update(asset=new, updated_at=timezone.now())
        revoked = 0
        if asset.access != TeamAsset.Access.ALL:
            revoked = OneTimeLink.active.filter(entry_id__in=changed).update(revoked_at=timezone.now())
        old_name, new_name = ("", asset.name) if assign else (asset.name, "")
        _log_assignment(changed, request.user, team, old_name, new_name)
        log_team_audit(
            team, request.user, TeamAudit.Action.ASSET_CHANGED, old_value=old_name, new_value=new_name,
            metadata={"asset_id": asset.pk, "entry_ids": changed, "revoked_links": revoked},
        )
    message = f"已{'关联' if assign else '移除'} {len(changed)} 条密钥。" if changed else ""
    if len(changed) < len(ids):
        return result(f"{message}{len(ids) - len(changed)} 条密钥已变更或移除，已跳过。", messages.WARNING)
    return result(message, messages.SUCCESS)

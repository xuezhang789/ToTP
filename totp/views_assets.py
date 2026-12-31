from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import IntegrityError, transaction
from django.db.models import Count, Max, Q
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from .models import TeamAsset, TeamAudit, TeamMembership, TOTPEntry, TOTPEntryAudit, log_team_audit
from .views import TEAM_ASSET_NAME_MAX_LENGTH, _get_team_membership, _page_revision


def _parse_int_list(values, *, limit=200):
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


@login_required
@never_cache
def team_assets(request, team_id: int):
    membership = _get_team_membership(request.user, team_id, require_manage=False)
    team = membership.team
    q = (request.GET.get("q") or "").strip()
    all_assets = TeamAsset.objects.filter(team=team)
    queryset = all_assets.prefetch_related("owners", "watchers")
    if q:
        queryset = queryset.filter(
            Q(name__icontains=q)
            | Q(description__icontains=q)
            | Q(owners__username__icontains=q)
            | Q(watchers__username__icontains=q)
        ).distinct()
    assets = list(
        queryset.annotate(
            entry_count=Count("entries", filter=Q(entries__is_deleted=False), distinct=True),
            last_change=Max("entries__updated_at", filter=Q(entries__is_deleted=False)),
        ).order_by("name")
    )
    for asset in assets:
        asset.delete_revision = _delete_revision(asset, asset.entry_count, asset.last_change)
    entry_summary = TOTPEntry.objects.filter(team=team, is_deleted=False).aggregate(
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
            "assets": assets,
            "asset_summary": {
                "asset_total": all_assets.count(),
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
    assets = list(
        TeamAsset.objects.filter(team=membership.team).order_by("name").values("id", "name")
    )
    return JsonResponse({"ok": True, "assets": assets})


def _asset_revision(asset):
    return _page_revision(
        asset.pk, asset.updated_at, sorted(u.pk for u in asset.owners.all()), sorted(u.pk for u in asset.watchers.all()),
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
    members = TeamMembership.objects.filter(team=team).select_related("user").order_by("user__username")
    assets = TeamAsset.objects.filter(team=team).prefetch_related("owners", "watchers")
    status = 200
    if request.method == "GET":
        asset = get_object_or_404(assets, pk=asset_id) if asset_id is not None else None
        revision = _asset_revision(asset) if asset else ""
        form = {
            "name": asset.name if asset else "",
            "description": asset.description if asset else "",
            "owners": [str(u.pk) for u in asset.owners.all()] if asset else [],
            "watchers": [str(u.pk) for u in asset.watchers.all()] if asset else [],
        }
    else:
        form = {
            "name": request.POST.get("name", "").strip(),
            "description": request.POST.get("description", "").strip(),
            "owners": request.POST.getlist("owners"),
            "watchers": request.POST.getlist("watchers"),
        }
        revision = request.POST.get("revision")
        # 校验版本、保存人员和记录审计共用事务。冲突时保留草稿，禁止覆盖新版本。
        with transaction.atomic():
            _get_team_membership(request.user, team_id, require_manage=True, for_update=True)
            asset = assets.select_for_update().filter(pk=asset_id).first() if asset_id is not None else None
            if asset_id is not None and not asset:
                messages.info(request, "资产已被删除，未保存修改。")
                return redirect("totp:team_assets", team_id)
            status = 400
            if asset and revision is not None and revision != _asset_revision(asset):
                status = 409
            elif not form["name"] or len(form["name"]) > TEAM_ASSET_NAME_MAX_LENGTH:
                messages.error(request, "资产名称不能为空" if not form["name"] else "资产名称过长")
            else:
                try:
                    saved = _save_asset(team, request.user, asset, form, members)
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
        "revision": revision or (_asset_revision(asset) if asset else ""), "conflict": status == 409,
    }, status=status)


@transaction.atomic
def _save_asset(team, actor, asset, form, members):
    allowed = set(members.values_list("user_id", flat=True))
    owners = allowed.intersection(_parse_int_list(form["owners"], limit=None))
    watchers = allowed.intersection(_parse_int_list(form["watchers"], limit=None))
    if (asset and asset.name == form["name"] and asset.description == form["description"]
            and owners == {u.pk for u in asset.owners.all()} and watchers == {u.pk for u in asset.watchers.all()}):
        return None
    action = TeamAudit.Action.ASSET_UPDATED if asset else TeamAudit.Action.ASSET_CREATED
    asset = asset or TeamAsset(team=team)
    old_name = asset.name
    asset.name = form["name"]
    asset.description = form["description"]
    asset.save()
    asset.owners.set(owners)
    asset.watchers.set(watchers)
    log_team_audit(
        team, actor, action, old_value=old_name, new_value=asset.name,
        metadata={"asset_id": asset.pk, "owners": sorted(owners), "watchers": sorted(watchers)},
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
    asset = TeamAsset.objects.select_for_update().filter(team=team, pk=asset_id).first()
    if not asset:
        messages.info(request, "资产已删除，列表已更新。")
        return redirect("totp:team_assets", team_id)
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
    asset = TeamAsset.objects.prefetch_related("owners", "watchers").filter(team=team, pk=asset_id).first()
    if not asset:
        if sync:
            return HttpResponse(status=410)
        raise Http404
    # 同一查询读取两侧列表，避免并发分配时同一条密钥重复显示或暂时消失。
    rows = TOTPEntry.objects.filter(Q(asset=asset) | Q(asset__isnull=True), team=team).only(
        "id", "name", "asset_id", "updated_at",
    ).order_by("name", "pk")
    entries, unassigned = [], []
    for entry in rows:
        (entries if entry.asset_id else unassigned).append(entry)
    asset.delete_revision = _delete_revision(asset, len(entries), max((e.updated_at for e in entries), default=None))
    revision = _page_revision(
        membership.pk, membership.role, team.name, asset.delete_revision,
        [(e.pk, e.asset_id, e.name, e.updated_at) for e in rows],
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
            "entries": entries,
            "unassigned_entries": unassigned,
            "detail_summary": {
                "entry_total": len(entries),
                "unassigned_total": len(unassigned),
            },
        },
    )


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
    if not ids or len(ids) > 200:
        return result("请选择密钥，每次最多处理 200 条。", messages.ERROR)
    old, new = (None, asset) if assign else (asset, None)
    eligible = TOTPEntry.objects.filter(team=team, asset=old, pk__in=ids)
    # 即使密钥已回到原位置，旧勾选也不能覆盖中途发生的变更。
    changed = [
        pk for pk, stamp in eligible.select_for_update().order_by("pk").values_list("pk", "updated_at")
        if request.POST.get(f"version_{pk}", "" if ajax else stamp.isoformat()) == stamp.isoformat()
    ]
    if changed:
        eligible.filter(pk__in=changed).update(asset=new, updated_at=timezone.now())
        old_name, new_name = ("", asset.name) if assign else (asset.name, "")
        _log_assignment(changed, request.user, team, old_name, new_name)
        log_team_audit(team, request.user, TeamAudit.Action.ASSET_CHANGED,
                       old_value=old_name, new_value=new_name, metadata={"asset_id": asset.pk, "entry_ids": changed})
    message = f"已{'关联' if assign else '移除'} {len(changed)} 条密钥。" if changed else ""
    if len(changed) < len(ids):
        return result(f"{message}{len(ids) - len(changed)} 条密钥已变更或移除，已跳过。", messages.WARNING)
    return result(message, messages.SUCCESS)

"""成员申请限时使用验证码，授权仅在已批准的指定时间内有效。"""
from datetime import timedelta

from django import forms
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.db import transaction
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from . import team_policy
from .models import TeamAccessRequest, TeamAsset, TeamAudit, log_team_audit
from .views import _get_team_membership, _page_revision

State = TeamAccessRequest.State
DURATIONS = (
    (15, "15 分钟"), (30, "30 分钟"), (60, "1 小时"), (120, "2 小时"),
    (240, "4 小时"), (480, "8 小时"), (720, "12 小时"), (1440, "24 小时"),
)


class AccessForm(forms.Form):
    asset_name = forms.CharField(max_length=80, label="资产名称")
    starts_at = forms.DateTimeField(required=False, label="开始时间")
    duration = forms.TypedChoiceField(choices=DURATIONS, coerce=int, initial=120, label="授权时长")
    ends_at = forms.DateTimeField(required=False, label="结束时间")
    reason = forms.CharField(max_length=200, label="申请原因")

    def clean_starts_at(self):
        now = timezone.now()
        start = self.cleaned_data["starts_at"] or now
        if start < now - timedelta(minutes=1) or start > now + timedelta(days=30):
            raise forms.ValidationError("请选择当前时间至未来 30 天内的时间。")
        return max(now, start)


def _audit(item, membership, actor):
    # 申请原因只在申请详情中可见，不进入审计导出。
    log_team_audit(
        membership.team, actor, TeamAudit.Action.ASSET_ACCESS, target_user=item.member.user,
        old_value=item.asset_name, new_value="临时授权 · " + item.get_state_display(),
        metadata={
            "request_id": item.pk, "asset_id": item.asset_id, "state": item.state,
            "starts_at": item.starts_at.isoformat(), "ends_at": item.ends_at.isoformat(),
        },
    )


def _request_access(form, membership):
    if membership.can_manage_entries:
        raise Http404
    if not form.is_valid():
        return False
    data = form.cleaned_data
    start = data["starts_at"]
    end = data["ends_at"] or start + timedelta(minutes=data["duration"])
    if not start < end <= start + timedelta(hours=24):
        form.add_error("ends_at", "结束时间应晚于开始时间，且授权时长不能超过 24 小时。")
        return False
    name = data["asset_name"]
    outstanding = membership.access_requests.filter(state__in=(State.PENDING, State.APPROVED))
    if outstanding.filter(asset_name=name, starts_at__lt=end, ends_at__gt=start).exists():
        form.add_error("asset_name", "该时间段已有申请或授权，请先查看记录。")
        return False
    if outstanding.filter(state=State.PENDING, ends_at__gt=timezone.now()).count() >= 10:
        form.add_error(None, "待审批申请已达 10 项，请先撤回不用的申请。")
        return False
    # 不向未获授权的成员枚举资产，也不借提交结果透露该名称是否存在。
    asset = membership.team.assets.filter(name=name, access=TeamAsset.Access.SELECTED).only("pk").first()
    item = membership.access_requests.create(
        asset=asset, asset_name=name, reason=data["reason"], starts_at=start, ends_at=end,
    )
    _audit(item, membership, membership.user)
    return True


def _approval_revision(asset, item, actor):
    return _page_revision(
        actor.pk, actor.role, asset.team_id, asset.pk, asset.name, asset.updated_at, asset.access,
        item.pk, item.member_id, item.member.user.username, item.starts_at, item.ends_at, item.reason,
    )


def _decision(request, membership):
    data = request.POST
    action = data.get("action")
    choices = {"approve": State.APPROVED, "decline": State.DENIED, "revoke": State.REVOKED, "withdraw": State.WITHDRAWN}
    if action not in choices or (action != "withdraw" and not membership.can_manage_entries):
        raise Http404
    key = data.get("request_id", "")
    if not key.isascii() or not key.isdecimal() or len(key) > 19 or int(key) >= 2**63:
        raise Http404
    records = TeamAccessRequest.objects.select_for_update().select_related("member__user").only(
        "asset_id", "asset_name", "reason", "state", "starts_at", "ends_at",
        "member__role", "member__user__username", "member__user__is_active",
    )
    item = get_object_or_404(records, pk=int(key), member__team=membership.team)
    if action == "withdraw":
        if item.member_id != membership.pk:
            raise Http404
    elif action == "approve" and (item.member_id == membership.pk or item.member.can_manage_entries):
        messages.warning(request, "不能为自己或管理员批准临时使用权限。")
        return
    now = timezone.now()
    expected = State.APPROVED if action == "revoke" else State.PENDING
    if item.state != expected or item.ends_at <= now:
        messages.warning(request, "申请已处理或已到期，请查看最新记录。")
        return
    if action == "approve":
        asset = membership.team.assets.select_for_update().filter(
            pk=item.asset_id, name=item.asset_name, access=TeamAsset.Access.SELECTED,
        ).first()
        if not asset or data.get("asset_revision") != _approval_revision(asset, item, membership):
            messages.warning(request, "资产已变化或不支持临时授权，请重新核对。")
            return
        if not item.member.user.is_active:
            messages.warning(request, "该成员账号已停用。")
            return
        now = timezone.now()
        if item.ends_at <= now:
            messages.warning(request, "申请已到期，请让成员重新申请。")
            return
    item.state = choices[action]
    item.decided_by = request.user
    item.decided_at = now
    item.save(update_fields=["state", "decided_by", "decided_at"])
    _audit(item, membership, request.user)
    messages.success(request, f"申请{item.get_state_display()}。")


def _requests_page(request, membership, form, status=200):
    now = timezone.now()
    records = TeamAccessRequest.objects.filter(member__team=membership.team)
    selected_member = None
    if not membership.can_manage_entries:
        records = records.filter(member=membership)
    elif key := request.GET.get("member"):
        if not key.isascii() or not key.isdecimal() or len(key) > 19 or int(key) >= 2**63:
            raise Http404
        selected_member = get_object_or_404(
            membership.team.memberships.select_related("user").only("user__username"), pk=int(key),
        )
        records = records.filter(member=selected_member)
    section = request.GET.get("show")
    if section == "pending":
        records = records.filter(state=State.PENDING, ends_at__gt=now)
    elif section == "granted":
        records = records.filter(state=State.APPROVED, ends_at__gt=now)
    else:
        section = ""
    paginator = Paginator(records.select_related("member__user", "decided_by").only(
        "asset_id", "asset_name", "reason", "state", "starts_at", "ends_at", "decided_at",
        "member__role", "member__user__username", "member__user__is_active", "decided_by__username",
    ), 20)
    page = paginator.get_page(request.GET.get("page"))
    candidates = {}
    if membership.can_manage_entries:
        ids = [item.asset_id for item in page if item.state == State.PENDING and item.ends_at > now]
        candidates = {a.pk: a for a in membership.team.assets.filter(
            pk__in=ids, access=TeamAsset.Access.SELECTED,
        ).only("name", "team_id", "access", "updated_at")}
    for item in page:
        item.pending = item.state == State.PENDING and item.ends_at > now
        item.granted = item.state == State.APPROVED and item.ends_at > now
        item.available = item.granted and item.starts_at <= now
        item.label = item.get_state_display()
        if item.state in (State.APPROVED, State.PENDING) and item.ends_at <= now:
            item.label = "已到期"
        elif item.granted:
            item.label = "生效中" if item.available else "待生效"
        asset = candidates.get(item.asset_id)
        if (item.pending and asset and asset.name == item.asset_name and not item.member.can_manage_entries
                and item.member.user.is_active):
            item.candidate = asset
            item.revision = _approval_revision(asset, item, membership)
    return render(request, "totp/team_requests.html", {
        "team": membership.team, "membership": membership, "form": form, "section": section,
        "selected_member": selected_member,
        "page_obj": page, "page_range": paginator.get_elided_page_range(page.number, on_each_side=1, on_ends=1),
        "zone": timezone.get_current_timezone_name(), "durations": DURATIONS,
    }, status=status)


@login_required
@never_cache
@require_http_methods(["GET", "POST"])
def team_requests(request, team_id):
    if request.method == "GET":
        return _requests_page(request, _get_team_membership(request.user, team_id), AccessForm())
    with transaction.atomic():
        membership = _get_team_membership(request.user, team_id, for_update=True)
        if request.POST.get("action") == "request":
            form = AccessForm(request.POST)
            if not _request_access(form, membership):
                return _requests_page(request, membership, form, status=400)
            messages.success(request, "申请已提交，等待管理员审批。")
        else:
            if membership.can_manage_entries and (challenge := team_policy.verify_change(request, membership.team, request.path)):
                return challenge
            _decision(request, membership)
            if request.GET:
                return redirect(request.get_full_path())
    return redirect("totp:team_requests", team_id)

"""团队共用的分享约束、权限维护与复核周期。"""
from datetime import timedelta

from django import forms
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.db.models import F, Q
from django.http import Http404
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from accounts.privacy import expire_idle_team_sessions

from .models import OneTimeLink, TeamAsset, TeamAudit, TeamMembership, TeamPolicy, log_team_audit

Sharing = TeamPolicy.Sharing


def _minutes(values):
    return [(i, f"{i} 分钟" if i < 60 else f"{i // 60} 小时") for i in values]


class PolicyForm(forms.Form):
    sharing = forms.ChoiceField(label="分享范围", choices=Sharing.choices)
    duration = forms.TypedChoiceField(label="最长有效期", coerce=int, choices=_minutes((5, 10, 30, 60, 720)))
    max_views = forms.TypedChoiceField(label="最多查看次数", coerce=int,
                                       choices=[(i, f"{i} 次") for i in (1, 2, 3, 4, 5, 10)])
    asset_default = forms.ChoiceField(label="新建资产默认权限", choices=TeamAsset.Access.choices)
    idle_minutes = forms.TypedChoiceField(label="空闲锁定上限", coerce=int,
                                           choices=[(0, "沿用个人设置"), *_minutes((1, 5, 10, 15, 30, 60))])
    review_days = forms.TypedChoiceField(label="权限复核周期", coerce=int,
                                         choices=[(0, "关闭提醒"), (30, "30 天"), (90, "90 天"), (180, "180 天")])
    require_reauth = forms.BooleanField(label="敏感操作前确认身份", required=False)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field in self.fields.values():
            field.widget.attrs["class"] = "form-check-input" if isinstance(field, forms.BooleanField) else "form-select"


def for_team(team):
    return getattr(team, "security_policy", None) or TeamPolicy(team_id=team.pk)


def expire_departing(team, user_id=None):
    expire_idle_team_sessions(team, for_team(team).idle_minutes, user_id=user_id)


def review_deadline(policy):
    start = policy.reviewed_at or policy.review_started_at
    return start + timedelta(days=policy.review_days) if start and policy.review_days else None


def verify_change(request, team, destination=None, *, ajax=False):
    from .views import _has_recent_reauth, _reauth_json, _reauth_redirect

    if not _has_recent_reauth(request) and for_team(team).require_reauth:
        if ajax:
            return _reauth_json(request)
        messages.info(request, "团队要求先确认身份，验证后请重新提交本次操作。")
        return _reauth_redirect(request, next_url=destination or reverse("totp:team_home", args=[team.pk]))


def link_allowed(policy, audience, user_id):
    if policy.sharing == Sharing.MEMBERS:
        return audience == "user" and TeamMembership.objects.filter(
            team_id=policy.team_id, user_id=user_id, team__dissolved_at=None,
        ).exists()
    if policy.sharing == Sharing.VERIFIED:
        return audience in ("user", "email")
    return policy.sharing == Sharing.ANY


def valid_existing_link(link):
    if not link.entry.team_id:
        return True
    policy = for_team(link.entry.team)
    return not policy.pk or (
        link.max_views <= policy.max_views
        and link.expires_at <= link.created_at + timedelta(minutes=policy.duration)
        and link_allowed(policy, link.audience, link.recipient_user_id)
    )


def _incompatible(team, data):
    links = OneTimeLink.active.filter(entry__team=team)
    if data["sharing"] == Sharing.OFF:
        return links
    matching = Q(max_views__lte=data["max_views"], expires_at__lte=F("created_at") + timedelta(minutes=data["duration"]))
    if data["sharing"] == Sharing.MEMBERS:
        matching &= Q(audience="user", recipient_user_id__in=team.memberships.values("user_id"))
    elif data["sharing"] == Sharing.VERIFIED:
        matching &= Q(audience__in=("user", "email"))
    return links.exclude(matching)


def _apply(request, team, policy, before, data, revoked):
    now = timezone.now()
    if policy.idle_minutes and (not data["idle_minutes"] or data["idle_minutes"] > policy.idle_minutes):
        expire_idle_team_sessions(team, policy.idle_minutes)
    if data["review_days"] and not policy.review_days:
        policy.review_started_at = now
        policy.reviewed_at = None
    for field, value in data.items():
        setattr(policy, field, value)
    policy.save()
    if revoked:
        OneTimeLink.active.filter(entry__team=team, pk__in=revoked).update(revoked_at=now, updated_at=now)
    changed = [PolicyForm.base_fields[name].label for name, value in data.items() if value != before[name]]
    log_team_audit(team, request.user, TeamAudit.Action.POLICY_CHANGED, new_value="、".join(changed),
                   metadata={"before": before, "after": data, "revoked_links": len(revoked)})
    messages.success(request, f"安全策略已保存，已撤销 {len(revoked)} 条不符合规则的链接。")


@login_required
@never_cache
@require_http_methods(["GET", "POST"])
def manage(request, team_id):
    if request.method == "GET":
        return _settings(request, team_id)
    with transaction.atomic():
        return _settings(request, team_id)


def _settings(request, team_id):
    from .views import _get_team_membership, _has_recent_reauth, _page_revision, _reauth_redirect

    post = request.method == "POST"
    member = _get_team_membership(request.user, team_id, require_manage=True, for_update=post)
    team = member.team
    owner = team.owner_id == request.user.pk and member.role == TeamMembership.Role.OWNER
    policy = for_team(team)
    version = _page_revision(team.pk, member.pk, policy.updated_at)
    current = {key: getattr(policy, key) for key in PolicyForm.base_fields}
    form = PolicyForm(request.POST if post else None, initial=current)
    conflict = False
    preview = ""
    revoked = []
    if post:
        if not owner:
            raise Http404
        if not _has_recent_reauth(request):
            return _reauth_redirect(request, next_url=request.path)
        action = request.POST.get("action")
        if request.POST.get("version") != version:
            conflict = True
            form = PolicyForm(initial=current)
            messages.warning(request, "策略已在其他页面变更，请核对最新设置后再保存。")
        elif action == "review" and policy.review_days:
            policy.reviewed_at = timezone.now()
            policy.save(update_fields=["reviewed_at", "updated_at"])
            log_team_audit(team, request.user, TeamAudit.Action.REVIEWED,
                           new_value=f"{policy.review_days} 天", metadata={"policy_id": policy.pk})
            messages.success(request, "本次权限复核已记录。")
            return redirect("totp:team_policy", team_id)
        elif action != "save":
            raise Http404
        elif form.is_valid():
            data = form.cleaned_data
            if data == current:
                messages.info(request, "策略没有变化。")
                return redirect("totp:team_policy", team_id)
            revoked = list(_incompatible(team, data).order_by("pk").values_list("pk", flat=True))
            preview = _page_revision(version, data, revoked)
            if not revoked or request.POST.get("confirm") == preview:
                _apply(request, team, policy, current, data, revoked)
                return redirect("totp:team_policy", team_id)

    due = review_deadline(policy)
    return render(request, "totp/team_policy.html", {
        "team": team, "membership": member, "form": form, "version": version, "owner": owner,
        "preview": preview, "revoked": revoked, "policy": policy, "due": due,
        "overdue": due and due <= timezone.now(), "verified": _has_recent_reauth(request),
    }, status=409 if conflict else 400 if form.errors and post else 200)

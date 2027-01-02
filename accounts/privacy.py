"""空闲计时仅由明确交互刷新，后台刷新和列表轮询均不续期。"""
from datetime import timedelta

from django.contrib import messages
from django.contrib.auth import logout
from django.contrib.auth.decorators import login_required
from django.contrib.sessions.models import Session
from django.db import transaction
from django.http import HttpResponse, HttpResponseBadRequest
from django.shortcuts import redirect
from django.utils import timezone
from django.views.decorators.http import require_POST

from .models import WorkspacePrivacy


def idle_remaining(user, session):
    privacy = getattr(user, "privacy", None)
    limits = getattr(user, "team_idle_limits", ())
    if privacy and privacy.idle_minutes:
        limits = (*limits, (privacy.idle_minutes, privacy.configured_at))
    if not limits:
        return None
    now = int(timezone.now().timestamp())
    # 每项策略独立起算。新加入的短时限团队不会提前套用到过去，也不会延长旧期限。
    return min(_seconds_left(minutes, since, session, now) for minutes, since in limits)


def _remaining(policy, session):
    if not policy or not policy.idle_minutes:
        return None
    return _seconds_left(policy.idle_minutes, policy.configured_at, session, int(timezone.now().timestamp()))


def _seconds_left(minutes, since, session, now):
    last = max(session.get("interactive_at", 0), int(since.timestamp()))
    return minutes * 60 - max(0, now - last)


def expire_idle_team_sessions(team, previous_minutes, *, user_id=None):
    """放宽时限或结束成员关系时，按变更前的期限清理已过期的设备。"""
    if not previous_minutes:
        return
    # 登录活动以整秒保存。先在数据库中排除仍在新成员起始宽限内的设备，
    # 再按块解码会话，不逐个加载用户、成员关系或设备对象。
    now = timezone.now()
    cutoff = now.replace(microsecond=0) - timedelta(minutes=previous_minutes)
    sessions = (
        Session.objects.select_for_update()
        .filter(
            device__user__totp_team_memberships__team=team,
            device__user__totp_team_memberships__joined_at__lt=cutoff + timedelta(seconds=1),
            expire_date__gt=now,
        )
        .values_list("pk", "session_data")
    )
    if user_id is not None:
        sessions = sessions.filter(device__user_id=user_id)
    store = Session.get_session_store_class()
    decode = store().decode
    cutoff_seconds = int(cutoff.timestamp())
    stale = [
        key for key, data in sessions.iterator(chunk_size=100)
        if decode(data).get("interactive_at", 0) <= cutoff_seconds
    ]
    for offset in range(0, len(stale), 500):
        Session.objects.filter(pk__in=stale[offset:offset + 500]).delete()


def idle_guard(get_response):
    def middleware(request):
        if request.user.is_authenticated:
            personal = getattr(getattr(request.user, "privacy", None), "idle_minutes", 0)
            team = getattr(request.user, "team_idle_minutes", 0) or 0
            request.idle_minutes = min(personal, team) if personal and team else personal or team
            request.idle_left = idle_remaining(request.user, request.session)
            if request.idle_left is not None and request.idle_left <= 0:
                logout(request)
                request.session["login_ended"] = "idle"
            elif (request.idle_left and request.headers.get("Sec-Fetch-User") == "?1"
                  and request.headers.get("Sec-Fetch-Mode") == "navigate"
                  and request.headers.get("Sec-Fetch-Site") == "same-origin"):
                # 点击站内链接时原页面可能在发送交互请求前就被卸载。
                request.session["interactive_at"] = int(timezone.now().timestamp())
                request.idle_left = request.idle_minutes * 60
        return get_response(request)
    return middleware


@login_required
@require_POST
def configure(request):
    minutes = request.POST.get("minutes", "")
    if not minutes.isascii() or not minutes.isdecimal() or len(minutes) > 4 or int(minutes) > 1440:
        return HttpResponseBadRequest("请输入 0 到 1440 之间的整数。")
    now = timezone.now()
    with transaction.atomic():
        policy, _ = WorkspacePrivacy.objects.select_for_update().get_or_create(user=request.user)
        if not policy.idle_minutes:
            # 只在开启锁定时提供统一起点。更改遮罩或时长不代其他设备续期。
            policy.configured_at = now
        elif not int(minutes) or int(minutes) > policy.idle_minutes:
            # 长期未访问的设备还没有机会执行 idle_guard。放宽策略前先按旧策略处理。
            sessions = Session.objects.select_for_update().filter(
                device__user=request.user, expire_date__gt=now,
            ).exclude(pk=request.session.session_key).only("session_data")
            stale = [s.pk for s in sessions.iterator(chunk_size=100) if _remaining(policy, s.get_decoded()) <= 0]
            if stale:
                Session.objects.filter(pk__in=stale).delete()
        policy.mask_codes = request.POST.get("mask") == "1"
        policy.idle_minutes = int(minutes)
        policy.save()
    request.session["interactive_at"] = int(now.timestamp())
    messages.success(request, "隐私设置已更新。")
    return redirect("accounts:profile")


@login_required
@require_POST
def touch(request):
    request.idle_probe = request.POST.get("check") == "1"
    if request.POST.get("viewer") != str(request.user.pk):
        return HttpResponse(status=403)
    left = request.idle_left
    seconds = request.idle_minutes * 60
    if left and not request.idle_probe:
        request.session["interactive_at"] = int(timezone.now().timestamp())
        left = seconds
    return HttpResponse(status=204, headers={
        "X-Idle-Left": left or 0, "X-Idle-Timeout": seconds,
        "X-Mask-Codes": "1" if getattr(getattr(request.user, "privacy", None), "mask_codes", False) else "0",
    })

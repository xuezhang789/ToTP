"""独立窗口版本统计。登录决定上报权限，独立的限域 Cookie 只用于统计去重。"""

import json
import re
import sqlite3
from datetime import timedelta

from django.conf import settings
from django.core.cache.backends.locmem import LocMemCache
from django.db import OperationalError, transaction
from django.db.models import Q
from django.http import HttpResponse
from django.utils import timezone
from django.utils.crypto import constant_time_compare, salted_hmac
from django.views.decorators.http import require_POST

from project import pwa

from .models import LoginDevice, PWADevice
from .pwa_runtime import runtime_changes

Status = PWADevice.Status
Reason = PWADevice.Reason
VERSION = re.compile("[0-9a-f]{20}")
FIELDS = {"viewer", "version", "target", "status", "reason", "checked"}
EVENT_LIMIT = 50
EVENT_TTL = timedelta(days=30)
DEVICE_TTL = timedelta(days=90)
INSTALL_COOKIE = "totp_pwa_install"
INSTALL_AGE = int(DEVICE_TTL.total_seconds())
# 前端按 30 分钟合并，服务端留出计时和网络误差。不同进程最终仍由数据库去重。
HEARTBEAT = timedelta(minutes=29)
_bursts = LocMemCache("pwa-report-bursts", {"MAX_ENTRIES": 4096, "TIMEOUT": 60})


def _installation(request):
    # 仅在上报端点收发。首次并发打开的窗口使用同一不透明值，响应乱序也不会改变身份。
    token = request.get_signed_cookie(INSTALL_COOKIE, default="", max_age=INSTALL_AGE // 3)
    renew = not token
    if renew and INSTALL_COOKIE in request.COOKIES:
        token = request.get_signed_cookie(INSTALL_COOKIE, default="", max_age=INSTALL_AGE)
    if not token:
        token = salted_hmac(
            "accounts.pwa.install-cookie", request.session.session_key, algorithm="sha256",
        ).hexdigest()[:32]
    # 同一浏览器切换账号也不在数据库留下能跨账号比对的安装标识。
    digest = salted_hmac(
        "accounts.pwa.install-account", f"{request.user.pk}:{token}", algorithm="sha256",
    ).hexdigest()
    return digest, token if renew else None


def _valid(data, latest):
    if not isinstance(data, dict) or data.keys() != FIELDS or type(data["checked"]) is not bool:
        return False
    if not all(isinstance(data[key], str) for key in FIELDS - {"checked"}):
        return False
    version, target = data["version"], data["target"]
    status, reason, checked = data["status"], data["reason"], data["checked"]
    if not VERSION.fullmatch(version) or not re.fullmatch("[0-9a-f]{16}", data["viewer"]):
        return False
    if status == Status.CURRENT:
        return not reason and not target and version == latest
    if status == Status.FAILED and reason in (Reason.NETWORK, Reason.RESPONSE, Reason.TIMEOUT):
        return checked and not target
    if not VERSION.fullmatch(target) or version == target:
        return False
    if status == Status.SUCCESS:
        # 只有重新加载后的新页面能确认。此回执的 target 是重载前的版本。
        return not checked and not reason and version == latest
    if status == Status.FAILED and reason == Reason.STALE:
        # 滚动发布期间，处理重载回执的进程也可能仍在运行旧版。
        return not checked and latest in (version, target)
    if target != latest:
        return False
    if status in (Status.DETECTED, Status.RELOADING):
        return checked and not reason
    if status == Status.WAITING:
        return checked and reason in (Reason.BUSY, Reason.NAVIGATION)
    if status == Status.FAILED:
        return reason == Reason.RELOAD and checked
    return False


def _changes(row, data, latest, now, meta):
    version, target = data["version"], data["target"]
    status, reason, checked = data["status"], data["reason"], data["checked"]
    if reason == Reason.STALE and target != latest and (not row or row.target_version != target):
        return {}
    if row and row.version == latest and version != latest:
        # 旧窗口在新页面之后到达的 keepalive 请求不能把已运行版本改回去。
        return {}
    if status == Status.SUCCESS:
        if not row or row.version != target:
            # 缺少此前的来源版本时，只确认当前覆盖率，不虚增自动升级次数。
            status = Status.CURRENT
        target = ""
    if row and row.version == version:
        if status == Status.CURRENT and (not checked or row.status == Status.SUCCESS):
            status, target, reason = row.status, row.target_version, row.reason
        if target and target == row.target_version:
            if status == Status.DETECTED and row.status in (Status.WAITING, Status.RELOADING):
                return {}
            if now - row.updated_at < timedelta(seconds=15) and (
                (row.status == Status.RELOADING and status == Status.WAITING)
                or (row.status == Status.FAILED and status in (Status.DETECTED, Status.RELOADING))
            ):
                return {}
    state = {"version": version, "status": status, "target_version": target, "reason": reason}
    changes = {}
    if not row or any(getattr(row, k) != v for k, v in state.items()):
        changes.update(state, updated_at=now)
        if status == Status.SUCCESS:
            changes["last_success_at"] = now
    if checked and (not row or changes or not row.last_checked_at or now - row.last_checked_at >= HEARTBEAT):
        changes["last_checked_at"] = now
    # 补充设备信息不代表版本发生变化，不改状态时间，也不产生升级事件。
    changes.update(runtime_changes(row, meta))
    if not row:
        changes["first_seen_at"] = now
    if not row or changes or now - row.last_seen_at >= HEARTBEAT:
        changes["last_seen_at"] = now
    return changes


def _record_event(row, data, now):
    if row.status == Status.CURRENT:
        return
    success = row.status == Status.SUCCESS
    row.events.create(
        version=data["target"] if success else row.version,
        target_version=row.version if success else row.target_version,
        status=row.status, reason=row.reason, created_at=now,
    )
    keep = row.events.order_by("-created_at", "-pk").values("pk")[:EVENT_LIMIT]
    row.events.filter(Q(created_at__lt=now - EVENT_TTL) | ~Q(pk__in=keep)).delete()


def _update_installation(row, device_id, digest, changes, now):
    if row.device_id != device_id:
        changes.update(device_id=device_id, last_seen_at=now)
    if row.install_hash != digest:
        changes["install_hash"] = digest
    if "last_success_at" in changes:
        # 回滚后再发布同一版本，保留期内仅计首次确认。常规升级无需额外发出删除指令。
        previous = row.events.filter(status=Status.SUCCESS, target_version=changes["version"])
        confirmed = previous.values_list("created_at", flat=True).first()
        if confirmed and confirmed >= now - EVENT_TTL:
            changes.pop("last_success_at")
            changes["status"] = Status.CURRENT
        elif confirmed:
            previous.delete()
    if changes:
        for field, value in changes.items():
            setattr(row, field, value)
        row.save(update_fields=changes)


def _save(request, data, latest, digest):
    devices = LoginDevice.objects.filter(user_id=request.user.pk, session_id=request.session.session_key)
    device = devices.select_related("pwa").only("id", "pwa").first()
    if not device:
        return False
    row = getattr(device, "pwa", None)
    now = timezone.now()
    if (
        row and row.user_id == request.user.pk and row.install_hash == digest
        and row.last_seen_at >= now - DEVICE_TTL
    ):
        changes = _changes(row, data, latest, now, request.META)
        if not changes:
            return True
        if "status" not in changes:
            # 常规心跳最多一次条件更新，不覆盖并发状态变化或重新登录。
            PWADevice.objects.filter(
                pk=row.pk, device_id=device.pk, last_seen_at=row.last_seen_at,
            ).update(**changes)
            return True

    # 首报、重新关联和状态变化进入短事务。SQLite IMMEDIATE 先取写锁再重读。
    with transaction.atomic():
        if not devices.select_for_update().filter(pk=device.pk).exists():
            return False
        rows = PWADevice.objects.select_for_update().filter(user_id=request.user.pk)
        row = rows.filter(device_id=device.pk).first()
        if not row:
            row = rows.filter(install_hash=digest).first()
        elif row.install_hash != digest and rows.filter(install_hash=digest).exists():
            # 同一会话已关联另一条记录，不能凭一个冲突的标记合并两台设备的历史。
            return False
        now = timezone.now()
        if row and row.last_seen_at < now - DEVICE_TTL:
            # 清理任务尚未运行时也不恢复过期的安装历史。
            row.delete()
            row = None
        changes = _changes(row, data, latest, now, request.META)
        if row:
            _update_installation(row, device.pk, digest, changes, now)
        else:
            if not changes:
                return False
            row = PWADevice.objects.create(
                device_id=device.pk, user_id=request.user.pk, install_hash=digest, **changes,
            )
        if "status" in changes:
            _record_event(row, data, now)
    return True


@require_POST
def report(request):
    request.idle_probe = True
    if not settings.PWA_REPORTING_ENABLED:
        return HttpResponse(status=204)
    scope = pwa.report_scope(request)
    if not scope:
        return HttpResponse(status=403)
    if request.content_type != "application/json":
        return HttpResponse(status=415)
    body = request.read(513)
    if len(body) > 512:
        return HttpResponse(status=413)
    try:
        data = json.loads(body.decode())
    except ValueError:
        return HttpResponse(status=400)
    latest = pwa.version()
    if not _valid(data, latest):
        return HttpResponse(status=400)
    if not constant_time_compare(data["viewer"], scope):
        return HttpResponse(status=403)
    # 仅保护统计写入，限流不占用 SQLite 写锁，也不影响正常版本检查。
    if not _bursts.add(scope, 1):
        try:
            if _bursts.incr(scope) > 20:
                return HttpResponse(status=429, headers={"Retry-After": "60"})
        except ValueError:
            _bursts.add(scope, 1)
    digest, cookie = _installation(request)
    try:
        saved = _save(request, data, latest, digest)
    except OperationalError as exc:
        # 忙时让客户端下次正常探测时再试，不为统计在服务端排队重试。
        code = getattr(exc.__cause__, "sqlite_errorcode", 0)
        if (code & 255) not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
            raise
        return HttpResponse(status=503, headers={"Retry-After": "60"})
    response = HttpResponse(status=204)
    if saved and cookie:
        response.set_signed_cookie(
            INSTALL_COOKIE, cookie, max_age=INSTALL_AGE, path=request.path,
            secure=settings.SESSION_COOKIE_SECURE or request.is_secure(), httponly=True, samesite="Strict",
        )
    return response

"""独立窗口的版本观测。与 /sw.js 匿名探测分离，不续期，不接受设备标识或用户名。"""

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
from django.utils.crypto import constant_time_compare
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
# 前端按 30 分钟合并，服务端留出计时和网络误差。不同进程最终仍由数据库去重。
HEARTBEAT = timedelta(minutes=29)
_bursts = LocMemCache("pwa-report-bursts", {"MAX_ENTRIES": 4096, "TIMEOUT": 60})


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


def _save(request, data, latest):
    devices = LoginDevice.objects.filter(user_id=request.user.pk, session_id=request.session.session_key)
    device = devices.select_related("pwa").only("id", "pwa").first()
    if not device:
        return
    row = getattr(device, "pwa", None)
    changes = _changes(row, data, latest, timezone.now(), request.META)
    if not changes:
        return
    if "status" not in changes:
        # 常规心跳最多一次条件更新，不与刚到达的升级结果争用状态。
        PWADevice.objects.filter(pk=row.pk, last_seen_at=row.last_seen_at).update(**changes)
        return

    # 只有状态变化才进入短事务。SQLite 使用项目的 IMMEDIATE 模式，先锁定再重读。
    with transaction.atomic():
        if not devices.select_for_update().filter(pk=device.pk).exists():
            return
        row = PWADevice.objects.filter(pk=device.pk).first()
        now = timezone.now()
        changes = _changes(row, data, latest, now, request.META)
        if not changes:
            return
        if row:
            for field, value in changes.items():
                setattr(row, field, value)
            row.save(update_fields=changes)
        else:
            row = PWADevice.objects.create(device_id=device.pk, **changes)
        if "status" in changes:
            _record_event(row, data, now)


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
    try:
        _save(request, data, latest)
    except OperationalError as exc:
        # 忙时让客户端下次正常探测时再试，不为统计在服务端排队重试。
        code = getattr(exc.__cause__, "sqlite_errorcode", 0)
        if (code & 255) not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
            raise
        return HttpResponse(status=503, headers={"Retry-After": "60"})
    return HttpResponse(status=204)

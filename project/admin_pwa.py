"""按最近上报时间展示 PWA 版本和升级记录，仅限已通过后台验证的授权管理员。"""

from django.conf import settings
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Count, F, Q, Value
from django.db.models.functions import Coalesce, NullIf
from django.shortcuts import render
from django.utils import timezone
from django.views.decorators.http import require_GET

from accounts.models import PWADevice, PWAEvent
from accounts.pwa_reports import DEVICE_TTL, EVENT_LIMIT, EVENT_TTL, VERSION

from . import pwa

PAGE_SIZE = 25
RELOAD_ERRORS = (PWADevice.Reason.RELOAD, PWADevice.Reason.STALE)
KIND_LABELS = {**dict(PWADevice.Kind.choices), None: "待识别"}
MODE_LABELS = dict(PWADevice.DisplayMode.choices)


def _percentage(count, total):
    if not total:
        return None
    # 大样本中仍有少量旧版或失败记录时，避免四舍五入后误报 100%。
    if 0 < count * 1000 < total:
        return "<0.1%"
    if 0 < (total - count) * 1000 < total:
        return ">99.9%"
    return f"{count / total:.1%}"


def _summary(devices, events, current, cutoff):
    active = Q(last_seen_at__gte=cutoff)
    counts = devices.aggregate(
        active=Count("pk", filter=active),
        users=Count("user_id", distinct=True, filter=active),
        latest=Count("pk", filter=active & Q(version=current)),
        waiting=Count("pk", filter=active & Q(status=PWADevice.Status.WAITING)),
        failed=Count("pk", filter=active & Q(status=PWADevice.Status.FAILED)),
        inactive=Count("pk", filter=~active),
    )
    counts["older"] = counts["active"] - counts["latest"]
    counts["coverage"] = _percentage(counts["latest"], counts["active"])
    # 仅已加载目标版本的回执代表成功。网络或检测异常不参与重载失败计数。
    success = Q(status=PWADevice.Status.SUCCESS)
    failed = Q(status=PWADevice.Status.FAILED, reason__in=RELOAD_ERRORS)
    counts.update(events.filter(success | failed).aggregate(
        succeeded=Count("pk", filter=success),
        reload_failed=Count("pk", filter=failed),
    ))
    counts["success_rate"] = _percentage(counts["succeeded"], counts["succeeded"] + counts["reload_failed"])
    return counts


@require_GET
def pwa_overview(request, site):
    if not request.user.has_perm("accounts.view_pwadevice"):
        raise PermissionDenied
    request.current_app = site.name
    now = timezone.now()
    cutoff = now - EVENT_TTL
    current = pwa.version()
    # 登录状态与统计保留期独立。即使尚未执行定期清理，也不展示超过保留期的数据。
    retained_since = now - DEVICE_TTL
    devices = PWADevice.objects.filter(last_seen_at__gte=retained_since)
    events = PWAEvent.objects.filter(created_at__gte=cutoff, pwa__last_seen_at__gte=retained_since)
    summary = _summary(devices, events, current, cutoff)

    tab = request.GET.get("tab")
    if tab not in ("versions", "events"):
        tab = "devices"
    scope = request.GET.get("scope")
    if scope not in ("latest", "older", "inactive") or tab != "devices":
        scope = "active"
    search = request.GET.get("q", "").strip()[:150]
    version = request.GET.get("version", "") if tab == "devices" else ""
    status = request.GET.get("status", "")
    kind = request.GET.get("kind", "")
    choices = list(PWADevice.Status.choices)
    device = None
    # 仅投影展示所需的字段，避免加载安装标识摘要、用户档案、IP 或会话内容。
    if tab == "events":
        choices = [(value, text) for value, text in choices if value != PWADevice.Status.CURRENT]
        choices.append(("reload_failed", "重载失败"))
        rows = events.annotate(
            runtime_name=F("pwa__runtime_name"), device_kind=F("pwa__device_kind"),
            display_mode=F("pwa__display_mode"),
        ).order_by("-created_at", "-pk")
        key = request.GET.get("device", "")
        if key:
            # 只接受后台列表中的设备行编号。无效编号不应展开为全站记录。
            device = int(key) if key.isascii() and key.isdigit() and len(key) <= 18 else 0
            rows = rows.filter(pwa_id=device)
    else:
        rows = devices.filter(last_seen_at__lt=cutoff) if scope == "inactive" else devices.filter(last_seen_at__gte=cutoff)
        if tab == "versions":
            rows = rows.values("version").annotate(
                devices=Count("pk"), users=Count("user_id", distinct=True),
            ).order_by("-devices", "version")
        else:
            if scope == "latest":
                rows = rows.filter(version=current)
            elif scope == "older":
                rows = rows.exclude(version=current)
            if version:
                rows = rows.filter(version=version) if VERSION.fullmatch(version) else rows.none()
            rows = rows.only(
                "runtime_name", "device_kind", "display_mode", "version", "status", "reason",
                "first_seen_at", "last_seen_at", "last_checked_at", "last_success_at",
            ).order_by("-last_seen_at", "-pk")

    if tab != "versions":
        # 升级记录与明细共用最近一次设备识别结果。历史数据只在缺少运行环境时回退到登录名称。
        prefix = "pwa__" if tab == "events" else ""
        rows = rows.annotate(
            username=F(prefix + "user__username"),
            device_label=Coalesce(
                NullIf("runtime_name", Value("")), NullIf(prefix + "device__name", Value("")), Value("未知设备"),
            ),
        )
        if kind == "unknown":
            rows = rows.filter(device_kind__isnull=True)
        elif kind and kind in KIND_LABELS:
            rows = rows.filter(device_kind=kind)
        else:
            kind = ""
        if search:
            matches = Q(username__icontains=search) | Q(device_label__icontains=search) | Q(version__istartswith=search)
            for value, label in KIND_LABELS.items():
                if search in label:
                    matches |= Q(device_kind=value)
            if tab == "events":
                matches |= Q(target_version__istartswith=search)
            rows = rows.filter(matches)
        if status == "reload_failed" and tab == "events":
            rows = rows.filter(status=PWADevice.Status.FAILED, reason__in=RELOAD_ERRORS)
        elif status in dict(choices):
            rows = rows.filter(status=status)
        else:
            status = ""

    paginator = Paginator(rows, PAGE_SIZE)
    page = paginator.get_page(request.GET.get("page", 1))
    if tab == "versions":
        for row in page:
            row["share"] = _percentage(row["devices"], summary["active"])
    else:
        for row in page:
            row.kind_label = KIND_LABELS.get(row.device_kind)
            row.mode_label = MODE_LABELS.get(row.display_mode)
    return render(request, "admin/pwa.html", {
        **site.each_context(request),
        "title": "PWA 版本管理", "current": current, "summary": summary, "tab": tab,
        "reporting": settings.PWA_REPORTING_ENABLED, "event_limit": EVENT_LIMIT, "version": version[:20],
        "scope": scope, "status": status, "choices": choices, "search": search, "device": device,
        "kind": kind, "kinds": [(k or "unknown", label) for k, label in KIND_LABELS.items()],
        "page": page, "pages": paginator.get_elided_page_range(page.number, on_each_side=1, on_ends=1),
    })

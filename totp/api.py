import logging

from django.contrib.auth.decorators import login_required
from django.core.cache import cache
from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_variables

from .models import TeamMembership, TOTPEntry
from .utils import decrypt_str, totp_code_base32

logger = logging.getLogger(__name__)
DECRYPT_FAILURE_LOG_TTL_SECONDS = 300


def _log_refresh_failure_once(entry_id: int, user_id: int, exc: Exception):
    cache_key = f"totp:api_tokens:decrypt_warn:v1:{user_id}:{entry_id}:{type(exc).__name__}"
    if cache.add(cache_key, 1, DECRYPT_FAILURE_LOG_TTL_SECONDS):
        logger.warning(
            "failed to refresh totp token for entry_id=%s user_id=%s: %s",
            entry_id,
            user_id,
            type(exc).__name__,
        )


@login_required
@never_cache
@sensitive_variables("items", "secret", "encrypted", "code", "payload")
def api_tokens(request):
    """返回所有 TOTP 条目的当前验证码。"""
    # 其他标签页可能已切换账号，旧页面不能继续接收新会话的验证码。
    viewer = request.headers.get("X-List-Viewer")
    if viewer is not None and viewer != str(request.user.pk):
        return JsonResponse({"items": []}, status=403)
    items = []
    period = 30
    # 与前端倒计时保持一致：计算距离 30 秒周期结束的剩余秒数
    timestamp_ms = int(timezone.now().timestamp() * 1000)
    timestamp = timestamp_ms // 1000
    remaining = period - (timestamp % period)

    space = request.GET.get("space", "")
    by_id = "ids" in request.GET
    role = ""
    if space.startswith("team:"):
        raw_id = space[5:]
        if not raw_id.isdecimal() or len(raw_id) > 19 or int(raw_id) >= 2**63:
            return JsonResponse({"items": []}, status=403)
        role = TeamMembership.objects.filter(
            team_id=int(raw_id), user=request.user, team__dissolved_at=None,
        ).values_list("role", flat=True).first()
        if not role:
            return JsonResponse({"items": []}, status=403)
        queryset = TOTPEntry.objects.in_team(int(raw_id), viewer=request.user, by_id=by_id)
    elif space == "teams":
        queryset = TOTPEntry.objects.team_codes(request.user, by_id=by_id)
    elif space == "personal":
        queryset = TOTPEntry.objects.filter(user=request.user, team__isnull=True)
    elif not space:
        queryset = TOTPEntry.objects.for_user(request.user, by_id=by_id)
    else:
        return JsonResponse({"items": []}, status=400)

    if by_id:
        ids = set()
        for raw in request.GET["ids"].split(","):
            part = raw.strip()
            if part.isdecimal() and len(part) <= 19:
                value = int(part)
                if 0 < value < 2**63:
                    ids.add(value)
        # 个人时间索引适用于翻页，但在未执行 ANALYZE 的大库里，SQLite 也可能用它
        # 扫描用户的全部条目来匹配十个 ID。按主键取当前页，保留上面的授权条件。
        queryset = queryset.filter(id__in=ids).order_by("pk")

    # 每次重新核对可见范围，移入回收站或撤销成员权限后立即生效。
    for entry_id, encrypted in queryset.values_list("pk", "secret_encrypted").iterator(chunk_size=200):
        try:
            secret = decrypt_str(encrypted)
            code, item_remaining = totp_code_base32(
                secret,
                digits=6,
                period=period,
                timestamp=timestamp,
            )
        except Exception as exc:
            _log_refresh_failure_once(entry_id, request.user.id, exc)
            items.append(
                {
                    "id": entry_id,
                    "error": "unavailable",
                }
            )
            continue
        items.append(
            {
                "id": entry_id,
                "code": code,
                "period": period,
                "remaining": item_remaining,
            }
        )

    payload = {"remaining": remaining, "remaining_ms": remaining * 1000 - timestamp_ms % 1000, "items": items}
    if role:
        payload["role"] = role
    response = JsonResponse(payload, json_dumps_params={"separators": (",", ":")})
    response["Cache-Control"] = "no-store"
    response["Pragma"] = "no-cache"
    return response

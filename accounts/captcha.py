"""登录、注册和邮件找回共用的滑动拼图。图片只在本次请求内生成。"""
import logging
import re
import secrets
from datetime import timedelta
from functools import lru_cache
from hashlib import sha256

from django.conf import settings
from django.db import DatabaseError
from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_POST
from go_captcha_py import slide
from go_captcha_py.base.option import RangeVal, Size

from project.utils import client_ip

from .auth_service import database_retry_after
from .models import CaptchaState

logger = logging.getLogger(__name__)
SCENES = {"recovery_login", "login", "signup", "password_reset", "google"}
TOKEN = re.compile(r"[a-f0-9]{48}")
TICKET_TTL = 45
PADDING = 6  # 原图宽度调整为 360，沿用 5/300 的相对容差。
REQUIRED = "安全校验已失效，请重新提交并完成拼图。"


@lru_cache(maxsize=1)
def _generator():
    # 复用包内已解码的背景和模板，每次独立生成缺口、滑块和标识。
    return slide.make_captcha(opts=[
        slide.with_image_size(Size(360, 198)),
        slide.with_range_graph_size(RangeVal(72, 80)),
    ])


def _puzzle():
    data = _generator().generate()
    block = data.get_data()
    image = data.get_master_image()
    width, height = image.get().size
    return block.x, {
        "background": image.to_base64_data(quality=85),
        "piece": data.get_tile_image().to_base64_data(),
        "width": width, "height": height,
        "piece_width": block.width, "top": block.tile_y,
    }


def _key(request, scene, kind, token):
    scope = request.session["captcha_scope"]
    return sha256(f"{scope}:{scene}:{kind}:{token}".encode()).hexdigest()


def _store(key, value, ttl):
    CaptchaState.objects.create(key=key, value=value, expires_at=timezone.now() + timedelta(seconds=ttl))


def _take(key):
    # 只允许实际删除了未过期记录的请求继续，即使两个请求同时读到了相同数据。
    state = CaptchaState.objects.filter(pk=key)
    value = state.values_list("value", flat=True).first()
    if value is not None and state.filter(expires_at__gt=timezone.now()).delete()[0]:
        return value
    return None


def consume(request, scene, ticket):
    """业务入口只接受本会话、本场景签发的一次性凭据。"""
    if not isinstance(ticket, str) or not TOKEN.fullmatch(ticket) or not request.session.get("captcha_scope"):
        return False
    try:
        key = _key(request, scene, "ticket", ticket)
        return bool(CaptchaState.objects.filter(pk=key, expires_at__gt=timezone.now()).delete()[0])
    except DatabaseError:
        logger.exception("滑动验证凭据读取失败")
        return False


def _retry_after(request, operation, scope):
    return database_retry_after(
        (f"rate:{operation}:ip:{client_ip(request)}", 60, 60),
        (f"rate:{operation}:session:{scope}", 15, 60),
    )


def _issue(request, scene):
    previous = request.POST.get("previous", "")
    if TOKEN.fullmatch(previous):
        CaptchaState.objects.filter(pk=_key(request, scene, "puzzle", previous)).delete()
    answer, payload = _puzzle()
    challenge = secrets.token_hex(24)
    ttl = settings.AUTH_CAPTCHA_TTL_SECONDS
    _store(_key(request, scene, "puzzle", challenge), answer, ttl)
    return JsonResponse({**payload, "challenge": challenge, "expires_in": ttl})


def _verify(request, scene):
    challenge = request.POST.get("challenge", "")
    if not TOKEN.fullmatch(challenge):
        return JsonResponse({"error": "expired"}, status=400)
    answer = _take(_key(request, scene, "puzzle", challenge))
    if answer is None:
        return JsonResponse({"error": "expired"}, status=400)
    position = request.POST.get("position", "")
    # 基础滑动模式只有水平方向的输入。按原图像素校验，不信任客户端尺寸或容差。
    if not re.fullmatch(r"[0-9]{1,3}", position) or not slide.validate(int(position), 0, answer, 0, PADDING):
        return JsonResponse({"error": "mismatch"}, status=400)
    ticket = secrets.token_hex(24)
    _store(_key(request, scene, "ticket", ticket), 1, TICKET_TTL)
    return JsonResponse({"ticket": ticket, "expires_in": TICKET_TTL})


@never_cache
@require_POST
@sensitive_post_parameters()
def challenge(request, *, admin_only=False):
    scene = request.POST.get("scene")
    operation = request.POST.get("action")
    if scene not in ({"admin_login"} if admin_only else SCENES) or operation not in ("issue", "verify"):
        return JsonResponse({"error": "invalid_request"}, status=400)
    try:
        scope = request.session.get("captcha_scope")
        if not scope and operation == "verify":
            return JsonResponse({"error": "expired"}, status=400)
        candidate = scope or secrets.token_hex(24)
        delay = _retry_after(request, f"admin:{operation}" if admin_only else operation, candidate)
        if delay:
            return JsonResponse({"error": "rate_limited"}, status=429, headers={"Retry-After": str(delay)})
        # IP 被限流时不为无 Cookie 的请求创建数据库会话。
        if not scope:
            request.session["captcha_scope"] = candidate
        return _issue(request, scene) if operation == "issue" else _verify(request, scene)
    except Exception:
        logger.exception("滑动验证服务暂时不可用")
        return JsonResponse({"error": "unavailable"}, status=503)

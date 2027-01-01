from django.conf import settings
from django.contrib.auth import SESSION_KEY, logout

from .devices import update_activity
from .models import GoogleIdentity


def google_session_valid(user, session):
    subject = session.get("google_sub")
    if not subject:
        return True
    identity = getattr(user, "google_identity", None)
    if identity and identity.sub:
        # 时间戳区分同一 sub 的不同绑定，避免解绑后重新关联使旧会话复活。
        version = session.get("google_bound")
        if identity.sub != subject:
            return False
        if isinstance(version, str):
            return version == str(identity.linked_at)
        if not version and not user.has_usable_password():
            return True
        # 旧会话只有秒级时间，无法证明登录晚于本次绑定时，要求重新登录。
        login_at = session.get("google_login_at")
        return identity.linked_at is not None and isinstance(login_at, int) and login_at > identity.linked_at.timestamp()
    # 仅旧版 Google 专用会话可以在升级后确认原账号，已解除的绑定不能复活。
    return (
        identity is not None
        and not session.get("google_bound")
        and not user.has_usable_password()
        and not GoogleIdentity.objects.filter(sub=subject).exists()
    )


def google_session_guard(get_response):
    """识别凭据失效的会话，并校验 Google 登录时的绑定。"""
    def middleware(request):
        previous_key = request.session.session_key
        if settings.SESSION_COOKIE_NAME in request.COOKIES:
            # Django 在首次解析 user 时会清空密码已变更的会话，先判断原登录状态。
            if SESSION_KEY in request.session and not request.user.is_authenticated:
                if SESSION_KEY in request.session:
                    request.session.flush()
                request.session["login_ended"] = "session"
            elif request.user.is_authenticated and not google_session_valid(request.user, request.session):
                logout(request)
                request.session["login_ended"] = "google"
            elif previous_key and not request.session.session_key:
                # 远程退出或自然过期后，Django 加载不到原会话。后续登录页需提示并停用自动登录。
                request.session["login_ended"] = "session"
        response = get_response(request)
        update_activity(request, previous_key, response)
        return response

    return middleware

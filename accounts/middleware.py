from django.conf import settings
from django.contrib.auth import SESSION_KEY, logout

from .models import GoogleIdentity


def google_session_guard(get_response):
    """识别凭据失效的会话，并校验 Google 登录时的绑定。"""
    def middleware(request):
        if settings.SESSION_COOKIE_NAME in request.COOKIES:
            subject = request.session.get("google_sub")
            # Django 在首次解析 user 时会清空密码已变更的会话，先判断原登录状态。
            if SESSION_KEY in request.session and not request.user.is_authenticated:
                if SESSION_KEY in request.session:
                    request.session.flush()
                request.session["login_ended"] = "session"
            elif subject and request.user.is_authenticated:
                identity = getattr(request.user, "google_identity", None)
                if identity and identity.sub:
                    # 时间戳区分同一 sub 的不同绑定，避免解绑后重新关联使旧会话复活。
                    version = request.session.get("google_bound")
                    valid = identity.sub == subject
                    if isinstance(version, str):
                        valid = valid and version == str(identity.linked_at)
                    elif version or request.user.has_usable_password():
                        # 旧会话只有秒级时间，无法证明登录晚于本次绑定时，要求重新登录。
                        login_at = request.session.get("google_login_at")
                        valid = (
                            valid and identity.linked_at is not None and isinstance(login_at, int)
                            and login_at > identity.linked_at.timestamp()
                        )
                else:
                    # 仅旧版 Google 专用会话可以在升级后确认原账号，已解除的绑定不能复活。
                    valid = (
                        identity is not None
                        and not request.session.get("google_bound")
                        and not request.user.has_usable_password()
                        and not GoogleIdentity.objects.filter(sub=subject).exists()
                    )
                if not valid:
                    logout(request)
                    # 旧会话已清空，只给下一次登录页保留退出原因。
                    request.session["login_ended"] = "google"
        return get_response(request)

    return middleware

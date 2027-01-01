from django.contrib.auth import get_user_model
from django.contrib.auth.backends import ModelBackend


def find_login_user(identifier):
    """后台限流与密码认证使用相同的账号匹配顺序。"""
    model = get_user_model()
    manager = model._default_manager
    try:
        return manager.get_by_natural_key(identifier)
    except model.DoesNotExist:
        try:
            return manager.get(email__iexact=identifier)
        except (model.DoesNotExist, model.MultipleObjectsReturned):
            return None


class UsernameOrEmailBackend(ModelBackend):
    """先匹配完整用户名，找不到时才按邮箱匹配。每次请求只校验一次密码。"""

    def get_user(self, user_id):
        # 会话校验与身份绑定一次读取，避免每次验证码刷新额外查询。
        model = get_user_model()
        try:
            user = model._default_manager.select_related("google_identity", "privacy").get(pk=user_id)
        except model.DoesNotExist:
            return None
        return user if self.user_can_authenticate(user) else None

    def authenticate(self, request, username=None, password=None, **kwargs):
        user_model = get_user_model()
        identifier = username if username is not None else kwargs.get(user_model.USERNAME_FIELD)
        if not isinstance(identifier, str) or not identifier.strip() or not password:
            return None

        user = find_login_user(identifier)
        if user is None:
            # 与 Django ModelBackend 一致，查无此人也执行一次密码哈希。
            user_model().set_password(password)
            return None

        if request is not None:
            request._attempted_login_user = user
        if user.check_password(password) and self.user_can_authenticate(user):
            return user
        return None

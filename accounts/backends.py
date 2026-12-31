from django.contrib.auth import get_user_model
from django.contrib.auth.backends import ModelBackend


class UsernameOrEmailBackend(ModelBackend):
    """先匹配完整用户名，找不到时才按邮箱匹配。每次请求只校验一次密码。"""

    def get_user(self, user_id):
        # 会话校验与身份绑定一次读取，避免每次验证码刷新额外查询。
        model = get_user_model()
        try:
            user = model._default_manager.select_related("google_identity").get(pk=user_id)
        except model.DoesNotExist:
            return None
        return user if self.user_can_authenticate(user) else None

    def authenticate(self, request, username=None, password=None, **kwargs):
        user_model = get_user_model()
        identifier = username if username is not None else kwargs.get(user_model.USERNAME_FIELD)
        if not isinstance(identifier, str) or not identifier.strip() or not password:
            return None

        manager = user_model._default_manager
        try:
            user = manager.get_by_natural_key(identifier)
        except user_model.DoesNotExist:
            try:
                user = manager.get(email__iexact=identifier)
            except (user_model.DoesNotExist, user_model.MultipleObjectsReturned):
                # 与 Django ModelBackend 一致，查无此人也执行一次密码哈希。
                user_model().set_password(password)
                return None

        if user.check_password(password) and self.user_can_authenticate(user):
            return user
        return None

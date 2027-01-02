from datetime import datetime

from django.contrib.auth import get_user_model
from django.contrib.auth.backends import ModelBackend
from django.db import connection
from django.db.models import Aggregate, BooleanField, Func, JSONField, OuterRef, Q, Subquery, Value
from django.db.models.functions import Lower
from django.db.models.lookups import Exact

from totp.models import TeamPolicy


def email_matches(value: str) -> Q:
    """保留原有 iexact 匹配，并在 SQLite 上利用已有的非空邮箱索引。"""
    match = Q(email__iexact=value)
    if connection.vendor != "sqlite" or not value or "\x00" in value:
        return match
    # SQLite 无法将 exclude(email="") 生成的 NOT (email = '') 识别为
    # 0001 迁移的部分索引条件。两边都用数据库 LOWER，避免 Python 改写非 ASCII 字符。
    nonempty = Func("email", template="%(expressions)s <> ''", output_field=BooleanField())
    return match & Q(nonempty, Exact(Lower("email"), Lower(Value(value))))


def find_login_user(identifier):
    """后台限流与密码认证使用相同的账号匹配顺序。"""
    model = get_user_model()
    manager = model._default_manager
    try:
        return manager.get_by_natural_key(identifier)
    except model.DoesNotExist:
        try:
            return manager.get(email_matches(identifier))
        except (model.DoesNotExist, model.MultipleObjectsReturned):
            return None


def _user_with_idle_limits(model, user_id):
    """按团队保留锁定时长与加入时间的对应关系，同一时长只需最早的加入时间。"""
    users = model._default_manager.select_related("google_identity", "privacy")
    limits = TeamPolicy.objects.filter(team__dissolved_at=None, idle_minutes__gt=0).order_by()
    joined = "team__memberships__joined_at"
    if connection.vendor == "sqlite":
        # 只聚合本人的有效策略。设备列表可用同一批数据核对各自的最后交互时间。
        item = Func("idle_minutes", joined, function="JSON_ARRAY", output_field=JSONField())
        policy_rows = (
            limits.filter(team__memberships__user_id=OuterRef("pk"))
            .values("team__memberships__user_id")
            .annotate(items=Aggregate(item, function="JSON_GROUP_ARRAY"))
            .values("items")
        )
        user = users.annotate(_idle_rows=Subquery(policy_rows)).get(pk=user_id)
        rows = (
            (minutes, datetime.fromisoformat(stamp).replace(tzinfo=connection.timezone))
            for minutes, stamp in user._idle_rows or ()
        )
    else:
        user = users.get(pk=user_id)
        rows = limits.filter(team__memberships__user_id=user_id).values_list("idle_minutes", joined)
    earliest = {}
    for minutes, since in rows:
        earliest[minutes] = min(since, earliest.get(minutes, since))
    user.team_idle_limits = tuple(earliest.items())
    user.team_idle_minutes = min(earliest, default=None)
    return user


class UsernameOrEmailBackend(ModelBackend):
    """先匹配完整用户名，找不到时才按邮箱匹配。每次请求只校验一次密码。"""

    def get_user(self, user_id):
        # 会话校验与身份绑定一次读取，避免每次验证码刷新额外查询。
        model = get_user_model()
        try:
            user = _user_with_idle_limits(model, user_id)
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

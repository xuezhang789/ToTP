from django.conf import settings
from django.db import models
from django.utils import timezone


class AuthAudit(models.Model):
    """记录认证相关关键操作，便于统一审计与排障。"""

    class Action(models.TextChoices):
        LOGIN = "login", "登录"
        REAUTH = "reauth", "二次确认"
        LOGOUT = "logout", "退出登录"

    class Method(models.TextChoices):
        PASSWORD = "password", "密码"
        GOOGLE = "google", "Google"
        SESSION = "session", "会话"
        PASSKEY = "passkey", "通行密钥"
        RECOVERY = "recovery", "恢复码"

    class Status(models.TextChoices):
        SUCCESS = "success", "成功"
        FAILED = "failed", "失败"
        BLOCKED = "blocked", "已拦截"
        RATE_LIMITED = "rate_limited", "已限流"

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="auth_audits",
    )
    action = models.CharField(max_length=24, choices=Action.choices, db_index=True)
    method = models.CharField(max_length=24, choices=Method.choices, db_index=True)
    status = models.CharField(max_length=16, choices=Status.choices, db_index=True)
    identifier = models.CharField(max_length=255, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=255, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["user", "created_at"]),
            models.Index(fields=["action", "created_at"]),
            models.Index(fields=["status", "created_at"]),
        ]

    def __str__(self):
        subject = self.user_id or self.identifier or "anonymous"
        return f"{self.get_action_display()} {self.get_status_display()} ({subject})"


class CaptchaState(models.Model):
    """滑动拼图、一次性通行凭据与限流计数。只保存标识摘要、数值和过期时间。"""

    key = models.CharField(max_length=64, primary_key=True)
    value = models.PositiveSmallIntegerField()
    expires_at = models.DateTimeField(db_index=True)


class GoogleIdentity(models.Model):
    """Google 签发的稳定用户标识。邮箱不是绑定键。"""

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL, primary_key=True, related_name="google_identity", on_delete=models.CASCADE
    )
    # 仅迁移时为旧无密码账号预留空记录。删除绑定后不再具备自动补绑资格。
    sub = models.CharField(max_length=255, unique=True, null=True)
    linked_at = models.DateTimeField(default=timezone.now, null=True)


class LoginDevice(models.Model):
    """数据库会话的归属索引。页面只使用独立的记录编号，退出、过期清理时跟随会话删除。"""

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="login_devices")
    session = models.OneToOneField("sessions.Session", on_delete=models.CASCADE, related_name="device")
    method = models.CharField(max_length=24, default=AuthAudit.Method.SESSION)
    name = models.CharField(max_length=80, default="未知设备")
    login_ip = models.GenericIPAddressField(null=True)
    logged_in_at = models.DateTimeField(null=True, default=timezone.now)
    last_active_at = models.DateTimeField(null=True, default=timezone.now)

    class Meta:
        ordering = ["-last_active_at", "-pk"]


class PWADevice(models.Model):
    """按账号保留独立窗口的最近观测。登录设备只关联最近上报的会话。"""

    class Kind(models.TextChoices):
        PHONE = "phone", "手机"
        TABLET = "tablet", "平板"
        DESKTOP = "desktop", "电脑"

    class DisplayMode(models.TextChoices):
        STANDALONE = "standalone", "独立窗口"
        MINIMAL_UI = "minimal-ui", "精简窗口"
        OVERLAY = "window-controls-overlay", "标题栏叠加"

    class Status(models.TextChoices):
        CURRENT = "current", "已上报"
        DETECTED = "detected", "发现新版"
        WAITING = "waiting", "等待更新"
        RELOADING = "reloading", "正在重载"
        SUCCESS = "success", "自动升级成功"
        FAILED = "failed", "更新异常"

    class Reason(models.TextChoices):
        NETWORK = "network", "网络连接异常"
        TIMEOUT = "timeout", "版本检测超时"
        RESPONSE = "response", "版本响应异常"
        RELOAD = "reload", "无法重载页面"
        STALE = "stale", "重载后版本未更新"
        BUSY = "busy", "等待操作结束"
        NAVIGATION = "navigation", "等待切换页面"

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="pwa_devices")
    device = models.OneToOneField(LoginDevice, null=True, on_delete=models.SET_NULL, related_name="pwa")
    # 只存按账号隔离的摘要。升级前的设备等原会话下次上报再绑定，不按机型猜测。
    install_hash = models.CharField(max_length=64, null=True, editable=False)
    # 只保留分类结果。旧记录没有首次上报时间，不能用登录时间或本次升级时间代替。
    runtime_name = models.CharField(max_length=64, null=True, blank=True)
    device_kind = models.CharField(max_length=12, choices=Kind.choices, null=True, blank=True)
    display_mode = models.CharField(max_length=24, choices=DisplayMode.choices, null=True, blank=True)
    first_seen_at = models.DateTimeField(null=True)
    version = models.CharField(max_length=20, db_index=True)
    target_version = models.CharField(max_length=20, blank=True)
    status = models.CharField(max_length=12, choices=Status.choices, default=Status.CURRENT)
    reason = models.CharField(max_length=12, choices=Reason.choices, blank=True)
    last_seen_at = models.DateTimeField(default=timezone.now, db_index=True)
    last_checked_at = models.DateTimeField(null=True)
    last_success_at = models.DateTimeField(null=True)
    updated_at = models.DateTimeField(default=timezone.now)

    class Meta:
        verbose_name = "PWA 版本管理"
        default_permissions = ("view",)
        constraints = [
            models.UniqueConstraint(fields=["user", "install_hash"], name="pwa_user_install_unique"),
        ]


class PWAEvent(models.Model):
    """只保留状态变化。版本方向始终为升级前 → 目标，时间取服务端接收时间。"""

    pwa = models.ForeignKey(PWADevice, on_delete=models.CASCADE, related_name="events", db_index=False)
    version = models.CharField(max_length=20)
    target_version = models.CharField(max_length=20, blank=True)
    status = models.CharField(max_length=12, choices=PWADevice.Status.choices)
    reason = models.CharField(max_length=12, choices=PWADevice.Reason.choices, blank=True)
    created_at = models.DateTimeField(default=timezone.now, db_index=True)

    class Meta:
        default_permissions = ()
        indexes = [models.Index(fields=["pwa", "-created_at", "-id"])]
        constraints = [
            models.UniqueConstraint(
                fields=["pwa", "target_version"], condition=models.Q(status="success"),
                name="pwa_success_per_target",
            ),
        ]


class LoginNotice(models.Model):
    """用户开启新设备邮件提醒后创建，停用时移除。"""

    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="login_notice")


class WorkspacePrivacy(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="privacy")
    mask_codes = models.BooleanField(default=False)
    idle_minutes = models.PositiveSmallIntegerField(default=0)
    configured_at = models.DateTimeField(default=timezone.now)


class Passkey(models.Model):
    """仅保存验证所需的公钥和标识，私钥由用户的认证器保管。"""

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="passkeys")
    name = models.CharField(max_length=60)
    rp_id = models.CharField(max_length=253)
    user_handle = models.BinaryField(max_length=32)
    credential_id = models.CharField(max_length=1400, unique=True)
    public_key = models.BinaryField()
    sign_count = models.PositiveBigIntegerField()
    created_at = models.DateTimeField(default=timezone.now)
    last_used_at = models.DateTimeField(null=True)

    class Meta:
        ordering = ["-created_at", "-pk"]


class RecoveryCode(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="recovery_codes")
    digest = models.CharField(max_length=64, unique=True)
    generation = models.CharField(max_length=64)
    created_at = models.DateTimeField(default=timezone.now)


class AdminTOTP(models.Model):
    """与工作区条目、分享及导出隔离。重新绑定时创建新记录，使旧后台凭据失效。"""

    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="+")
    enabled = models.BooleanField(default=False)
    revision = models.PositiveBigIntegerField(default=1, editable=False)
    secret_encrypted = models.TextField(editable=False)
    last_step = models.PositiveBigIntegerField(editable=False)
    created_at = models.DateTimeField(default=timezone.now)

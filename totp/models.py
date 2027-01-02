"""TOTP 应用的模型定义。"""
from datetime import timedelta

from django.conf import settings
from django.db import models, transaction
from django.db.models import Q
from django.utils import timezone

from project.utils import client_ip

User = settings.AUTH_USER_MODEL


class Team(models.Model):
    """团队空间，支持多个成员共享密钥。"""

    owner = models.ForeignKey(
        User, on_delete=models.CASCADE, related_name="owned_totp_teams"
    )
    name = models.CharField(max_length=80)
    dissolved_at = models.DateTimeField(null=True, blank=True, editable=False)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = (("owner", "name"),)
        verbose_name = "团队"
        verbose_name_plural = verbose_name

    def __str__(self):
        return self.name

    def get_membership(self, user):
        """返回指定用户在团队中的成员记录。"""

        if self.dissolved_at or not user or not getattr(user, "is_authenticated", False):
            return None
        memberships = getattr(self, "_prefetched_memberships", None)
        if memberships is None:
            cache = getattr(self, "_prefetched_objects_cache", None) or {}
            memberships = cache.get("memberships")
        if memberships is not None:
            for membership in memberships:
                if membership.user_id == user.id:
                    return membership
            return None
        return self.memberships.filter(user=user).first()

    def has_member(self, user) -> bool:
        return self.get_membership(user) is not None

    def user_can_manage_entries(self, user) -> bool:
        membership = self.get_membership(user)
        return membership.can_manage_entries if membership else False


class TeamMembership(models.Model):
    """团队成员关系。"""

    class Role(models.TextChoices):
        OWNER = "owner", "拥有者"
        ADMIN = "admin", "管理员"
        MEMBER = "member", "成员"

        @classmethod
        def manager_roles(cls):
            return {cls.OWNER, cls.ADMIN}

    team = models.ForeignKey(
        Team, on_delete=models.CASCADE, related_name="memberships"
    )
    user = models.ForeignKey(
        User, on_delete=models.CASCADE, related_name="totp_team_memberships"
    )
    role = models.CharField(max_length=16, choices=Role.choices, default=Role.MEMBER)
    joined_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = (("team", "user"),)
        verbose_name = "团队成员"
        verbose_name_plural = verbose_name

    def __str__(self):
        return f"{self.user} @ {self.team} ({self.get_role_display()})"

    @property
    def can_manage_entries(self) -> bool:
        return self.role in self.Role.manager_roles()


class TeamInvitation(models.Model):
    """团队邀请，需受邀成员确认后生效。"""

    class Status(models.TextChoices):
        PENDING = "pending", "待确认"
        ACCEPTED = "accepted", "已接受"
        DECLINED = "declined", "已拒绝"
        CANCELLED = "cancelled", "已取消"

    team = models.ForeignKey(
        Team,
        on_delete=models.CASCADE,
        related_name="invitations",
    )
    inviter = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="sent_team_invitations",
    )
    invitee = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="team_invitations",
    )
    role = models.CharField(
        max_length=16,
        choices=TeamMembership.Role.choices,
        default=TeamMembership.Role.MEMBER,
    )
    status = models.CharField(
        max_length=16,
        choices=Status.choices,
        default=Status.PENDING,
        db_index=True,
    )
    message = models.CharField(max_length=200, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    responded_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["team", "invitee"],
                condition=models.Q(status="pending"),
                name="uniq_pending_team_invitation",
            ),
        ]

    def __str__(self):
        return f"{self.inviter} -> {self.invitee} @ {self.team} ({self.get_status_display()})"

    valid_for = timedelta(days=7)

    @classmethod
    def pending(cls, **filters):
        return cls.objects.filter(
            status=cls.Status.PENDING, created_at__gt=timezone.now() - cls.valid_for,
            team__dissolved_at__isnull=True, inviter__is_active=True, **filters,
        )

    @property
    def expires_at(self):
        return self.created_at + self.valid_for

    @property
    def is_pending(self) -> bool:
        return self.status == self.Status.PENDING and self.expires_at > timezone.now()


class TeamAudit(models.Model):
    """记录团队空间的关键操作，便于审计与追踪。"""

    class Action(models.TextChoices):
        POLICY_CHANGED = "policy_changed", "修改安全策略"
        REVIEWED = "access_reviewed", "完成权限复核"
        TEAM_CREATED = "team_created", "创建团队"
        TRANSFERRED = "transferred", "转让团队"
        DISSOLVED = "dissolved", "解散团队"
        ACCOUNT_SHARED = "account_shared", "共享个人账号"
        ACCOUNT_UNSHARED = "account_unshared", "取消账号共享"
        TEAM_RENAMED = "team_renamed", "修改团队名称"
        ASSET_CREATED = "asset_created", "创建资产"
        ASSET_UPDATED = "asset_updated", "更新资产"
        ASSET_ACCESS = "asset_access", "调整资产权限"
        DETAILS_UPDATED = "details_updated", "编辑账号资料"
        ASSET_DELETED = "asset_deleted", "删除资产"
        ASSET_CHANGED = "asset_changed", "调整密钥归属"
        LINK_CREATED = "one_time_link_created", "创建分享链接"
        LINK_REVOKED = "one_time_link_revoked", "撤销分享链接"
        INVITE_SENT = "invite_sent", "发送邀请"
        INVITE_UPDATED = "invite_updated", "更新邀请"
        INVITE_CANCELLED = "invite_cancelled", "取消邀请"
        INVITE_ACCEPTED = "invite_accepted", "接受邀请"
        INVITE_DECLINED = "invite_declined", "拒绝邀请"
        MEMBER_ROLE_CHANGED = "member_role_changed", "成员角色调整"
        MEMBER_REMOVED = "member_removed", "移除成员"
        MEMBER_LEFT = "member_left", "成员退出"
        LINKS_REVOKED_ALL = "links_revoked_all", "撤销全部分享链接"
        LINKS_REVOKE_REMINDER_SENT = "links_revoke_reminder_sent", "提醒成员撤销分享链接"

    team = models.ForeignKey(
        Team,
        on_delete=models.CASCADE,
        related_name="audits",
    )
    actor = models.ForeignKey(
        User,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="totp_team_audits",
    )
    action = models.CharField(max_length=32, choices=Action.choices, db_index=True)
    target_user = models.ForeignKey(
        User,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="totp_team_audits_target",
    )
    old_value = models.CharField(max_length=200, blank=True)
    new_value = models.CharField(max_length=200, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["team", "created_at"], name="totp_teama_team_id_7d6676_idx"),
            models.Index(fields=["team", "action", "created_at"], name="totp_teama_team_id_620bf1_idx"),
            models.Index(fields=["team", "actor"], condition=Q(actor__isnull=False), name="audit_team_actor_idx"),
            models.Index(fields=["team", "target_user"], condition=Q(target_user__isnull=False), name="audit_team_target_idx"),
        ]

    def __str__(self):
        return f"{self.team} {self.get_action_display()} by {self.actor or '系统'}"


def log_team_audit(team: Team, actor, action: str, *, target_user=None, old_value="", new_value="", metadata=None):
    metadata = metadata or {}
    actor_obj = None
    if actor and getattr(actor, "is_authenticated", False):
        actor_obj = actor
    TeamAudit.objects.create(
        team=team,
        actor=actor_obj,
        action=action,
        target_user=target_user,
        old_value=old_value or "",
        new_value=new_value or "",
        metadata=metadata,
    )


class Group(models.Model):
    """用户自定义的分组，用于管理多个 TOTP 条目。"""
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="totp_groups")
    name = models.CharField(max_length=40)
    created_at = models.DateTimeField(default=timezone.now, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = (("user", "name"),)
        indexes = [models.Index(fields=["user", "name"])]
        verbose_name = "分组"
        verbose_name_plural = verbose_name

    def __str__(self):
        return self.name


class TeamAssetQuerySet(models.QuerySet):
    def visible_to(self, user):
        memberships = TeamMembership.objects.filter(user=user, team__dissolved_at=None)
        managers = memberships.filter(role__in=TeamMembership.Role.manager_roles())
        # 用成员关系而非用户标识授权。成员离开团队时级联清理，重新加入不继承。
        grants = memberships.filter(team_id=models.OuterRef("team_id"))
        groups = TeamMemberGroup.objects.filter(
            team_id=models.OuterRef("team_id"), members__team_id=models.F("team_id"),
            members__user=user, team__dissolved_at__isnull=True,
        )
        # 快速读取缓存编译后的 SQL，时间窗口必须在每次执行时由数据库判断。
        temporary = TeamAccessRequest.objects.filter(
            member__user=user, member__team_id=models.OuterRef("team_id"),
            member__team__dissolved_at__isnull=True, asset_id=models.OuterRef("pk"),
            state=TeamAccessRequest.State.APPROVED,
            starts_at__lte=models.functions.Now(), ends_at__gt=models.functions.Now(),
        )
        assigned = (
            models.Exists(temporary)
            | models.Exists(grants.filter(viewable_assets=models.OuterRef("pk")))
            | models.Exists(grants.filter(editable_assets=models.OuterRef("pk")))
            | models.Exists(groups.filter(usable_assets=models.OuterRef("pk")))
            | models.Exists(groups.filter(editable_assets=models.OuterRef("pk")))
        )
        return self.filter(
            Q(team_id__in=managers.values("team_id"))
            | Q(access=TeamAsset.Access.ALL, team_id__in=memberships.values("team_id"))
            | (Q(access=TeamAsset.Access.SELECTED) & assigned)
        )

    def delegated_editable(self, membership):
        """普通成员的资料编辑权限。编辑页、后台复核和保存共用同一规则。"""
        editors = membership.editable_assets.filter(pk=models.OuterRef("pk"))
        groups = membership.access_groups.filter(
            team_id=membership.team_id, editable_assets=models.OuterRef("pk"),
        )
        return self.filter(
            models.Exists(editors) | models.Exists(groups),
            team_id=membership.team_id, team__dissolved_at__isnull=True,
            access__in=(TeamAsset.Access.ALL, TeamAsset.Access.SELECTED),
        )


class TeamAsset(models.Model):
    class Access(models.TextChoices):
        ALL = "all", "全员可用"
        SELECTED = "selected", "指定成员可用"
        MANAGERS = "managers", "仅拥有者和管理员"

    objects = TeamAssetQuerySet.as_manager()
    access = models.CharField(max_length=10, choices=Access.choices, default=Access.ALL)
    viewers = models.ManyToManyField(TeamMembership, related_name="viewable_assets", blank=True)
    editors = models.ManyToManyField(TeamMembership, related_name="editable_assets", blank=True)
    team = models.ForeignKey(Team, on_delete=models.CASCADE, related_name="assets")
    name = models.CharField(max_length=80)
    description = models.TextField(blank=True)
    owners = models.ManyToManyField(User, related_name="totp_team_asset_owners", blank=True)
    watchers = models.ManyToManyField(User, related_name="totp_team_asset_watchers", blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = (("team", "name"),)
        ordering = ["name"]
        indexes = [
            models.Index(fields=["team", "name"], name="totp_teamas_team_id_4cdb14_idx"),
            models.Index(fields=["team", "created_at"], name="totp_teamas_team_id_182e8f_idx"),
        ]

    def __str__(self):
        return f"{self.team}: {self.name}"

    def can_edit_details(self, membership):
        return membership.team_id == self.team_id and (
            membership.can_manage_entries
            or TeamAsset.objects.delegated_editable(membership).filter(pk=self.pk).exists()
        )


class TeamMemberGroup(models.Model):
    """成员组和资产均属于同一团队。用成员关系承接授权，离队时自然移出组。"""

    team = models.ForeignKey(Team, related_name="member_groups", on_delete=models.CASCADE)
    name = models.CharField(max_length=48)
    members = models.ManyToManyField(TeamMembership, related_name="access_groups", blank=True)
    usable_assets = models.ManyToManyField(TeamAsset, related_name="viewer_groups", blank=True)
    editable_assets = models.ManyToManyField(TeamAsset, related_name="editor_groups", blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]
        constraints = [
            models.UniqueConstraint(fields=("team", "name"), name="unique_team_member_group"),
        ]


class TeamAccessRequest(models.Model):
    """仅申请验证码使用权。提交时绑定目标资产，获批后在指定时段内生效。"""

    class State(models.TextChoices):
        PENDING = "pending", "待审批"
        APPROVED = "approved", "已批准"
        DENIED = "denied", "已拒绝"
        REVOKED = "revoked", "已撤销"
        WITHDRAWN = "withdrawn", "已撤回"

    @classmethod
    def cancel_open(cls, records, actor, *, pending_only=False):
        now = timezone.now()
        states = [cls.State.PENDING] if pending_only else [cls.State.PENDING, cls.State.APPROVED]
        return records.filter(state__in=states, ends_at__gt=now).update(
            state=cls.State.REVOKED, decided_by=actor, decided_at=now,
        )

    member = models.ForeignKey(TeamMembership, related_name="access_requests", on_delete=models.CASCADE)
    asset_name = models.CharField(max_length=80)
    asset = models.ForeignKey(TeamAsset, null=True, related_name="access_requests", on_delete=models.CASCADE)
    reason = models.CharField(max_length=200)
    state = models.CharField(max_length=12, choices=State.choices, default=State.PENDING)
    starts_at = models.DateTimeField()
    ends_at = models.DateTimeField()
    created_at = models.DateTimeField(auto_now_add=True)
    decided_by = models.ForeignKey(User, null=True, on_delete=models.SET_NULL, related_name="+")
    decided_at = models.DateTimeField(null=True)

    class Meta:
        ordering = ["-pk"]
        indexes = [
            models.Index(fields=["member", "asset", "state", "ends_at"], name="member_asset_window_idx"),
        ]
        constraints = [
            models.CheckConstraint(condition=Q(ends_at__gt=models.F("starts_at")), name="access_valid_window"),
        ]


def _asset_scope(user):
    visible = TeamAsset.objects.visible_to(user).filter(team_id=models.OuterRef("team_id"), pk=models.OuterRef("asset_id"))
    return Q(asset__isnull=True) | Q(models.Exists(visible))


class ActiveTOTPEntryManager(models.Manager):
    """仅返回未被删除（不在回收站）的密钥对象。"""

    def get_queryset(self):
        return super().get_queryset().filter(is_deleted=False)

    def _team_scope(self, user, *, by_id, team=None):
        if team is None:
            teams = TeamMembership.objects.filter(user=user, team__dissolved_at=None).values("team_id")
            scope = {"team_id__in": teams}
        else:
            scope = {"team": team}
        shared = self.model.shared_teams.through.objects.filter(**scope)
        if by_id:
            # 页面刷新只携带当前页主键，直接按 (条目, 团队) 探测，不生成全团队的共享清单。
            via_share = models.Exists(shared.filter(totpentry_id=models.OuterRef("pk")))
            return (Q(**scope) & _asset_scope(user)) | (Q(team__isnull=True) & Q(via_share))
        if team is not None:
            # 单个团队可以直接按 team_id 定位，整页共用同一组可见资产。
            visible = TeamAsset.objects.visible_to(user).filter(team=team)
            asset_scope = Q(asset__isnull=True) | Q(asset_id__in=visible.values("pk"))
            return (Q(team=team) & asset_scope) | Q(team__isnull=True, pk__in=shared.values("totpentry_id"))

        # 跨团队先用两个外键索引读取候选 ID，避免 OR 导致全站扫描。IN 自然去重，外层仍过滤
        # 已删除项，并对所有团队自有项复核团队和资产范围，即使存在异常的共享关系。
        owned = self.model.all_objects.filter(**scope).values("pk")
        candidates = owned.union(shared.values("totpentry_id"), all=True)
        return Q(pk__in=candidates) & (Q(team__isnull=True) | (Q(**scope) & _asset_scope(user)))

    def in_team(self, team, *, viewer, by_id=False):
        """读取时同时检查成员资格，覆盖团队密钥和共享来的个人密钥。"""
        membership = TeamMembership.objects.filter(team=team, user=viewer, team__dissolved_at__isnull=True)
        return self.get_queryset().filter(
            models.Exists(membership),
            self._team_scope(viewer, team=team, by_id=by_id),
        )

    def team_codes(self, user, *, by_id=False):
        return self.get_queryset().filter(self._team_scope(user, by_id=by_id))

    def for_user(self, user, *, by_id=False):
        """返回本人拥有或经团队授权使用的验证码。"""
        return self.get_queryset().filter(Q(team__isnull=True, user=user) | self._team_scope(user, by_id=by_id))


class AllTOTPEntryManager(models.Manager):
    """返回包含已删除在内的所有密钥对象。"""

    def get_queryset(self):
        return super().get_queryset()

    def for_user(self, user):
        return (
            self.get_queryset()
            .filter(
                Q(team__isnull=True, user=user)
                | (Q(team__isnull=False, team__memberships__user=user, team__dissolved_at__isnull=True)
                   & _asset_scope(user))
            )
            .distinct()
        )


class TOTPEntry(models.Model):
    """存储用户的 TOTP 密钥信息，同时支持回收站机制。"""

    TRASH_RETENTION = timedelta(days=30)

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="totp_entries")
    team = models.ForeignKey(
        Team,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="entries",
    )
    group = models.ForeignKey(
        Group, on_delete=models.SET_NULL, null=True, blank=True, related_name="entries"
    )
    asset = models.ForeignKey(
        TeamAsset,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="entries",
    )
    name = models.CharField(max_length=64)
    service = models.CharField(max_length=64, blank=True, default="")
    account = models.CharField(max_length=128, blank=True, default="")
    website = models.URLField(max_length=240, blank=True, default="")
    tags = models.CharField(max_length=128, blank=True, default="")
    notes = models.TextField(max_length=500, blank=True, default="")
    # 只授权使用验证码。原始密钥、分组及管理权限仍属于个人。
    shared_teams = models.ManyToManyField(Team, related_name="shared_entries", blank=True, editable=False)
    secret_encrypted = models.TextField()
    algorithm = models.CharField(max_length=6, default="SHA1", editable=False)
    digits = models.PositiveSmallIntegerField(default=6, editable=False)
    period = models.PositiveSmallIntegerField(default=30, editable=False)
    created_at = models.DateTimeField(default=timezone.now, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)
    # 回收站相关字段：软删除标记与删除时间
    is_deleted = models.BooleanField(default=False, db_index=True)
    deleted_at = models.DateTimeField(null=True, blank=True, db_index=True)

    # 自定义管理器：objects 只返回正常数据，all_objects 返回全部数据
    objects = ActiveTOTPEntryManager()
    all_objects = AllTOTPEntryManager()

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["user", "name"],
                condition=Q(is_deleted=False, team__isnull=True),
                name="uniq_active_personal_totp_entry",
            ),
            models.UniqueConstraint(
                fields=["team", "name"],
                condition=Q(is_deleted=False, team__isnull=False),
                name="uniq_active_team_totp_entry",
            ),
        ]
        indexes = [
            models.Index(fields=["user", "name", "is_deleted"]),
            models.Index(fields=["user", "created_at"]),
            models.Index(fields=["user", "group", "is_deleted"], name="entry_group_count_idx"),
            # 团队条目也有 user_id，个人列表需限定 team_id 为空。时间相同则按主键翻页。
            models.Index(
                fields=["user", "team", "created_at", "id"],
                condition=Q(is_deleted=False, team__isnull=True), name="entry_personal_recent_idx",
            ),
            # 与按名称分页使用的 LOWER(name)、同名时按最近创建排序保持一致。
            models.Index(
                "user", "team", models.functions.Lower("name"), models.F("created_at").desc(), models.F("id").desc(),
                condition=Q(is_deleted=False, team__isnull=True), name="entry_personal_name_idx",
            ),
            models.Index(
                fields=["user", "team", "deleted_at", "id"],
                condition=Q(is_deleted=True, team__isnull=True), name="trash_personal_time_idx",
            ),
            models.Index(
                fields=["team", "deleted_at", "id"],
                condition=Q(is_deleted=True), name="trash_team_time_idx",
            ),
            models.Index(fields=["user", "is_deleted", "deleted_at"]),
            models.Index(fields=["team", "name", "is_deleted"]),
            models.Index(fields=["team", "created_at"]),
        ]
        verbose_name = "密钥"
        verbose_name_plural = verbose_name

    def __str__(self):
        return self.name

    @property
    def is_team_entry(self) -> bool:
        return self.team_id is not None

    def membership_for(self, user):
        if not self.team_id:
            return None
        return self.team.get_membership(user)

    def user_can_view(self, user) -> bool:
        if user is None or not getattr(user, "is_authenticated", False):
            return False
        if self.team_id:
            return type(self).all_objects.for_user(user).filter(pk=self.pk).exists()
        return self.user_id == user.id

    def user_can_manage(self, user) -> bool:
        if user is None or not getattr(user, "is_authenticated", False):
            return False
        if self.team_id:
            return self.team.user_can_manage_entries(user)
        return self.user_id == user.id

    @classmethod
    def purge_expired_trash(cls, user=None):
        """清理超过 30 天仍在回收站中的密钥。

        参数:
            user: 可选的用户对象，仅清理该用户可访问的回收站。
        """

        cutoff = timezone.now() - cls.TRASH_RETENTION
        qs = cls.all_objects.filter(is_deleted=True, deleted_at__lt=cutoff)
        candidates = qs.values_list("pk", flat=True)
        if user is not None:
            team_ids = TeamMembership.objects.filter(
                user=user,
                team__dissolved_at__isnull=True,
                role__in=TeamMembership.Role.manager_roles(),
            ).values_list(
                "team_id", flat=True
            )
            personal = Q(user=user, team__isnull=True)
            managed = Q(team_id__in=team_ids)
            # 两个范围互斥。分别按删除时间定位过期项，避免 OR 使局部索引失效。
            candidates = candidates.filter(personal).union(candidates.filter(managed), all=True)
            qs = qs.filter(personal | managed)

        # 无过期项时只查主键，不启动写事务。每批重新核对删除时间、状态和团队权限，
        # 避免等待写锁期间已恢复的条目被级联删除。
        batch_size = 200
        while ids := list(candidates[:batch_size]):
            with transaction.atomic():
                qs.filter(pk__in=ids).only("pk").delete()
            if len(ids) < batch_size:
                break

    @property
    def recycle_remaining_days(self):
        """计算回收站剩余天数，便于在模板中展示友好提示。"""

        if not self.is_deleted or not self.deleted_at:
            return None
        elapsed = timezone.now() - self.deleted_at
        remaining_seconds = int(self.TRASH_RETENTION.total_seconds()) - int(elapsed.total_seconds())
        if remaining_seconds <= 0:
            return 0
        # 向上取整，避免出现“还有 0 天”但实际上还有几个小时的情况。
        return (remaining_seconds + 24 * 60 * 60 - 1) // (24 * 60 * 60)


class TOTPEntryAudit(models.Model):
    """记录密钥的关键操作，便于安全审计。"""

    class Action(models.TextChoices):
        CREATED = "created", "创建"
        RENAMED = "renamed", "重命名"
        DETAILS_UPDATED = "details_updated", "编辑账号资料"
        GROUP_CHANGED = "group_changed", "分组调整"
        ASSET_CHANGED = "asset_changed", "资产归属调整"
        TRASHED = "trashed", "移入回收站"
        RESTORED = "restored", "恢复"
        DELETED = "deleted", "永久删除"
        EXPORTED = "exported", "导出"
        OFFLINE_EXPORTED = "offline_exported", "离线包导出"
        ENCRYPTED_EXPORTED = "encrypted_exported", "加密导出"
        ONE_TIME_LINK_CREATED = "one_time_link_created", "创建一次性链接"
        ONE_TIME_LINK_REVOKED = "one_time_link_revoked", "撤销一次性链接"

    entry = models.ForeignKey(
        TOTPEntry,
        on_delete=models.CASCADE,
        related_name="audits",
    )
    actor = models.ForeignKey(
        User,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="totp_audits",
    )
    action = models.CharField(max_length=32, choices=Action.choices)
    old_value = models.CharField(max_length=128, blank=True)
    new_value = models.CharField(max_length=128, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.entry} {self.get_action_display()} by {self.actor or '系统'}"


def log_entry_audit(entry: TOTPEntry, actor, action: str, *, old_value="", new_value="", metadata=None):
    """记录密钥操作。团队审计只同步必要字段，不复制链接、备注或密钥。"""
    metadata = metadata or {}
    actor_obj = None
    if actor and getattr(actor, "is_authenticated", False):
        actor_obj = actor
    TOTPEntryAudit.objects.create(
        entry=entry,
        actor=actor_obj,
        action=action,
        old_value=old_value or "",
        new_value=new_value or "",
        metadata=metadata,
    )
    if entry.team_id and action in (TeamAudit.Action.LINK_CREATED, TeamAudit.Action.LINK_REVOKED, TeamAudit.Action.ASSET_CHANGED):
        details = {"entry_id": entry.pk}
        if action == TeamAudit.Action.ASSET_CHANGED:
            details["entry_name"] = entry.name
            if metadata.get("revoked_links"):
                details["revoked_links"] = metadata["revoked_links"]
        else:
            details["link_id"] = metadata.get("one_time_link_id")
            if metadata.get("audience"):
                details["audience"] = metadata["audience"]
        log_team_audit(entry.team, actor_obj, action, old_value=old_value, new_value=new_value, metadata=details)


class ActiveOneTimeLinkManager(models.Manager):
    """仅返回仍然有效的一次性访问链接。"""

    def get_queryset(self):
        return super().get_queryset().filter(self.model.active_condition(timezone.now()))


class OneTimeLink(models.Model):
    """供临时共享验证码使用的一次性访问链接。"""

    entry = models.ForeignKey(
        TOTPEntry, on_delete=models.CASCADE, related_name="one_time_links"
    )
    created_by = models.ForeignKey(
        User, on_delete=models.CASCADE, related_name="created_one_time_links"
    )
    token_hash = models.CharField(max_length=128, unique=True)
    audience = models.CharField(
        max_length=8, default="anyone", choices=[("anyone", "持有链接"), ("user", "指定用户"), ("email", "验证邮箱")],
    )
    recipient_user = models.ForeignKey(
        User, on_delete=models.SET_NULL, null=True, blank=True, related_name="received_code_links",
    )
    recipient_email = models.EmailField(blank=True, default="")

    expires_at = models.DateTimeField(db_index=True)
    max_views = models.PositiveSmallIntegerField(default=1)
    note = models.CharField(max_length=120, blank=True)
    view_count = models.PositiveSmallIntegerField(default=0)
    first_viewed_at = models.DateTimeField(null=True, blank=True)
    last_viewed_at = models.DateTimeField(null=True, blank=True)
    last_view_ip = models.GenericIPAddressField(null=True, blank=True)
    last_view_user_agent = models.CharField(max_length=256, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = models.Manager()
    active = ActiveOneTimeLinkManager()

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["entry", "expires_at"]),
            models.Index(fields=["created_by", "created_at"]),
        ]

    @property
    def recipient_label(self):
        if self.audience == "user":
            return "本站用户 · " + (self.recipient_user.username if self.recipient_user_id else "账号已删除")
        if self.audience == "email":
            local, _, domain = self.recipient_email.rpartition("@")
            return f"邮箱验证 · {local[:1]}***@{domain}"
        return "持有链接即可查看"

    @staticmethod
    def revoked_condition():
        # 接收账号被删除后，SET_NULL 保留历史记录，但链接无法再使用。
        return Q(revoked_at__isnull=False) | Q(audience="user", recipient_user__isnull=True)

    @classmethod
    def active_condition(cls, now):
        return ~cls.revoked_condition() & Q(
            expires_at__gt=now, view_count__lt=models.F("max_views"), entry__is_deleted=False,
        )

    @property
    def is_revoked(self):
        return self.revoked_at is not None or (self.audience == "user" and self.recipient_user_id is None)

    @property
    def is_active(self) -> bool:
        return (
            self.expires_at > timezone.now()
            and self.view_count < self.max_views
            and not self.entry.is_deleted
            and not self.is_revoked
        )

    def mark_view(self, request=None):
        now = timezone.now()
        if (
            self.view_count >= self.max_views
            or self.expires_at <= now
            or self.is_revoked
        ):
            raise ValueError("link_expired")

        self.view_count += 1
        if self.first_viewed_at is None:
            self.first_viewed_at = now
        self.last_viewed_at = now
        if request is not None:
            self.last_view_ip = _get_client_ip(request)
            ua = request.META.get("HTTP_USER_AGENT", "")
            self.last_view_user_agent = ua[:255]
        self.save(
            update_fields=[
                "view_count",
                "first_viewed_at",
                "last_viewed_at",
                "last_view_ip",
                "last_view_user_agent",
                "updated_at",
            ]
        )

    def invalidate(self):
        """立即设置为失效。"""

        now = timezone.now()
        self.expires_at = now
        self.revoked_at = now
        self.save(update_fields=["expires_at", "revoked_at", "updated_at"])


def _get_client_ip(request):
    value = client_ip(request)
    return value if value != "unknown" else None


class EntryPreference(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    entry = models.ForeignKey(TOTPEntry, on_delete=models.CASCADE, related_name="preferences")
    favorite = models.BooleanField(default=False)
    pinned = models.BooleanField(default=False)
    rank = models.PositiveIntegerField(null=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["user", "entry"], name="unique_personal_entry_preference")
        ]


class SortPreference(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE)
    mode = models.CharField(max_length=8, default="new")


class BackupReceipt(models.Model):
    """记录个人加密备份的状态，不保留文件、账号内容或口令。"""

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="backup_receipts")
    generated_at = models.DateTimeField(default=timezone.now)
    version = models.PositiveSmallIntegerField()
    count = models.PositiveIntegerField()
    skipped = models.PositiveIntegerField()
    digest = models.CharField(max_length=64)
    snapshot = models.JSONField(default=dict)
    saved_at = models.DateTimeField(null=True)
    verified_at = models.DateTimeField(null=True)

    class Meta:
        ordering = ["-pk"]
        indexes = [models.Index(fields=["user", "-id"])]


class SavedView(models.Model):
    """仅持久化筛选条件，打开视图时重新计算当前可见的账号。"""

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="saved_code_views")
    name = models.CharField(max_length=32)
    filters = models.JSONField(default=dict)
    is_default = models.BooleanField(default=False)

    class Meta:
        ordering = ["-is_default", "name"]
        constraints = [
            models.UniqueConstraint(fields=["user", "name"], name="unique_saved_view_name"),
            models.UniqueConstraint(fields=["user"], condition=Q(is_default=True), name="unique_default_view"),
        ]


class TeamPolicy(models.Model):
    """未设置时沿用原有团队规则，由拥有者显式开启附加限制。"""

    class Sharing(models.TextChoices):
        ANY = "any", "允许全部接收方式"
        VERIFIED = "verified", "必须指定本站用户或验证邮箱"
        MEMBERS = "members", "仅限指定的本团队成员"
        OFF = "off", "禁止生成分享链接"

    team = models.OneToOneField(Team, on_delete=models.CASCADE, related_name="security_policy")
    sharing = models.CharField(max_length=10, choices=Sharing.choices, default=Sharing.ANY)
    duration = models.PositiveSmallIntegerField(default=720)
    max_views = models.PositiveSmallIntegerField(default=10)
    asset_default = models.CharField(max_length=10, choices=TeamAsset.Access.choices, default=TeamAsset.Access.ALL)
    require_reauth = models.BooleanField(default=False)
    idle_minutes = models.PositiveSmallIntegerField(default=0)
    review_days = models.PositiveSmallIntegerField(default=0)
    review_started_at = models.DateTimeField(null=True)
    reviewed_at = models.DateTimeField(null=True)
    updated_at = models.DateTimeField(auto_now=True)

"""把原设备外键原值用作独立主键，保留所有既有事件的引用。"""

from django.conf import settings
from django.db import migrations, models
from django.db.models import F, OuterRef, Subquery, Window
from django.db.models.functions import RowNumber


def link_accounts(apps, schema_editor):
    db = schema_editor.connection.alias
    devices = apps.get_model("accounts", "PWADevice").objects.using(db)
    logins = apps.get_model("accounts", "LoginDevice").objects.using(db)
    devices.update(
        user_id=Subquery(logins.filter(pk=OuterRef("pk")).values("user_id")),
        device_id=F("pk"),
    )

    # 每个目标版本只计首次确认。用单条集合查询保留原时间和事件编号。
    events = apps.get_model("accounts", "PWAEvent").objects.using(db)
    duplicates = events.filter(status="success").annotate(
        ordinal=Window(RowNumber(), partition_by=["pwa_id", "target_version"], order_by=["created_at", "pk"]),
    ).filter(ordinal__gt=1)
    events.filter(pk__in=Subquery(duplicates.values("pk"))).delete()


def check_reversible(apps, schema_editor):
    # 原结构只能表示仍与原登录设备一一对应的记录，不能让回滚把数据关联到其他账号。
    devices = apps.get_model("accounts", "PWADevice").objects.using(schema_editor.connection.alias)
    if devices.exclude(device_id=F("pk")).exists():
        raise RuntimeError("存在已退出或重新关联的 PWA 设备，旧结构无法表示，请使用迁移前的备份回滚。")


class Migration(migrations.Migration):
    dependencies = [
        ("accounts", "0014_pwa_runtime_device"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        # 先解除旧主键对登录表的依赖，再重命名普通主键列。
        # 反向迁移时 SQLite 才会同步重命名事件外键指向的列。
        migrations.AlterField(
            model_name="pwadevice", name="device",
            field=models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID"),
        ),
        migrations.RenameField(model_name="pwadevice", old_name="device", new_name="id"),
        migrations.AddField(
            model_name="pwadevice", name="device",
            field=models.OneToOneField(
                null=True, on_delete=models.SET_NULL, related_name="pwa", to="accounts.logindevice",
            ),
        ),
        migrations.AddField(
            model_name="pwadevice", name="install_hash",
            field=models.CharField(editable=False, max_length=64, null=True),
        ),
        migrations.AddField(
            model_name="pwadevice", name="user",
            field=models.ForeignKey(
                null=True, on_delete=models.CASCADE, related_name="pwa_devices", to=settings.AUTH_USER_MODEL,
            ),
        ),
        migrations.RunPython(link_accounts, check_reversible),
        migrations.AlterField(
            model_name="pwadevice", name="user",
            field=models.ForeignKey(
                on_delete=models.CASCADE, related_name="pwa_devices", to=settings.AUTH_USER_MODEL,
            ),
        ),
        migrations.AddConstraint(
            model_name="pwadevice",
            constraint=models.UniqueConstraint(fields=["user", "install_hash"], name="pwa_user_install_unique"),
        ),
        migrations.AddConstraint(
            model_name="pwaevent",
            constraint=models.UniqueConstraint(
                fields=["pwa", "target_version"], condition=models.Q(status="success"), name="pwa_success_per_target",
            ),
        ),
    ]

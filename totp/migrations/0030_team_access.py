from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("totp", "0029_saved_views"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name="TeamMemberGroup",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("name", models.CharField(max_length=48)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                ("members", models.ManyToManyField(blank=True, related_name="access_groups", to="totp.teammembership")),
                ("usable_assets", models.ManyToManyField(blank=True, related_name="viewer_groups", to="totp.teamasset")),
                ("editable_assets", models.ManyToManyField(blank=True, related_name="editor_groups", to="totp.teamasset")),
                ("team", models.ForeignKey(on_delete=models.CASCADE, related_name="member_groups", to="totp.team")),
            ],
            options={
                "ordering": ["name"],
                "constraints": [models.UniqueConstraint(fields=("team", "name"), name="unique_team_member_group")],
            },
        ),
        migrations.CreateModel(
            name="TeamAccessRequest",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("asset_name", models.CharField(max_length=80)),
                ("reason", models.CharField(max_length=200)),
                ("state", models.CharField(max_length=12, choices=[
                    ("pending", "待审批"), ("approved", "已批准"), ("denied", "已拒绝"),
                    ("revoked", "已撤销"), ("withdrawn", "已撤回"),
                ], default="pending")),
                ("starts_at", models.DateTimeField()),
                ("ends_at", models.DateTimeField()),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("decided_at", models.DateTimeField(null=True)),
                ("member", models.ForeignKey(on_delete=models.CASCADE, related_name="access_requests", to="totp.teammembership")),
                ("asset", models.ForeignKey(null=True, on_delete=models.CASCADE, related_name="access_requests", to="totp.teamasset")),
                ("decided_by", models.ForeignKey(null=True, on_delete=models.SET_NULL, related_name="+", to=settings.AUTH_USER_MODEL)),
            ],
            options={
                "ordering": ["-pk"],
                "indexes": [models.Index(fields=["member", "asset", "state", "ends_at"], name="member_asset_window_idx")],
                "constraints": [models.CheckConstraint(condition=models.Q(ends_at__gt=models.F("starts_at")), name="access_valid_window")],
            },
        ),
    ]

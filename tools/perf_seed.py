"""生成优化前版本的合成 SQLite 库，供各版本分别复制、迁移后对比。

从包含历史提交的仓库执行 .venv/bin/python tools/perf_seed.py /tmp/totp-seed
目标目录必须不存在。只在隔离副本运行，固定测试密钥不得用于任何真实数据。
"""

import argparse
import base64
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
from datetime import timedelta
from itertools import batched
from pathlib import Path

BASELINE = "513142318fb3e72614eef22f2cfe5294aae02dd2"
TEST_DATA_KEY = "totp-perf-synthetic-only-v1"


def prepare(directory):
    """只取已跟踪的应用代码，不继承运行中的数据库、环境文件和外部服务配置。"""
    root = Path(__file__).resolve().parents[1]
    if directory.is_relative_to(root):
        raise SystemExit("请指定仓库外的新目录")
    if directory.exists():
        raise SystemExit("输出目录已存在，为防止覆盖，请换用新目录")
    archive = subprocess.check_output(
        [
            "git",
            "archive",
            BASELINE,
            "manage.py",
            "project",
            "accounts",
            "totp",
            "templates",
            "static",
        ],
        cwd=root,
    )
    directory.mkdir(mode=0o700)
    with tarfile.open(fileobj=io.BytesIO(archive)) as snapshot:
        snapshot.extractall(directory, filter="data")

    sys.path.insert(0, str(directory))
    os.environ.clear()
    os.environ.update(DJANGO_SETTINGS_MODULE="project.settings", TOTP_DATA_KEY=TEST_DATA_KEY)
    import django
    from django.conf import settings
    from django.core.management import call_command

    database = directory / "db.sqlite3"
    if (
        settings.BASE_DIR != directory
        or settings.DATABASES["default"]["NAME"] != database
        or database.exists()
    ):
        raise SystemExit("未能确认数据库隔离，停止执行")
    django.setup()
    call_command("migrate", interactive=False, verbosity=0)


def insert(model, rows):
    for batch in batched(rows, 2000):
        model._base_manager.bulk_create(batch)


def seed():
    from django.contrib.auth import get_user_model
    from django.contrib.auth.hashers import make_password
    from django.utils import timezone

    from totp.models import (
        EntryPreference,
        Group,
        OneTimeLink,
        Team,
        TeamAsset,
        TeamAudit,
        TeamMembership,
        TOTPEntry,
    )
    from totp.utils import encrypt_str

    now = timezone.now()
    user = get_user_model()
    users = range(1, 1001)
    teams = range(1, 11)
    assets = range(1, 3001)
    insert(
        user,
        (
            user(
                id=i,
                username=f"perf{i:04}",
                email=f"perf{i:04}@example.invalid",
                password=make_password(None),
            )
            for i in users
        ),
    )
    insert(Team, (Team(id=t, name=f"团队 {t:02}", owner_id=1) for t in teams))
    insert(
        TeamMembership,
        (
            TeamMembership(
                id=(t - 1) * 1000 + u,
                team_id=t,
                user_id=u,
                role={1: "owner", 2: "admin"}.get(u, "member"),
            )
            for t in teams
            for u in users
        ),
    )
    insert(Group, (Group(id=i, name=f"分组 {i:02}", user_id=1) for i in range(1, 21)))
    insert(
        TeamAsset,
        (
            TeamAsset(
                id=i,
                team_id=1 + (i - 1) // 300,
                name=f"资产 {i:04}",
                access=("all", "selected", "managers")[(i - 1) % 3],
            )
            for i in assets
        ),
    )
    for field, uid in ((TeamAsset.owners, 1), (TeamAsset.watchers, 2)):
        insert(field.through, (field.through(teamasset_id=i, user_id=uid) for i in assets))
    for field, uid in ((TeamAsset.viewers, 3), (TeamAsset.editors, 4)):
        insert(
            field.through,
            (
                field.through(teamasset_id=i, teammembership_id=(i - 1) // 300 * 1000 + uid)
                for i in assets
                if i % 3 == 2
            ),
        )

    def entry(i, owner=1, team=None, asset=None, deleted=False):
        value = base64.b32encode(f"synthetic-{i:010}".encode()).decode()
        return TOTPEntry(
            id=i,
            user_id=owner,
            team_id=team,
            asset_id=asset,
            group_id=(i - 1) % 20 + 1 if owner == 1 and not team else None,
            name=f"GitHub perf-{i:06}",
            service="GitHub",
            account=f"perf-{i:06}@example.invalid",
            secret_encrypted=encrypt_str(value),
            created_at=now - timedelta(seconds=(300000 - i) // 5),
            is_deleted=deleted,
            deleted_at=now - timedelta(seconds=300000 - i) if deleted else None,
        )

    # 大户与普通用户分别建模，时间戳每五条相同以覆盖稳定分页。
    insert(TOTPEntry, (entry(i) for i in range(1, 100001)))
    insert(TOTPEntry, (entry(100001 + i, 2 + i // 500) for i in range(31500)))
    insert(
        TOTPEntry, (entry(200001 + i, team=1 + i // 3000, asset=1 + i // 10) for i in range(30000))
    )
    insert(TOTPEntry, (entry(250001 + i, deleted=True) for i in range(10000)))
    insert(TOTPEntry, (entry(260001 + i, team=1 + i // 500, deleted=True) for i in range(5000)))
    insert(
        EntryPreference,
        (
            EntryPreference(entry_id=i, user_id=1, pinned=i % 10000 == 0, favorite=True)
            for i in range(20, 100001, 20)
        ),
    )
    through = TOTPEntry.shared_teams.through
    insert(through, (through(totpentry_id=10 * i + 1, team_id=1 + i % 10) for i in range(10000)))
    insert(
        TeamAudit,
        (
            TeamAudit(
                team_id=1 + i // 5000,
                actor_id=1 + i % 2,
                target_user_id=3 + i % 998,
                action=("asset_updated", "member_role_changed", "account_shared")[i % 3],
            )
            for i in range(50000)
        ),
    )
    # 仅供查询，合成标记不对应任何可兑换的分享令牌。
    insert(
        OneTimeLink,
        (
            OneTimeLink(
                created_by_id=1,
                entry_id=i + 1 if i < 30000 else 200001 + (i - 30000) // 2000 * 3000 + i % 2000,
                token_hash=f"synthetic-{i}",
                note=f"分享 {i}",
                expires_at=now + timedelta(days=-1 if i % 4 == 1 else 1),
                revoked_at=now if i % 4 == 2 else None,
                view_count=int(i % 4 == 3),
            )
            for i in range(50000)
        ),
    )


def mark_seed(directory):
    with (directory / "db.sqlite3").open("rb") as database:
        checksum = hashlib.file_digest(database, "sha256").hexdigest()
    marker = {"sha256": checksum, "baseline": BASELINE}
    (directory / ".perf-seed").write_text(json.dumps(marker) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    output = parser.parse_args().directory.resolve()
    prepare(output)
    from django.db import connection, transaction

    with transaction.atomic():
        seed()
        connection.check_constraints()
    connection.close()
    mark_seed(output)
    print(output / "db.sqlite3")


if __name__ == "__main__":
    main()

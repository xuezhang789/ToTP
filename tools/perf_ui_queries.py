"""只在 perf_seed 合成库副本上检查个人列表、翻页、搜索和当前页验证码刷新。"""

import argparse
import json
import math
import os
import resource
import secrets
import statistics
import sys
import tempfile
import time
from pathlib import Path

from perf_load import (
    PATHS,
    TEST_DATA_KEY,
    client,
    database_info,
    first_entry,
    request,
    setup,
    snapshot,
)

# 保留种子库中最大的个人账号和一名普通用户。新增的三名测试用户原本没有个人条目。
SIZES = {10: 65, 100: 66, 500: 2, 1000: 67, 100000: 1}


def populate():
    from django.db import connection
    from django.utils import timezone

    from totp.models import TOTPEntry
    from totp.utils import encrypt_str

    # 只用模拟密钥。按基准脚本约定分配连续主键，刷新会逐项核对返回编号。
    encrypted = encrypt_str("JBSWY3DPEHPK3PXP")
    now = timezone.now()
    for size in (10, 100, 1000):
        uid = SIZES[size]
        start = first_entry(uid)
        TOTPEntry.objects.bulk_create(
            [
                TOTPEntry(
                    pk=i,
                    user_id=uid,
                    name=f"GitHub perf-{i:06}",
                    service="GitHub",
                    account=f"perf-{i:06}@example.invalid",
                    secret_encrypted=encrypted,
                    created_at=now,
                )
                for i in range(start, start + size)
            ]
        )
    for size, uid in SIZES.items():
        if TOTPEntry.objects.filter(user_id=uid, team_id=None).count() != size:
            raise RuntimeError("合成账号数量不符")
    connection.close()


def prepare_receipt(uid):
    """只在合成库中模拟一次小备份后又新增大量条目的情况。"""
    from django.contrib.auth import get_user_model
    from django.urls import reverse

    from totp.backup_center import record_package
    from totp.models import TOTPEntry

    user = get_user_model().objects.get(pk=uid)
    entries = TOTPEntry.objects.filter(user=user, team=None).select_related("group").order_by("pk")
    record_package(user, [(row, None) for row in entries[:2000]], b"perf", 2, 0)
    PATHS["backup"] = reverse("totp:backup_center")


def measure(uid, size, repeat, explain, with_backup=False):
    from django.core.handlers.wsgi import WSGIHandler
    from django.db import connection

    c = client(uid)
    c.wsgi = WSGIHandler()
    PATHS["deep"] = PATHS["personal"] + f"&page={max(1, size * 9 // 100)}"
    prefix = "099" if size == 100000 else f"{first_entry(uid) // 100:04}"
    PATHS["search"] = PATHS["personal"] + "&q=perf-" + prefix
    cases = ["home", "personal", "deep", "search", "tokens"]
    if size == 100000:
        PATHS["name_deep"] = PATHS["name"] + "&page=9254"
        cases.extend(["name", "name_deep", "group", "favorites", "team", "teams"])
        if with_backup:
            prepare_receipt(uid)
            cases.append("backup")

    for scene in cases:

        def execute():
            if request(c, uid, scene, 0) != "ok":
                raise RuntimeError(f"{scene} 返回内容不符")

        queries = []

        def capture(run, sql, params, many, context):
            queries.append((sql, params))
            return run(sql, params, many, context)

        execute()
        with connection.execute_wrapper(capture):
            execute()
        if explain:
            # 只打印涉及条目表的访问计划，不输出 SQL 参数、验证码或响应正文。
            with connection.cursor() as cursor:
                for sql, params in queries:
                    if "totp_totpentry" in sql and sql.startswith("SELECT"):
                        cursor.execute("EXPLAIN QUERY PLAN " + sql, params)
                        print(size, scene, [row[3] for row in cursor.fetchall()], file=sys.stderr)
        wall, cpu = [], []
        for _ in range(repeat):
            start, tick = time.perf_counter_ns(), time.process_time_ns()
            execute()
            cpu.append((time.process_time_ns() - tick) / 1e6)
            wall.append((time.perf_counter_ns() - start) / 1e6)
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        print(
            json.dumps(
                dict(
                    entries=size,
                    scene=scene,
                    requests=repeat,
                    sql=len(queries),
                    p50_ms=round(statistics.median(wall), 3),
                    p95_ms=round(sorted(wall)[math.ceil(repeat * 0.95) - 1], 3),
                    cpu_ms=round(statistics.mean(cpu), 3),
                    peak_mib=round(rss / (1024**2 if sys.platform == "darwin" else 1024), 2),
                )
            ),
            flush=True,
        )
    connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("seed", type=Path)
    parser.add_argument("version", choices=("f15bee6", "9b5fafe", "work"))
    parser.add_argument("--repeat", type=int, default=30)
    parser.add_argument("--explain", action="store_true")
    parser.add_argument("--with-backup", action="store_true", help="另测 10 万条账号的备份中心")
    args = parser.parse_args()
    if args.repeat < 1:
        parser.error("--repeat 应为正整数")
    with tempfile.TemporaryDirectory(prefix="totp-ui-queries-") as temp:
        root = Path(temp).resolve()
        snapshot(root, args.version, args.seed)
        os.environ.clear()
        os.environ.update(
            DJANGO_SETTINGS_MODULE="project.settings",
            DJANGO_ENV="production",
            DJANGO_SECRET_KEY=secrets.token_urlsafe(64),
            DJANGO_ALLOWED_HOSTS="testserver",
            DJANGO_STATIC_MANIFEST="0",
            TOTP_DATA_KEY=TEST_DATA_KEY,
        )
        setup(root, wal=True)
        from django.core.management import call_command
        from django.db import connection

        call_command("migrate", interactive=False, verbosity=0)
        with connection.cursor() as cursor:
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.fetchone()
        populate()
        info = database_info()
        if info["journal_mode"] != "wal" or info["synchronous"] != 2:
            raise RuntimeError("合成库未启用 WAL 或 FULL 同步")
        print(json.dumps(dict(version=args.version, **info)), flush=True)
        for size, uid in SIZES.items():
            measure(uid, size, args.repeat, args.explain, args.with_backup)
        connection.check_constraints()
        connection.close()


if __name__ == "__main__":
    main()

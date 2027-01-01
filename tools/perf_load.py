"""只在临时副本上运行的 Django WSGI 压测，不向网络发请求。"""

import argparse
import csv
import hashlib
import io
import json
import math
import multiprocessing
import os
import secrets
import shutil
import sqlite3
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager, nullcontext
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlencode

from perf_seed import BASELINE, TEST_DATA_KEY

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ["manage.py", "project", "accounts", "totp", "templates", "static"]
PATHS = {}
# 每个并发客户端执行相同数量的请求，错开顺序。两种混合负载分别有 25% 和 50% 写操作。
SCENARIOS = {
    "refresh": ["tokens", "team_tokens"],
    "browse": ["personal", "teams", "team", "trash"],
    "mixed": ["tokens", "save", "team_tokens", "personal", "tokens", "team", "save", "team_tokens"],
    "mixed_half": ["tokens", "save", "personal", "save", "team_tokens", "save", "team", "save"],
    "write": ["save"],
    "guarded": ["save"],
}
DEFAULT_SCENARIOS = ["refresh", "browse", "mixed", "write"]


def snapshot(root, version, seed):
    db = root / "db.sqlite3"
    meta = json.loads((seed / ".perf-seed").read_text())
    if meta["baseline"] != BASELINE:
        raise SystemExit("不匹配的基准库版本")
    shutil.copyfile(seed / "db.sqlite3", db)
    with db.open("rb") as file:
        if hashlib.file_digest(file, "sha256").hexdigest() != meta["sha256"]:
            raise SystemExit("合成数据校验失败")
    if version == "work":
        for item in SOURCES:
            if (ROOT / item).is_dir():
                shutil.copytree(
                    ROOT / item, root / item, ignore=shutil.ignore_patterns("__pycache__")
                )
            else:
                shutil.copyfile(ROOT / item, root / item)
    else:
        archive = subprocess.check_output(["git", "archive", version, *SOURCES], cwd=ROOT)
        with tarfile.open(fileobj=io.BytesIO(archive)) as source:
            source.extractall(root, filter="data")


def record_error(sender, request, **kwargs):
    # 仅保留错误类别和 SQLite 结果码，不写入 SQL 参数、表单或响应正文。
    exc = sys.exception()
    request.environ["perf_error"] = getattr(exc.__cause__, "sqlite_errorname", type(exc).__name__)


def setup(root, wal=False, age=None):
    sys.path.insert(0, str(root))
    import django
    from django.conf import settings
    from django.core.signals import got_request_exception

    config = settings.DATABASES["default"]
    if settings.BASE_DIR != root or config["NAME"] != root / "db.sqlite3":
        raise RuntimeError("数据路径未隔离")
    if age is not None:
        config["CONN_MAX_AGE"] = age
    if wal and not config["OPTIONS"].get("init_command"):
        # 历史版本没有初始化命令，补齐 FULL 以便公平对比。当前版本使用自身配置。
        options = config["OPTIONS"]
        options["init_command"] = "PRAGMA synchronous=FULL"
    django.setup()
    got_request_exception.connect(record_error)
    configure_paths()


def configure_paths():
    """从被测版本反解路由，避免把路径变更或反向解析开销计入性能对比。"""
    from django.urls import reverse

    codes = reverse("totp:list") + "?space="
    PATHS.update({
        "home": reverse("dashboard"),
        "personal": codes + "personal",
        "deep": codes + "personal&page=9000",
        "search": codes + "personal&q=perf-099",
        "favorites": codes + "personal&favorites=1",
        "group": codes + "personal&group=7",
        "name": codes + "personal&sort=name",
        "team": codes + "team:1",
        "teams": codes + "teams",
        "members": reverse("totp:team_home", args=[1]) + "?page=40",
        "assets": reverse("totp:team_assets", args=[1]) + "?page=8",
        "audit": reverse("totp:team_audit", args=[1]) + "?page=100",
        "links": reverse("totp:one_time_audit") + "?space=personal&page=1200",
        "trash": reverse("totp:trash") + "?space=personal&page=500",
        "profile": reverse("accounts:profile"),
        "devices": reverse("accounts:devices"),
    })


def database_info():
    from django.db import connection

    with connection.cursor() as cursor:
        cursor.execute("PRAGMA journal_mode")
        journal_mode = cursor.fetchone()[0]
        cursor.execute("PRAGMA synchronous")
        synchronous = cursor.fetchone()[0]
    return dict(
        journal_mode=journal_mode,
        synchronous=synchronous,
        conn_max_age=connection.settings_dict["CONN_MAX_AGE"],
    )


def client(uid):
    from django.contrib.auth import get_user_model
    from django.test import Client
    from django.urls import reverse

    c = Client(enforce_csrf_checks=True)
    user = get_user_model().objects.get(pk=uid, username=f"perf{uid:04}")
    if user.has_usable_password():
        raise RuntimeError("请重新生成合成数据")
    c.force_login(user)
    c.codes_url = reverse("totp:list")
    c.preference_url = reverse("totp:preference", args=[first_entry(uid)])
    c.tokens_url = reverse("totp:api_tokens")
    if c.get(PATHS["personal"], secure=True).status_code != 200:
        raise RuntimeError("无法预热列表")
    return c


def first_entry(uid):
    return 1 if uid == 1 else 100001 + (uid - 2) * 500


def guarded_fields(step):
    # 对应前端弹窗提交的复选框和排序序号。每八次包含清空和重建，末次可统一核验。
    index = step % 8
    fields = {"rank": str(step + 1) if index in {2, 5, 6, 7} else ""}
    if index in {0, 1, 2, 5, 7}:
        fields["favorite"] = "1"
    if index in {1, 4, 5}:
        fields["pinned"] = "1"
    return fields


def request(c, uid, scene, step):
    """以完整 WSGI 中间件栈处理请求，消费响应并关闭连接。"""
    from django.test import RequestFactory

    first = first_entry(uid)
    factory = RequestFactory()
    factory.cookies = c.cookies
    headers = {"HTTP_X_LIST_VIEWER": str(uid), "secure": True}
    expected = 200
    if scene == "save":
        expected = 302
        url = c.preference_url
        headers["HTTP_ORIGIN"] = "https://testserver"
        if hasattr(c, "previous"):
            fields = guarded_fields(step)
            form = dict(
                fields, previous=c.previous, csrfmiddlewaretoken=c.cookies["csrftoken"].value
            )
            req = factory.post(
                url, urlencode(form), content_type="application/x-www-form-urlencoded", **headers
            )
        else:
            req = factory.post(
                url,
                {"favorite": "1", "rank": str(step + 1)},
                HTTP_X_CSRFTOKEN=c.cookies["csrftoken"].value,
                **headers,
            )
    elif scene in ("tokens", "team_tokens"):
        team = scene == "team_tokens"
        start = 200001 if team else first
        ids = list(range(start, start + 10))
        req = factory.get(
            c.tokens_url,
            {"space": "teams" if team else "personal", "ids": ",".join(map(str, ids))},
            HTTP_SEC_FETCH_DEST="empty",
            **headers,
        )
    else:
        if PATHS[scene].startswith(c.codes_url):
            headers["HTTP_X_REQUESTED_WITH"] = "entry-search"
        if scene == "trash":
            expected = 204
            headers["HTTP_X_REQUESTED_WITH"] = "trash-sync"
        req = factory.get(PATHS[scene], **headers)
    response = c.wsgi(req.environ, lambda *args: None)
    try:
        body = b"".join(response)
        if response.status_code != expected:
            return f"{scene}-HTTP-{response.status_code}-{req.environ.get('perf_error', 'status')}"
        if scene in ("tokens", "team_tokens"):
            items = json.loads(body)["items"]
            if sorted(x["id"] for x in items if len(x.get("code", "")) == 6) != ids:
                return "invalid-items"
        elif scene == "save":
            if not response["Location"].startswith(c.codes_url):
                return "invalid-redirect"
            if hasattr(c, "previous"):
                c.previous = (
                    f"{fields.get('favorite', '0')}:{fields.get('pinned', '0')}:{fields['rank']}"
                )
        elif (
            scene in PATHS
            and PATHS[scene].startswith(c.codes_url)
            and body.count(b'id="entry-name-') != 10
        ):
            return "invalid-page"
        elif scene == "trash" and not response.get("X-Trash-Revision"):
            return "missing-revision"
        elif expected == 200 and not body:
            return "empty"
        return "ok"
    finally:
        response.close()


def measure(c, uid, scene, step):
    start = time.perf_counter()
    status = request(c, uid, scene, step)
    return start, time.perf_counter(), status, scene


def paced_mixed(c, uid, index, count, rounds, rate):
    """所有客户端共享到达时间轴。上一请求超时时仍按原计划逐条补做，保留积压延迟。"""
    if index == 0:
        epoch.value = time.perf_counter() + 0.05
    barrier.wait(timeout=120)
    origin = epoch.value
    concurrency = barrier.parties
    # 每个时隙轮流分配给各进程，错开各进程的首个客户端，避免相同操作集中到达。
    process, lane = divmod(index, count)
    slot = ((lane - process) % count) * (concurrency // count) + process
    cases = SCENARIOS["mixed"]
    rows, deadlines = [], []
    for step in range(rounds):
        due = origin + (step * concurrency + slot) / rate
        delay = due - time.perf_counter()
        if delay > 0:
            time.sleep(delay)
        deadlines.append(due)
        rows.append(measure(c, uid, cases[(step + index) % len(cases)], step))
    return rows, deadlines


def latency(rows):
    ms = sorted((end - start) * 1000 for start, end, _, _ in rows)
    errors = Counter(status for _, _, status, _ in rows if status != "ok")
    return dict(
        n=len(ms),
        p50=round(statistics.median(ms), 2),
        p95=round(ms[math.ceil(len(ms) * 0.95) - 1], 2),
        p99=round(ms[math.ceil(len(ms) * 0.99) - 1], 2),
        max_ms=round(ms[-1], 2),
        errors=errors,
    )


def mixed_breakdown(rows):
    writes = [row for row in rows if row[3] == "save"]
    return dict(
        read=latency([row for row in rows if row[3] != "save"]),
        write=dict(
            **latency(writes),
            over_50ms=sum(end - start > 0.050 for start, end, _, _ in writes),
            over_100ms=sum(end - start > 0.100 for start, end, _, _ in writes),
        ),
        by_scene={
            key: latency([row for row in rows if row[3] == key])
            for key in sorted({row[3] for row in rows})
        },
    )


def report(label, rows, **extra):
    seconds = max(row[1] for row in rows) - min(row[0] for row in rows)
    stats = latency(rows)
    result = dict(
        scene=label,
        **stats,
        seconds=round(seconds, 3),
        rps=round((len(rows) - stats["errors"].total()) / seconds, 2),
        **extra,
    )
    if label in ("mixed", "mixed_half"):
        result.update(mixed_breakdown(rows))
    print(json.dumps(result), flush=True)
    return bool(stats["errors"])


def serial(repeats, profile):
    from django.core.handlers.wsgi import WSGIHandler
    from django.db import connection

    c = client(1)
    c.wsgi = WSGIHandler()
    failed = False
    for scene in [*PATHS, "tokens", "team_tokens"]:
        queries = []

        def trace(execute, sql, params, many, context):
            start = time.perf_counter()
            result = execute(sql, params, many, context)
            queries.append((1000 * (time.perf_counter() - start), sql))
            return result

        with connection.execute_wrapper(trace):
            request(c, 1, scene, 0)
        if profile:
            # 只输出 SQL 模板，不记录参数、请求头或响应体。
            for duration, sql in queries:
                if duration > 1:
                    print(scene, round(duration, 2), sql, file=sys.stderr)
        failed |= report(scene, [measure(c, 1, scene, i) for i in range(repeats)], sql=len(queries))
    return failed


def download(root):
    """暂停下载，检测另一连接能否提交无关更新。只在临时副本操作。"""
    from django.urls import reverse

    c = client(1)
    url = reverse("totp:one_time_audit_export") + "?space=personal"
    started = time.perf_counter()
    response = c.get(url, secure=True)
    if response.status_code != 200 or not response.streaming:
        raise RuntimeError("分享记录导出失败")
    paused = False
    rows = 0
    with closing(response):
        chunks = iter(response.streaming_content)
        if not next(chunks).startswith(b"link_id,"):
            raise RuntimeError("导出表头不符")
        for chunk in chunks:
            for row in csv.reader(io.StringIO(chunk.decode())):
                if int(row[0]) != 30000 - rows:
                    raise RuntimeError("导出记录的顺序或数量不符")
                rows += 1
            if rows and not paused:
                paused = True
                start = time.perf_counter()
                try:
                    with closing(sqlite3.connect(root / "db.sqlite3", timeout=0.25)) as db, db:
                        db.execute("PRAGMA synchronous=FULL")
                        db.execute("UPDATE auth_user SET first_name='perf' WHERE id=1000")
                except sqlite3.OperationalError as error:
                    if error.sqlite_errorcode != sqlite3.SQLITE_BUSY:
                        raise
                    write = "busy"
                else:
                    write = "ok"
                elapsed = time.perf_counter() - start
    if rows != 30000:
        raise RuntimeError("导出不完整")
    print(
        json.dumps(
            dict(
                scene="download",
                rows=rows,
                write=write,
                write_ms=round(elapsed * 1000, 2),
                seconds=round(time.perf_counter() - started - elapsed, 3),
            )
        ),
        flush=True,
    )
    return write != "ok"


def initialize(root, start, origin, wal, age, switch_ms):
    global barrier, epoch
    barrier = start
    epoch = origin
    if switch_ms:
        sys.setswitchinterval(switch_ms / 1000)
    setup(root, wal, age)


@contextmanager
def observe_transactions(db, samples):
    """仅在计时线程内记录显式事务边界。耗时包括驱动调用，不等同于纯锁等待。"""
    acquired = None

    def timed(action, operation, *args):
        nonlocal acquired
        status = "ok"
        start = time.perf_counter()
        try:
            return operation(*args)
        except Exception as exc:
            status = getattr(exc.__cause__, "sqlite_errorname", type(exc).__name__)
            raise
        finally:
            end = time.perf_counter()
            samples.append((start, end, status, action))
            if action == "begin":
                acquired = end if status == "ok" else None
            elif action == "commit" and acquired is not None:
                samples.append((acquired, end, status, "transaction"))
                acquired = None

    def trace(execute, sql, params, many, context):
        if sql == "BEGIN IMMEDIATE":
            return timed("begin", execute, sql, params, many, context)
        if sql.startswith(("INSERT ", "UPDATE ", "DELETE ")) and db.get_autocommit():
            return timed("autocommit_write", execute, sql, params, many, context)
        return execute(sql, params, many, context)

    # Django 提交时直接调用数据库驱动，execute_wrapper 只能观测 BEGIN。
    commit = db._commit
    with db.execute_wrapper(trace), patch.object(db, "_commit", lambda: timed("commit", commit)):
        yield


def worker(args):
    from django.core.handlers.wsgi import WSGIHandler
    from django.db import connections

    offset, count, label, rounds, locks, expected_db, rate = args
    if database_info() != expected_db:
        raise RuntimeError("压测子进程连接配置与主进程不一致")
    cases = SCENARIOS[label]
    clients = []
    for i in range(offset, offset + count):
        uid = 1 if label == "browse" else i + 1
        c = client(uid)
        c.wsgi = WSGIHandler()
        if label == "guarded":
            from totp.models import EntryPreference

            # 上一场景可能已保存过偏好。预热时读取真实原值，之后按成功提交的数据递进。
            old = EntryPreference.objects.filter(user_id=uid, entry_id=first_entry(uid)).first()
            c.previous = (
                f"{int(old.favorite)}:{int(old.pinned)}:{old.rank or ''}" if old else "0:0:"
            )
        clients.append((c, uid, i))
    connections.close_all()

    def run(job):
        c, uid, i = job
        samples = []
        trace = observe_transactions(connections["default"], samples) if locks else nullcontext()
        try:
            with trace:
                barrier.wait(timeout=120)
                if rate is not None:
                    rows, deadlines = paced_mixed(c, uid, i, count, rounds, rate)
                    return rows, samples, deadlines
                rows = [
                    measure(c, uid, cases[(step + i) % len(cases)], step) for step in range(rounds)
                ]
                return rows, samples, []
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=count) as pool:
        return list(pool.map(run, clients))


def verify_saves(concurrency, cases, rounds):
    """保存接口正常返回重定向，额外检查每个用户的最终状态，避免把空操作计为成功。"""
    from totp.models import EntryPreference

    expected = {}
    for i in range(concurrency):
        for step in range(rounds):
            if cases[(step + i) % len(cases)] == "save":
                expected[i + 1] = (first_entry(i + 1), step + 1)
    saved = EntryPreference.objects.filter(
        user_id__in=expected,
        entry_id__in=[row[0] for row in expected.values()],
        favorite=True,
        pinned=False,
    ).values_list("user_id", "entry_id", "rank")
    if {uid: (pk, rank) for uid, pk, rank in saved} != expected:
        raise RuntimeError("写入后校验失败，请检查各用户的偏好保存状态")


def parallel(root, concurrency, args, db_info):
    from django.db import connections

    connections.close_all()
    ctx = multiprocessing.get_context("spawn")
    start = ctx.Barrier(concurrency)
    origin = ctx.RawValue("d", 0.0) if args.mixed_rps is not None else None
    procs = args.processes
    count = concurrency // procs
    failed = False
    initargs = (root, start, origin, args.wal, args.connections, args.switch_ms)
    with ctx.Pool(procs, initialize, initargs) as pool:
        for label in args.scenarios:
            rate = args.mixed_rps if label == "mixed" else None
            jobs = [
                (i * count, count, label, args.rounds, args.locks, db_info, rate)
                for i in range(procs)
            ]
            results = [item for batch in pool.map(worker, jobs, chunksize=1) for item in batch]
            extra = {}
            if args.switch_ms:
                extra["switch_ms"] = args.switch_ms
            if args.locks:
                samples = [s for _, timings, _ in results for s in timings]
                extra["locks"] = {
                    action: latency([s for s in samples if s[3] == action])
                    for action in sorted({s[3] for s in samples})
                }
            rows = [row for requests, _, _ in results for row in requests]
            if len(rows) != concurrency * args.rounds:
                raise RuntimeError("请求样本数与计划不一致")
            if rate is not None:
                # 顶层、读写分项及各接口均按计划到达至响应完成计时。queue 为等待
                # 客户端可用及线程调度，service 为请求实际开始至完成（含数据库等待）。
                deadlines = [due for _, _, times in results for due in times]
                queue, total = [], []
                for due, (begin, end, status, scene) in zip(deadlines, rows, strict=True):
                    queue.append((due, begin, "ok", scene))
                    total.append((due, end, status, scene))
                extra.update(
                    target_rps=rate,
                    queue={**latency(queue), **mixed_breakdown(queue)},
                    service={**latency(rows), **mixed_breakdown(rows)},
                )
                rows = total
            failed |= report(label, rows, clients=concurrency, processes=procs, **extra)
            if "save" in SCENARIOS[label]:
                verify_saves(concurrency, SCENARIOS[label], args.rounds)
                connections.close_all()
    return failed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("seed", type=Path)
    parser.add_argument(
        "version", choices=["5131423", "26a130f", "bed6ec0", "3850c8c", "f15bee6", "9b5fafe", "work"]
    )
    parser.add_argument(
        "--clients", type=int, choices=[4, 8, 16, 32, 64], nargs="*", default=[8, 32]
    )
    parser.add_argument("--repeat", type=int, default=7)
    parser.add_argument("--processes", type=int, choices=(1, 2, 4, 8), default=4)
    parser.add_argument("--rounds", type=int, choices=[8, 16, 32, 64, 128, 256], default=8)
    parser.add_argument(
        "--switch-ms",
        type=int,
        choices=range(6),
        default=0,
        help="只调整压测子进程的 Python 线程切换间隔（毫秒），默认沿用解释器设置。",
    )
    parser.add_argument(
        "--mixed-rps",
        type=int,
        metavar="RPS",
        help="仅为 mixed 设置每秒总到达数，顶层延迟包含排队，另列 queue 和 service。默认响应后立即发下一请求。",
    )
    parser.add_argument(
        "--scenarios", choices=list(SCENARIOS), nargs="+", default=DEFAULT_SCENARIOS
    )
    parser.add_argument("--locks", action="store_true", help="统计并发请求开始和提交事务的耗时")
    parser.add_argument("--wal", action="store_true", help="只为本次临时数据库启用 WAL")
    parser.add_argument(
        "--connections",
        type=int,
        nargs="?",
        const=60,
        metavar="SECONDS",
        help="覆盖 WSGI 连接复用秒数，单独传开关为 60 秒，传 0 关闭，默认沿用被测版本",
    )
    parser.add_argument("--profile", action="store_true")
    parser.add_argument("--download", action="store_true")
    args = parser.parse_args()
    if args.connections is not None and args.connections < 0:
        parser.error("--connections 必须是非负整数")
    if any(n % args.processes for n in args.clients):
        parser.error("--clients 应为 --processes 的整数倍")
    if args.mixed_rps is not None:
        if args.mixed_rps < 1:
            parser.error("--mixed-rps 必须为正整数")
        if not args.clients or "mixed" not in args.scenarios:
            parser.error("--mixed-rps 需要指定并发客户端并包含 mixed 场景")
    with tempfile.TemporaryDirectory(prefix="totp-perf-") as directory:
        root = Path(directory).resolve()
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
        setup(root, args.wal, args.connections)
        from django.core.management import call_command
        from django.db import connection

        call_command("migrate", interactive=False, verbosity=0)
        if args.wal:
            with connection.cursor() as cursor:
                cursor.execute("PRAGMA journal_mode=WAL")
                if cursor.fetchone()[0] != "wal":
                    raise RuntimeError("临时数据库未启用 WAL")
        connection.close()
        db_info = database_info()
        if args.wal and (db_info["journal_mode"] != "wal" or db_info["synchronous"] != 2):
            raise RuntimeError("临时数据库重连后未保持 WAL 和 FULL")
        info = dict(version=args.version, sqlite=sqlite3.sqlite_version, **db_info)
        print(json.dumps(info), flush=True)
        failed = serial(args.repeat, args.profile) if args.repeat > 0 else False
        for n in args.clients:
            failed |= parallel(root, n, args, db_info)
        if args.download:
            failed |= download(root)
        connection.check_constraints()
        with connection.cursor() as cursor:
            cursor.execute("PRAGMA quick_check")
            if cursor.fetchall() != [("ok",)]:
                raise RuntimeError("临时数据库一致性校验失败")
        connection.close()
        if failed:
            raise SystemExit(1)


if __name__ == "__main__":
    main()

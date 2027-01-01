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
from contextlib import closing
from pathlib import Path

from perf_seed import BASELINE, TEST_DATA_KEY

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ["manage.py", "project", "accounts", "totp", "templates", "static"]
LIST = "/totp/list/?space="
PATHS = {
    "home": "/",
    "personal": LIST + "personal",
    "deep": LIST + "personal&page=9000",
    "search": LIST + "personal&q=perf-099",
    "favorites": LIST + "personal&favorites=1",
    "group": LIST + "personal&group=7",
    "name": LIST + "personal&sort=name",
    "team": LIST + "team:1",
    "teams": LIST + "teams",
    "members": "/totp/teams/1/?page=40",
    "assets": "/totp/teams/1/assets/?page=8",
    "audit": "/totp/teams/1/audit/?page=100",
    "links": "/totp/share/one-time/audit/?space=personal&page=1200",
    "trash": "/totp/trash/?space=personal&page=500",
    "profile": "/auth/profile/",
    "devices": "/auth/devices/",
}
# 每个并发客户端执行相同数量的请求，错开顺序。混合负载包含 25% 写操作。
SCENARIOS = {
    "refresh": ["tokens", "team_tokens"],
    "browse": ["personal", "teams", "team", "trash"],
    "mixed": ["tokens", "save", "team_tokens", "personal", "tokens", "team", "save", "team_tokens"],
    "write": ["save"],
}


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


def setup(root):
    sys.path.insert(0, str(root))
    import django
    from django.conf import settings
    from django.core.signals import got_request_exception

    if settings.BASE_DIR != root or settings.DATABASES["default"]["NAME"] != root / "db.sqlite3":
        raise RuntimeError("数据路径未隔离")
    django.setup()
    got_request_exception.connect(record_error)


def client(uid):
    from django.contrib.auth import get_user_model
    from django.test import Client

    c = Client(enforce_csrf_checks=True)
    user = get_user_model().objects.get(pk=uid, username=f"perf{uid:04}")
    if user.has_usable_password():
        raise RuntimeError("请重新生成合成数据")
    c.force_login(user)
    if c.get("/totp/list/?space=personal", secure=True).status_code != 200:
        raise RuntimeError("无法预热列表")
    return c


def first_entry(uid):
    return 1 if uid == 1 else 100001 + (uid - 2) * 500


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
        req = factory.post(
            f"/totp/preferences/{first}/",
            {"favorite": "1", "rank": str(step + 1)},
            HTTP_X_CSRFTOKEN=c.cookies["csrftoken"].value,
            HTTP_ORIGIN="https://testserver",
            **headers,
        )
    elif scene in ("tokens", "team_tokens"):
        team = scene == "team_tokens"
        start = 200001 if team else first
        ids = list(range(start, start + 10))
        req = factory.get(
            "/totp/api/tokens/",
            {"space": "teams" if team else "personal", "ids": ",".join(map(str, ids))},
            HTTP_SEC_FETCH_DEST="empty",
            **headers,
        )
    else:
        if PATHS[scene].startswith(LIST):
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
        elif scene == "save" and not response["Location"].startswith("/totp/list/"):
            return "invalid-redirect"
        elif (
            scene in PATHS
            and PATHS[scene].startswith(LIST)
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
    return start, time.perf_counter(), status


def report(label, rows, **extra):
    seconds = max(end for _, end, _ in rows) - min(start for start, _, _ in rows)
    ms = sorted((end - start) * 1000 for start, end, _ in rows)
    errors = Counter(status for _, _, status in rows if status != "ok")
    result = dict(
        scene=label,
        n=len(ms),
        p50=round(statistics.median(ms), 2),
        p95=round(ms[math.ceil(len(ms) * 0.95) - 1], 2),
        p99=round(ms[math.ceil(len(ms) * 0.99) - 1], 2),
        max_ms=round(ms[-1], 2),
        seconds=round(seconds, 3),
        rps=round((len(ms) - errors.total()) / seconds, 2),
        errors=errors,
        **extra,
    )
    print(json.dumps(result), flush=True)
    return bool(errors)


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
    c = client(1)
    started = time.perf_counter()
    response = c.get("/totp/share/one-time/audit/export/?space=personal", secure=True)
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


def initialize(root, start):
    global barrier
    barrier = start
    setup(root)


def worker(args):
    from django.core.handlers.wsgi import WSGIHandler
    from django.db import connections

    offset, count, label, rounds = args
    cases = SCENARIOS[label]
    clients = []
    for i in range(offset, offset + count):
        uid = 1 if label == "browse" else i + 1
        c = client(uid)
        c.wsgi = WSGIHandler()
        clients.append((c, uid, i))
    connections.close_all()

    def run(job):
        c, uid, i = job
        barrier.wait(timeout=120)
        try:
            return [measure(c, uid, cases[(step + i) % len(cases)], step) for step in range(rounds)]
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=count) as pool:
        return [row for batch in pool.map(run, clients) for row in batch]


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


def parallel(root, concurrency, rounds, scenarios):
    from django.db import connections

    connections.close_all()
    ctx = multiprocessing.get_context("spawn")
    start = ctx.Barrier(concurrency)
    procs = 4
    count = concurrency // procs
    failed = False
    with ctx.Pool(procs, initialize, (root, start)) as pool:
        for label in scenarios:
            jobs = [(i * count, count, label, rounds) for i in range(procs)]
            results = pool.map(worker, jobs, chunksize=1)
            failed |= report(label, [row for part in results for row in part], clients=concurrency)
            if "save" in SCENARIOS[label]:
                verify_saves(concurrency, SCENARIOS[label], rounds)
                connections.close_all()
    return failed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("seed", type=Path)
    parser.add_argument("version", choices=["5131423", "26a130f", "work"])
    parser.add_argument(
        "--clients", type=int, choices=[4, 8, 16, 32, 64], nargs="*", default=[8, 32]
    )
    parser.add_argument("--repeat", type=int, default=7)
    parser.add_argument("--rounds", type=int, choices=[8, 16, 32, 64], default=8)
    parser.add_argument("--scenarios", choices=list(SCENARIOS), nargs="+", default=list(SCENARIOS))
    parser.add_argument("--profile", action="store_true")
    parser.add_argument("--download", action="store_true")
    args = parser.parse_args()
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
        setup(root)
        from django.core.management import call_command
        from django.db import connection

        call_command("migrate", interactive=False, verbosity=0)
        print(json.dumps(dict(version=args.version, sqlite=sqlite3.sqlite_version)), flush=True)
        failed = serial(args.repeat, args.profile) if args.repeat > 0 else False
        for n in args.clients:
            failed |= parallel(root, n, args.rounds, args.scenarios)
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

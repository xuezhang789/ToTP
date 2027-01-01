"""停写维护时显式切换 SQLite 日志模式，正常连接不负责切换。"""

import sqlite3
from contextlib import closing
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError
from django.db import DatabaseError, connection

MODES = {"wal": "PRAGMA main.journal_mode=WAL", "delete": "PRAGMA main.journal_mode=DELETE"}
SYNC_LEVELS = {0: "OFF", 1: "NORMAL", 2: "FULL", 3: "EXTRA"}


class Command(BaseCommand):
    help = "查看默认 SQLite 库的日志模式和同步级别。切换前请备份并停止所有应用进程。"
    requires_system_checks = []

    def add_arguments(self, parser):
        parser.add_argument(
            "--set", choices=tuple(MODES),
            help="仅在本机文件系统的维护窗口使用。wal 开启预写日志，delete 恢复回滚日志。",
        )

    def handle(self, *args, **options):
        target = options["set"]
        name = str(connection.settings_dict["NAME"])
        if connection.vendor != "sqlite" or not name or name == ":memory:" or name.startswith("file:"):
            raise CommandError("此命令仅适用于默认 SQLite 文件库，不支持内存库或 URI。")
        if connection.in_atomic_block or (
            connection.connection is not None
            and (connection.connection.in_transaction or not connection.get_autocommit())
        ):
            raise CommandError("当前连接正在执行事务，请结束事务后再运行。")
        try:
            path = Path(name).resolve()
            if not path.is_file() or not path.stat().st_size:
                raise CommandError("默认 SQLite 数据库不存在或为空，请先核对路径和迁移状态。")
            if target:
                # 退出 WAL 需要独占锁，先释放本进程中可能存在的空闲连接。
                connection.close()
            mode, sync = self._journal(path, target)
            if target and target != mode:
                # 部分 SQLite 发行版切换时仍显示 FULL，但新建的 WAL 连接默认 NORMAL。
                # 在应用重启前用独立连接检查实际值，禁止静默降低持久性。
                mode, sync = self._journal(path, None)
                if mode != target:
                    raise CommandError("新建连接的日志模式不符合预期，请核对数据库和连接配置。")
                if mode == "wal" and sync < 2:
                    self._journal(path, "delete")
                    raise CommandError("新建 WAL 连接的同步级别低于 FULL，已恢复 DELETE 模式。")
        except (DatabaseError, sqlite3.Error, OSError) as exc:
            code = getattr(exc.__cause__ or exc, "sqlite_errorcode", 0)
            if (code & 255) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                raise CommandError("数据库繁忙，请停止读写进程并关闭其他连接后重试。") from exc
            raise CommandError("无法读取或切换日志模式，请核对 SQLite 文件、目录权限及当前状态。") from exc

        self.stdout.write(
            f"SQLite {sqlite3.sqlite_version}  journal_mode={mode}  synchronous={SYNC_LEVELS[sync]} ({sync})"
        )

    def _journal(self, path, target):
        # mode=rw 禁止误建新库。WAL 在最后一个连接退出后可能需要重建共享内存文件，
        # 此时 mode=ro 可能无法打开数据库。状态查询改用连接级只读限制。
        db = connection.copy()
        db.settings_dict["NAME"] = path.as_uri() + "?mode=rw"
        with closing(db), db.cursor() as cursor:
            if not target:
                cursor.execute("PRAGMA query_only=ON")
            cursor.execute("PRAGMA main.journal_mode")
            mode = cursor.fetchone()[0]
            cursor.execute("PRAGMA main.synchronous")
            sync = cursor.fetchone()[0]
            if target == "wal":
                if sync < 2:
                    raise CommandError("请先将应用的 SQLite 同步级别设为 FULL 或 EXTRA，再开启 WAL。")
                if sqlite3.sqlite_version_info < (3, 51, 3):
                    self.stderr.write(self.style.WARNING(
                        "请确认运行库已包含 SQLite 的 WAL-reset 修复，建议使用 3.51.3 及以上版本或已回移修复的版本。"
                    ))
            if target and target != mode:
                cursor.execute(MODES[target])
                result = cursor.fetchone()
                if not result or result[0] != target:
                    raise CommandError("未能切换到所选日志模式，请确认当前状态、文件系统和其他连接。")
            # 返回原有模式，调用方据此判断是否需要重新连接校验。
            return mode, sync

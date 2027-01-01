"""Django 测试使用独立的 SQLite 文件，保留真实的多连接行为。"""

from multiprocessing import get_start_method
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.db import connections
from django.db.backends.base.creation import BaseDatabaseCreation
from django.db.backends.sqlite3.creation import DatabaseCreation
from django.test.runner import DiscoverRunner, ParallelTestSuite


class FileSQLiteSuite(ParallelTestSuite):
    def init_worker(*args):
        # Django 5.2 的 SQLite spawn 分支假定父进程使用内存库，从工作目录
        # 加载 default_N.sqlite3。此处已创建独立文件，直接使用 Django 的
        # 通用连接初始化，按临时库绝对路径定位 test_N.sqlite3。
        with patch.object(DatabaseCreation, "setup_worker_connection", BaseDatabaseCreation.setup_worker_connection):
            ParallelTestSuite.init_worker(*args)


class IsolatedSQLiteRunner(DiscoverRunner):
    def run_tests(self, test_labels, **kwargs):
        connection = connections["default"]
        config = connection.settings_dict["TEST"]
        if connection.vendor != "sqlite" or config.get("NAME"):
            return super().run_tests(test_labels, **kwargs)

        if self.parallel > 1 and get_start_method() == "spawn" and len(connections.databases) == 1:
            self.parallel_test_suite = FileSQLiteSuite

        # 内存库会让 LiveServer 多个请求线程与测试线程共用同一连接。
        # 每轮使用单独的临时目录，让各线程独立连接，并在测试结束后清理。
        with TemporaryDirectory(prefix="totp-tests-") as directory:
            with patch.dict(config, NAME=str(Path(directory) / "test.sqlite3")):
                return super().run_tests(test_labels, **kwargs)

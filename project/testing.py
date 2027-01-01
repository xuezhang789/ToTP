"""Django 测试使用独立的 SQLite 文件，保留真实的多连接行为。"""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.db import connections
from django.test.runner import DiscoverRunner


class IsolatedSQLiteRunner(DiscoverRunner):
    def run_tests(self, test_labels, **kwargs):
        connection = connections["default"]
        config = connection.settings_dict["TEST"]
        if connection.vendor != "sqlite" or config.get("NAME"):
            return super().run_tests(test_labels, **kwargs)

        # 内存库会让 LiveServer 多个请求线程与测试线程共用同一连接。
        # 每轮使用单独的临时目录，让各线程独立连接，并在测试结束后清理。
        with TemporaryDirectory(prefix="totp-tests-") as directory:
            with patch.dict(config, NAME=str(Path(directory) / "test.sqlite3")):
                return super().run_tests(test_labels, **kwargs)

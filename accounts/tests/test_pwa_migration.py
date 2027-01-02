from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from django.db import connections
from django.db.migrations.executor import MigrationExecutor
from django.test import SimpleTestCase
from django.utils import timezone


class PWAInstallationMigrationTests(SimpleTestCase):
    databases = {"default"}

    def test_upgrade_preserves_ownership_history_and_device_ids(self):
        # 旧迁移包含直接使用默认连接的查询。仅在本线程的临时库正向演练，不回滚测试套件的库。
        directory = self.enterContext(TemporaryDirectory())
        original = connections["default"]
        db = original.copy()
        db.settings_dict["NAME"] = str(Path(directory) / "migration.sqlite3")
        connections["default"] = db
        self.addCleanup(connections.__setitem__, "default", original)
        self.addCleanup(db.close)

        source = [("accounts", "0014_pwa_runtime_device")]
        old = MigrationExecutor(db).migrate(source).apps
        now = timezone.now()
        previous, latest = "a" * 20, "b" * 20
        # 登录设备的主键并不连续，也不一定与账号主键相同。
        for pk, username in ((17, "first"), (28, "first"), (81, "second")):
            user, _ = old.get_model("auth", "User").objects.get_or_create(username=username)
            session = old.get_model("sessions", "Session").objects.create(
                session_key=f"session-{pk}", session_data="", expire_date=now + timedelta(days=1),
            )
            login = old.get_model("accounts", "LoginDevice").objects.create(pk=pk, user=user, session=session)
            old.get_model("accounts", "PWADevice").objects.create(
                device=login, version=latest, status="success", runtime_name="macOS · Chrome",
                first_seen_at=now - timedelta(days=2), last_success_at=now,
            )

        events = old.get_model("accounts", "PWAEvent").objects
        transition = dict(pwa_id=17, version=previous, target_version=latest)
        earlier = events.create(
            pwa_id=17, version="c" * 20, target_version=previous,
            status="success", created_at=now - timedelta(days=1),
        )
        reload = events.create(**transition, status="reloading", created_at=now - timedelta(seconds=5))
        events.create(**transition, status="success", created_at=now + timedelta(seconds=1))
        first = events.create(**transition, status="success", created_at=now)
        other = events.create(pwa_id=28, version=previous, target_version=latest, status="success", created_at=now)
        second = events.create(pwa_id=81, version=previous, target_version=latest, status="success", created_at=now)

        target = [("accounts", "0015_pwa_installations")]
        executor = MigrationExecutor(db)
        executor.migrate(target)
        new = executor.loader.project_state(target).apps
        db.check_constraints()
        devices = new.get_model("accounts", "PWADevice").objects
        events = new.get_model("accounts", "PWAEvent").objects
        self.assertEqual(
            list(devices.order_by("pk").values_list("pk", "device_id", "user__username", "install_hash")),
            [(17, 17, "first", None), (28, 28, "first", None), (81, 81, "second", None)],
        )
        self.assertEqual(
            list(events.order_by("pk").values_list("pk", "pwa_id")),
            [(earlier.pk, 17), (reload.pk, 17), (first.pk, 17), (other.pk, 28), (second.pk, 81)],
        )
        # 原登录仍在时可恢复旧外键。再升级一次，事件引用和自增序列均应保留。
        MigrationExecutor(db).migrate(source)
        db.check_constraints()
        self.assertEqual(old.get_model("accounts", "PWAEvent").objects.get(pk=first.pk).pwa_id, 17)
        MigrationExecutor(db).migrate(target)
        new.get_model("sessions", "Session").objects.filter(pk="session-17").delete()
        with self.assertRaisesRegex(RuntimeError, "旧结构无法表示"):
            MigrationExecutor(db).migrate(source)
        db.check_constraints()
        retained = devices.get(pk=17)
        self.assertIsNone(retained.device_id)
        self.assertEqual(retained.runtime_name, "macOS · Chrome")
        self.assertEqual(retained.first_seen_at, now - timedelta(days=2))
        self.assertEqual(retained.last_success_at, now)
        self.assertEqual(retained.events.get(status="success", target_version=latest).created_at, now)
        self.assertGreater(devices.create(user_id=retained.user_id, version=latest).pk, 81)
        retained.user.delete()
        self.assertEqual(devices.get().pk, 81)
        self.assertEqual(events.get().pk, second.pk)
        db.check_constraints()

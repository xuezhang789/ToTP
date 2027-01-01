import csv
import io
import sqlite3
from contextlib import closing
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.db import connection
from django.test import TestCase, TransactionTestCase
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from totp.models import OneTimeLink, Team, TeamMembership, TOTPEntry


class SharingQueryTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model().objects
        cls.user = users.create_user("creator", email="creator@example.org")
        cls.other = users.create_user("reader")
        cls.personal = TOTPEntry.objects.create(name="Personal", user=cls.user)
        cls.team = Team.objects.create(name="Support", owner=cls.user)
        cls.team.memberships.create(user=cls.user, role="owner")
        cls.shared = TOTPEntry.objects.create(name="Shared", user=cls.user, team=cls.team)
        cls.expiry = timezone.now() + timedelta(hours=1)

    def setUp(self):
        self.client.force_login(self.user)

    def test_personal_history_requires_both_ownership_and_creation(self):
        foreign = TOTPEntry.objects.create(name="Hidden", user=self.other)
        deleted = TOTPEntry.all_objects.create(name="Deleted", user=self.user, is_deleted=True)
        for entry, creator in (
            (self.personal, self.user), (deleted, self.user), (self.shared, self.user),
            (foreign, self.user), (self.personal, self.other),
        ):
            OneTimeLink.objects.create(
                entry=entry, created_by=creator, expires_at=self.expiry, token_hash=f"{entry.pk}-{creator.pk}",
            )
        with CaptureQueriesContext(connection) as queries:
            page = self.client.get(reverse("totp:one_time_audit"), {"status": "unknown"})
        self.assertEqual((page.context["total_count"], page.context["active_count"]), (2, 1))
        self.assertEqual({r["link"].entry.name for r in page.context["records"]}, {"Personal", "Deleted"})
        links = [q["sql"] for q in queries if OneTimeLink._meta.db_table in q["sql"]]
        self.assertEqual(len(links), 2)
        self.assertFalse(any(TeamMembership._meta.db_table in sql for sql in links))
        export = self.client.get(reverse("totp:one_time_audit_export"))
        rows = csv.DictReader(io.StringIO(b"".join(export.streaming_content).decode()))
        self.assertEqual({row["entry_name"] for row in rows}, {"Personal", "Deleted"})

    def test_filtered_page_and_batched_export_preserve_order_across_ties(self):
        OneTimeLink.objects.bulk_create([
            OneTimeLink(
                entry=self.shared, created_by=self.user, audience="user", recipient_user=self.other,
                expires_at=self.expiry, token_hash=f"key-{i}", note="=example\n" + "x" * 90,
            )
            for i in range(405)
        ])
        OneTimeLink.objects.update(created_at=timezone.now())
        ids = list(OneTimeLink.objects.order_by("-pk").values_list("pk", flat=True))
        url = reverse("totp:one_time_team_audit", args=[self.team.pk])
        page = self.client.get(url, {"page": "999", "status": "active", "creator": self.user.pk})
        self.assertEqual((page.context["total_count"], page.context["active_count"]), (405, 405))
        self.assertEqual([r["link"].pk for r in page.context["records"]], ids[-5:])
        export = self.client.get(reverse("totp:one_time_team_audit_export", args=[self.team.pk]))
        with self.assertNumQueries(1) as queries:
            chunks = list(export.streaming_content)
        for field in ("token_hash", "secret_encrypted", "password", "notes"):
            self.assertNotIn(connection.ops.quote_name(field), queries[0]["sql"])
        self.assertGreater(len(chunks), 2)
        self.assertLess(len(chunks), 20)
        rows = list(csv.DictReader(io.StringIO(b"".join(chunks).decode())))
        self.assertEqual([int(row["link_id"]) for row in rows], ids)
        self.assertEqual(rows[-1]["created_by_email"], self.user.email)
        self.assertEqual(rows[-1]["recipient_label"], "本站用户 · reader")
        self.assertEqual(rows[-1]["note"], "'=example\n" + "x" * 90)


class SharingDownloadTests(TransactionTestCase):
    def test_paused_download_releases_reader_and_keeps_order_across_batches(self):
        if connection.vendor != "sqlite" or connection.is_in_memory_db():
            self.skipTest("需要独立的 SQLite 文件连接验证并发写入")
        user = get_user_model().objects.create_user("exporter")
        other = get_user_model().objects.create_user("another")
        entry = TOTPEntry.objects.create(user=user, name="Mail")
        unrelated = TOTPEntry.objects.create(user=other, name="Other")
        now = timezone.now()
        OneTimeLink.objects.bulk_create([
            OneTimeLink(
                entry=entry, created_by=user, token_hash=f"row-{i}", note="x" * 100,
                expires_at=now + timedelta(hours=1),
            )
            for i in range(1050)
        ])
        # 后批次包含主键更大的旧记录和不属于导出者的记录。
        OneTimeLink.objects.create(
            entry=unrelated, created_by=other, token_hash="excluded", expires_at=now + timedelta(hours=1),
        )
        OneTimeLink.objects.update(created_at=now)
        OneTimeLink.objects.filter(token_hash__in=["row-1049", "excluded"]).update(
            created_at=now - timedelta(days=1)
        )
        expected = list(
            OneTimeLink.objects.filter(created_by=user).order_by("-created_at", "-pk").values_list("pk", flat=True)
        )
        self.client.force_login(user)
        response = self.client.get(reverse("totp:one_time_audit_export"))
        self.addCleanup(response.close)
        stream = iter(response.streaming_content)
        with self.assertNumQueries(3) as queries:
            chunks = [next(stream), next(stream)]
            # 模拟慢速客户端下载中途暂停。另一连接必须能提交与下载无关的修改。
            with closing(sqlite3.connect(connection.settings_dict["NAME"], timeout=0.25)) as other_db, other_db:
                other_db.execute("UPDATE totp_totpentry SET name=? WHERE id=?", ("Updated", unrelated.pk))
            chunks.extend(stream)
        self.assertFalse(any(" OFFSET " in query["sql"] for query in queries))
        unrelated.refresh_from_db()
        self.assertEqual(unrelated.name, "Updated")
        rows = csv.DictReader(io.StringIO(b"".join(chunks).decode()))
        self.assertEqual([int(row["link_id"]) for row in rows], expected)

import csv
import io
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.db import connection
from django.test import TestCase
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

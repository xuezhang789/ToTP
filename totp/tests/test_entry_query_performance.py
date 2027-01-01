from django.contrib.auth import get_user_model
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from totp.models import EntryPreference, Group, Team, TOTPEntry


class EntryQueryTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = get_user_model().objects.create_user("list-user")
        cls.other = get_user_model().objects.create_user("other-user")
        cls.team = Team.objects.create(owner=cls.other, name="Engineering")
        cls.team.memberships.create(user=cls.user, role="member")

    def test_recent_pages_keep_all_pins_and_exact_group_counts(self):
        # 相同的创建时间，分页还必须按主键稳定排序。
        now = timezone.now()
        group = Group.objects.create(user=self.user, name="Work")
        rows = TOTPEntry.objects.bulk_create([
            TOTPEntry(user=self.user, name=f"Entry {i}", group=group, created_at=now)
            for i in range(85)
        ])
        deleted = TOTPEntry.all_objects.create(user=self.user, name="Deleted", group=group, is_deleted=True)
        team_entry = TOTPEntry.objects.create(user=self.other, team=self.team, name="Shared")
        pinned = rows[:14] + rows[-2:]
        EntryPreference.objects.bulk_create([
            EntryPreference(user=self.user, entry=entry, pinned=True)
            for entry in [*pinned, deleted, team_entry]
        ])
        EntryPreference.objects.create(user=self.other, entry=rows[25], pinned=True)
        expected = sorted(rows, key=lambda row: (row in pinned, row.pk), reverse=True)
        self.client.force_login(self.user)
        for number in (1, 2, 4, 5, 9, 999):
            with self.subTest(page=number), CaptureQueriesContext(connection) as queries:
                response = self.client.get(reverse("totp:list"), {"space": "personal", "page": number})
            page = response.context["page_obj"]
            self.assertEqual(page.paginator.count, len(rows))
            offset = (min(number, 9) - 1) * 10
            self.assertEqual(list(page), expected[offset:offset + 10])
            self.assertEqual(list(response.context["groups"])[0].entry_count, 85)
            self.assertEqual(sum("totp_entrypreference" in q["sql"] for q in queries), 1)

    def test_personal_page_loads_only_shared_ids_and_invalidates_changed_rows(self):
        self.team.memberships.filter(user=self.user).update(role="admin")
        entry = TOTPEntry.objects.create(user=self.user, name="Mail")
        entry.shared_teams.add(self.team)
        self.client.force_login(self.user)
        headers = {"HTTP_X_REQUESTED_WITH": "entry-search"}
        with CaptureQueriesContext(connection) as queries:
            page = self.client.get(reverse("totp:list"), {"space": "personal"}, **headers)
        self.assertContains(page, f'data-shared="{self.team.pk}"')
        reads = [q["sql"] for q in queries if "totp_totpentry_shared_teams" in q["sql"]]
        self.assertEqual(len(reads), 1)
        self.assertNotIn(" JOIN ", reads[0])
        headers["HTTP_X_LIST_REVISION"] = page.context["list_revision"]
        self.assertEqual(self.client.get(reverse("totp:list"), **headers).status_code, 204)
        entry.shared_teams.clear()
        self.assertContains(self.client.get(reverse("totp:list"), **headers), 'data-shared=""')

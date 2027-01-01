from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from totp.entry_reads import group_choices
from totp.models import EntryPreference, Group, Team, TeamAsset, TOTPEntry
from totp.querysets import list_asset_choices
from totp.views import _purge_trash_throttled


class EntryQueryTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = get_user_model().objects.create_user("list-user")
        cls.other = get_user_model().objects.create_user("other-user")
        cls.team = Team.objects.create(owner=cls.other, name="Engineering")
        cls.team.memberships.create(user=cls.user, role="member")

    def test_deep_pages_keep_pinned_boundary_and_partial_last_page(self):
        instant = timezone.now()
        rows = TOTPEntry.objects.bulk_create([
            TOTPEntry(user=self.user, name=("Deep" if i % 2 else "deep") + str(i // 2), created_at=instant)
            for i in range(533)
        ])
        self.client.force_login(self.user)
        for n in (0, 3, 507, 533):
            EntryPreference.objects.all().delete()
            EntryPreference.objects.bulk_create([
                EntryPreference(user=self.user, entry=e, pinned=True) for e in rows[:n]
            ])
            pins = {e.pk for e in rows[:n]}
            for sort in ("new", "name"):
                expected = sorted(rows, key=lambda e: (
                    e.pk not in pins, e.name.lower() if sort == "name" else "", -e.pk,
                ))
                for number in (50, 51, 53, 54, 999):
                    with self.subTest(sort=sort, pinned=n, page=number):
                        response = self.client.get(reverse("totp:list"), {"page": number, "sort": sort})
                        page = response.context["page_obj"]
                        start = (min(54, number) - 1) * 10
                        self.assertEqual(page.paginator.count, len(rows))
                        self.assertEqual(list(page), expected[start:start + 10])

    def test_team_and_search_pages_sort_only_ids_before_loading_details(self):
        self.client.force_login(self.user)
        for space, team, q in (("personal", None, "Mail"), ("teams", self.team, ""), (f"team:{self.team.pk}", self.team, "")):
            if not space.startswith("team:"):
                items = TOTPEntry.objects.bulk_create([
                    TOTPEntry(user=self.user, team=team, name=f"Mail {i:02d}") for i in range(24)
                ])
                EntryPreference.objects.create(user=self.user, entry=items[0], pinned=True)
            with self.subTest(space=space), CaptureQueriesContext(connection) as queries:
                response = self.client.get(reverse("totp:list"), {"space": space, "q": q, "page": 2})
            page = response.context["page_obj"]
            self.assertEqual(list(page), items[::-1][9:19])
            self.assertEqual(page.paginator.count, 24)
            windows = [q["sql"] for q in queries if "OVER (" in q["sql"]]
            self.assertEqual(len(windows), 1)
            self.assertNotIn('"notes"', windows[0])
            self.assertNotIn('"secret_encrypted"', windows[0])

    def test_personal_refresh_uses_primary_key_order_and_returns_requested_rows_only(self):
        from totp.utils import encrypt_str

        cipher = encrypt_str("JBSWY3DPEHPK3PXP")
        items = TOTPEntry.objects.bulk_create([
            TOTPEntry(user=self.user, name=f"Item-{i}", secret_encrypted=cipher) for i in range(20)
        ])
        self.client.force_login(self.user)
        wanted = [row.pk for row in items[::2]]
        with CaptureQueriesContext(connection) as queries:
            response = self.client.get(reverse("totp:api_tokens"), {
                "space": "personal", "ids": ",".join(map(str, reversed(wanted))),
            })
        self.assertEqual([item["id"] for item in response.json()["items"]], wanted)
        reads = [row["sql"] for row in queries if "secret_encrypted" in row["sql"]]
        self.assertEqual(len(reads), 1)
        self.assertIn("ORDER BY", reads[0])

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

    def test_group_choices_rebind_both_owners_and_keep_empty_groups(self):
        empty = Group.objects.create(user=self.user, name="A")
        work = Group.objects.create(user=self.user, name="B")
        other = Group.objects.create(user=self.other, name="B")
        active = TOTPEntry.objects.create(user=self.user, name="Mail", group=work)
        TOTPEntry.objects.create(user=self.other, name="Calendar", group=other)
        TOTPEntry.objects.create(user=self.other, name="Wrong owner", group=work)

        def check(user, expected):
            with self.assertNumQueries(1):
                actual = [(g.id, g.name, g.entry_count) for g in group_choices(user)]
            self.assertEqual(actual, expected)

        check(self.user, [(empty.pk, "A", 0), (work.pk, "B", 1)])
        check(self.other, [(other.pk, "B", 1)])
        TOTPEntry.objects.filter(pk=active.pk).update(is_deleted=True)
        check(self.user, [(empty.pk, "A", 0), (work.pk, "B", 0)])
        TOTPEntry.all_objects.filter(pk=active.pk).update(is_deleted=False, group=empty)
        check(self.user, [(empty.pk, "A", 1), (work.pk, "B", 0)])

    def test_group_and_name_pagination_preserve_ties_pins_and_search(self):
        self.client.force_login(self.user)
        group = Group.objects.create(user=self.user, name="Workspace_100%")
        instant = timezone.now()
        rows = TOTPEntry.objects.bulk_create([
            TOTPEntry(user=self.user, group=group if i < 60 else None, created_at=instant,
                      name=("A" if i % 2 else "a") + str(i // 2))
            for i in range(110)
        ])
        pins = [rows[0], rows[1], rows[50], rows[85]]
        EntryPreference.objects.bulk_create([
            EntryPreference(user=self.user, entry=row, pinned=True, favorite=True) for row in pins
        ])
        EntryPreference.objects.create(user=self.other, entry=rows[6], pinned=True)
        TOTPEntry.objects.create(user=self.other, name="Hidden", group=group)
        TOTPEntry.all_objects.create(user=self.user, name="Deleted", group=group, is_deleted=True)

        def page(**params):
            return self.client.get(reverse("totp:list"), params).context["page_obj"]

        for group_id, subset in ((group.pk, rows[:60]), (0, rows[60:]), ("", rows)):
            for sort in ("name", "new"):
                expected = sorted(subset, key=lambda row: (
                    row not in pins, row.name.lower() if sort == "name" else "", -row.pk,
                ))
                for number in (1, 2, 999):
                    with self.subTest(group=group_id, sort=sort, page=number):
                        result = page(group=group_id, sort=sort, page=number)
                        self.assertEqual(result.paginator.count, len(subset))
                        start = (result.number - 1) * 10
                        self.assertEqual(list(result), expected[start:start + 10])
        self.assertEqual(page(q="SPACE_100%").paginator.count, 60)
        self.assertEqual(page(q="SPACE_100%", favorites="1").paginator.count, 3)
        self.assertEqual(page(q="SPACE_100%", group=0).paginator.count, 0)
        self.assertEqual(page(group=group.pk + 99).paginator.count, 0)

    def test_refresh_scope_matches_list_and_rechecks_grants(self):
        selected = TeamAsset.objects.create(team=self.team, name="Restricted", access="selected")
        membership = self.team.memberships.get(user=self.user)
        selected.viewers.add(membership)
        public = TOTPEntry.objects.create(user=self.other, name="Public", team=self.team)
        private = TOTPEntry.objects.create(user=self.other, name="Private", team=self.team, asset=selected)
        shared = TOTPEntry.objects.create(user=self.other, name="Shared")
        shared.shared_teams.add(self.team)
        hidden = TOTPEntry.objects.create(user=self.other, name="Hidden")
        # 即使历史数据中出现异常的跨团队共享，也不能绕过资产和团队限制。
        foreign = Team.objects.create(owner=self.other, name="Other")
        foreign_entry = TOTPEntry.objects.create(user=self.other, team=foreign, name="Other team")
        deleted = TOTPEntry.all_objects.create(user=self.other, team=self.team, name="Deleted", is_deleted=True)
        private.shared_teams.add(self.team)
        foreign_entry.shared_teams.add(self.team)
        ids = [public.pk, private.pk, shared.pk, hidden.pk, foreign_entry.pk, deleted.pk]

        def check(expected):
            for by_id in (False, True):
                for query in (
                    TOTPEntry.objects.in_team(self.team, viewer=self.user, by_id=by_id),
                    TOTPEntry.objects.team_codes(self.user, by_id=by_id),
                    TOTPEntry.objects.for_user(self.user, by_id=by_id),
                ):
                    with self.assertNumQueries(1):
                        self.assertCountEqual(query.filter(pk__in=ids), expected)

        check([public, private, shared])
        selected.viewers.clear()
        shared.shared_teams.clear()
        check([public])
        membership.delete()
        check([])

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

    def test_asset_choices_keep_order_versions_and_current_grants(self):
        items = TeamAsset.objects.bulk_create([
            TeamAsset(team=self.team, name=name) for name in ('运维 "A"', 'a,b', 'A', '开发组')
        ])
        private = TeamAsset.objects.create(team=self.team, name="Private", access="selected")
        membership = self.team.memberships.get(user=self.user)
        private.viewers.add(membership)
        with self.assertNumQueries(1):
            choices = list_asset_choices(self.team, self.user)
        self.assertEqual(
            [(c.pk, c.name, c.access, c.updated_at.isoformat()) for c in choices],
            [(a.pk, a.name, a.access, a.updated_at.isoformat()) for a in sorted([*items, private], key=lambda a: a.name)],
        )
        private.viewers.clear()
        self.assertNotIn(private.pk, [c.pk for c in list_asset_choices(self.team, self.user)])
        membership.delete()
        self.assertEqual(list_asset_choices(self.team, self.user), [])

    def test_purge_batches_expired_entries_and_skips_other_teams(self):
        expired = timezone.now() - timedelta(days=31)
        recent = timezone.now() - timedelta(days=2)
        managed = Team.objects.create(owner=self.user, name="Managed")
        managed.memberships.create(user=self.user, role="owner")
        TOTPEntry.all_objects.bulk_create([
            TOTPEntry(user=self.user, team=managed if i % 2 else None, name=str(i), is_deleted=True, deleted_at=expired)
            for i in range(405)
        ])
        retained = TOTPEntry.all_objects.bulk_create([
            TOTPEntry(user=self.other, name="Other", is_deleted=True, deleted_at=expired),
            TOTPEntry(user=self.user, name="Member", team=self.team, is_deleted=True, deleted_at=expired),
            TOTPEntry(user=self.user, name="New", is_deleted=True, deleted_at=recent),
        ])
        TOTPEntry.purge_expired_trash(user=self.user)
        self.assertCountEqual(TOTPEntry.all_objects.all(), retained)
        with CaptureQueriesContext(connection) as queries:
            TOTPEntry.purge_expired_trash(user=self.user)
        self.assertEqual(len(queries), 1)
        self.assertNotIn("secret_encrypted", queries[0]["sql"])

    def test_overlapping_list_requests_do_not_repeat_cleanup_and_failure_can_retry(self):
        key = f"totp:purge_trash:v1:{self.user.pk}"
        cache.delete(key)
        self.addCleanup(cache.delete, key)
        with patch.object(TOTPEntry, "purge_expired_trash") as purge:
            purge.side_effect = RuntimeError("cleanup unavailable")
            with self.assertRaises(RuntimeError):
                _purge_trash_throttled(self.user)
            purge.side_effect = lambda user: _purge_trash_throttled(user)
            _purge_trash_throttled(self.user)
            _purge_trash_throttled(self.user)
            self.assertEqual(purge.call_count, 2)

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.db import OperationalError, connection, connections, transaction
from django.http import Http404
from django.test import Client, TestCase, TransactionTestCase
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from totp.models import EntryPreference, Group, SortPreference, Team, TOTPEntry
from totp.preferences import _save_preference
from totp.utils import encrypt_str


class EntryPreferenceTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model().objects
        cls.owner = users.create_user("prefs_owner")
        cls.member = users.create_user("prefs_member")
        cls.team = Team.objects.create(owner=cls.owner, name="Engineering")
        cls.team.memberships.create(user=cls.owner, role="owner")
        cls.membership = cls.team.memberships.create(user=cls.member, role="member")
        cls.space = f"team:{cls.team.pk}"
        cls.list_url = reverse("totp:list")
        cls.sort_url = reverse("totp:sort_preference")
        cls.secret = encrypt_str("JBSWY3DPEHPK3PXP")

    def setUp(self):
        self.client.force_login(self.owner)

    def entry(self, name, **fields):
        return TOTPEntry.objects.create(user=self.owner, name=name, secret_encrypted=self.secret, **fields)

    def preference(self, entry, expected=302, **data):
        response = self.client.post(reverse("totp:preference", args=[entry.pk]), data)
        self.assertEqual(response.status_code, expected)

    def names(self, **params):
        response = self.client.get(self.list_url, params)
        self.assertEqual(response.status_code, 200)
        return [entry.name for entry in response.context["page_obj"]]

    def test_pin_precedes_every_sort_and_omitted_fields_clear_preferences(self):
        first = self.entry("Zulu")
        second = self.entry("Alpha")
        third = self.entry("Charlie")
        self.entry("Bravo")
        self.assertEqual(self.names(), ["Bravo", "Charlie", "Alpha", "Zulu"])
        self.preference(first, pinned="1", rank="99999", favorite="1")
        self.preference(second, rank="10")
        self.preference(third, rank="2")
        self.assertEqual(self.names(sort="new"), ["Zulu", "Bravo", "Charlie", "Alpha"])
        self.assertEqual(self.names(sort="name"), ["Zulu", "Alpha", "Bravo", "Charlie"])
        self.assertEqual(self.names(sort="custom"), ["Zulu", "Charlie", "Alpha", "Bravo"])
        self.assertEqual(self.names(favorites="1"), ["Zulu"])
        self.preference(first)
        self.assertEqual(self.names(favorites="1"), [])
        self.assertEqual(self.names(sort="name"), ["Alpha", "Bravo", "Charlie", "Zulu"])
        self.preference(second, rank="")
        self.assertEqual(self.names(sort="custom")[0], "Charlie")

    def test_sort_default_persists_for_one_user_across_sessions(self):
        self.entry("Alpha", team=self.team)
        self.entry("Bravo", team=self.team)
        self.assertEqual(self.client.post(self.sort_url, {"sort": "name"}).status_code, 302)
        self.assertEqual(self.names(space=self.space, sort="new"), ["Bravo", "Alpha"])
        self.client.logout()
        self.client.force_login(self.owner)
        self.assertEqual(self.names(space=self.space), ["Alpha", "Bravo"])
        self.client.force_login(self.member)
        self.assertEqual(self.names(space=self.space), ["Bravo", "Alpha"])

    def test_unknown_saved_order_falls_back_without_overwriting_preferences(self):
        self.entry("Alpha")
        self.entry("Bravo")
        saved = SortPreference.objects.create(user=self.owner, mode="legacy")
        self.assertEqual(self.names(), ["Bravo", "Alpha"])
        self.assertEqual(self.names(sort="name"), ["Alpha", "Bravo"])
        saved.refresh_from_db()
        self.assertEqual(saved.mode, "legacy")

    def test_read_only_member_preferences_are_personal_and_do_not_preserve_access(self):
        team_entry = self.entry("Shared", team=self.team)
        self.entry("Recent", team=self.team)
        personal = self.entry("Personal")
        personal.shared_teams.add(self.team)
        self.client.force_login(self.member)
        self.preference(team_entry, favorite="1", pinned="1")
        self.preference(personal, favorite="1")
        self.assertEqual(self.names(space=self.space, favorites="1"), ["Shared", "Personal"])
        self.assertEqual(self.names(space="teams", favorites="1"), ["Shared", "Personal"])
        self.assertEqual(self.names(favorites="1"), [])
        self.client.force_login(self.owner)
        self.assertEqual(self.names(favorites="1"), [])
        self.assertEqual(self.names(space=self.space, favorites="1"), [])
        self.assertEqual(self.names(space=self.space), ["Personal", "Recent", "Shared"])
        self.client.force_login(self.member)
        personal.shared_teams.remove(self.team)
        self.preference(personal, expected=404, favorite="1")
        self.assertEqual(self.names(space="teams", favorites="1"), ["Shared"])
        self.membership.delete()
        self.preference(team_entry, expected=404, pinned="1")
        self.assertEqual(self.names(space="teams", favorites="1"), [])

    def test_favorite_filter_applies_before_pagination_and_combines_with_search_and_group(self):
        group = Group.objects.create(user=self.owner, name="Clients")
        for index in range(12):
            self.preference(self.entry(f"Mail {index:02}", group=group), favorite="1")
        self.preference(self.entry("Mail elsewhere"), favorite="1")
        self.preference(self.entry("Other", group=group), favorite="1")
        self.entry("Mail without favorite", group=group)
        filters = {"favorites": "1", "sort": "name", "group": group.pk, "q": "Mail"}
        self.assertEqual(self.names(**filters), [f"Mail {index:02}" for index in range(10)])
        self.assertEqual(self.names(**filters, page=2), ["Mail 10", "Mail 11"])

    def test_invalid_input_and_trashed_entries_cannot_change_preferences(self):
        invalid = reverse("totp:preference", args=[2**63])
        self.assertEqual(self.client.post(invalid, {"favorite": "1"}).status_code, 404)
        entry = self.entry("Example")
        self.preference(entry, favorite="1", rank="1")
        for rank in ("-1", "0", "100000", "2.5", "word", "9" * 200):
            with self.subTest(rank=rank):
                self.preference(entry, expected=400, rank=rank)
        self.assertEqual(self.names(favorites="1"), ["Example"])
        self.assertEqual(self.client.post(self.sort_url, {"sort": "unsupported"}).status_code, 400)
        entry.is_deleted = True
        entry.save(update_fields=["is_deleted"])
        self.preference(entry, expected=404, pinned="1")
        self.assertEqual(self.names(favorites="1"), [])

    def test_entry_preference_preserves_page_and_sort_but_new_order_starts_at_first_page(self):
        entry = self.entry("Mail")
        query = "?space=personal&q=Mail&sort=name&page=2"
        edit = reverse("totp:preference", args=[entry.pk])
        response = self.client.post(edit + query + "&modal=add", {"favorite": "1"})
        self.assertRedirects(response, self.list_url + query, fetch_redirect_response=False)
        self.assertContains(self.client.get(self.list_url + query), 'name="sort" value="name"')
        response = self.client.post(self.sort_url + query, {"sort": "custom"})
        self.assertRedirects(response, self.list_url + "?space=personal&q=Mail", fetch_redirect_response=False)

    def test_mutations_require_post_login_and_csrf(self):
        url = reverse("totp:preference", args=[self.entry("Example").pk])
        secure = Client(enforce_csrf_checks=True)
        secure.force_login(self.owner)
        for endpoint, body in [(url, {"favorite": "1"}), (self.sort_url, {"sort": "name"})]:
            self.assertEqual(self.client.get(endpoint).status_code, 405)
            self.assertEqual(secure.post(endpoint, body).status_code, 403)
            self.assertIn(reverse("accounts:login"), Client().post(endpoint, body).url)

    def test_other_device_changes_invalidate_live_list_and_row_revisions(self):
        entry = self.entry("Example")
        current = self.client.get(self.list_url)
        previous_row = current.context["page_obj"][0].row_revision
        self.preference(entry, favorite="1")
        updated = self.client.get(
            self.list_url, HTTP_X_REQUESTED_WITH="entry-search",
            HTTP_X_LIST_VIEWER=str(self.owner.pk), HTTP_X_LIST_ROWS=previous_row,
            HTTP_X_LIST_REVISION=current.context["list_revision"],
        )
        self.assertEqual(updated.status_code, 200)
        self.assertFalse(updated.context["page_obj"][0].unchanged)

    def test_stale_personal_edits_do_not_undo_another_tabs_pin_or_rank(self):
        entry = self.entry("Mail")
        url = reverse("totp:preference", args=[entry.pk])
        self.preference(entry, pinned="1", rank="4")
        # 旧页面打开时还没有收藏、置顶和序号。
        response = self.client.post(url, {"previous": "0:0:", "favorite": "1"}, follow=True)
        self.assertContains(response, "偏好已在其他页面更新")
        pref = entry.preferences.get()
        self.assertEqual((pref.favorite, pref.pinned, pref.rank), (False, True, 4))
        self.client.post(url, {"previous": "0:1:4", "favorite": "1"})
        pref.refresh_from_db()
        self.assertEqual((pref.favorite, pref.pinned, pref.rank), (True, False, None))

    def test_preference_checks_grant_and_previous_values_before_upsert(self):
        entry = self.entry("Workspace", team=self.team)
        self.client.force_login(self.member)
        self.preference(entry, previous="0:0:", pinned="1", rank="6")
        with CaptureQueriesContext(connection) as queries:
            self.preference(entry, previous="0:1:6", favorite="1")
        changes = [q["sql"] for q in queries if "totp_entrypreference" in q["sql"]]
        self.assertEqual(len(changes), 2)
        self.assertIn("SELECT", changes[0])
        self.assertIn("ON CONFLICT", changes[1])
        self.preference(entry, previous="0:1:6", pinned="1")
        self.preference(entry, previous="bad", pinned="1")
        self.membership.delete()
        self.preference(entry, expected=404, previous="1:0:", rank="3")
        old = entry.preferences.get(user=self.member)
        self.assertEqual((old.favorite, old.pinned, old.rank), (True, False, None))

    def test_only_busy_before_begin_is_retried(self):
        entry = self.entry("Office")
        busy = OperationalError()
        busy.__cause__ = sqlite3.OperationalError()
        busy.__cause__.sqlite_errorcode = sqlite3.SQLITE_BUSY
        original = transaction.atomic
        values = {"favorite": True, "pinned": False, "rank": None}
        called = []

        def blocked_once(*args, **kwargs):
            if not called:
                called.append(True)
                raise busy
            return original(*args, **kwargs)

        with patch("totp.preferences.transaction.atomic", side_effect=blocked_once):
            self.assertTrue(_save_preference(self.owner, entry.pk, "0:0:", values))
        self.assertEqual(entry.preferences.count(), 1)
        with patch("totp.preferences.transaction.atomic", side_effect=busy) as begin:
            self.assertIsNone(_save_preference(self.owner, entry.pk, None, values))
            self.assertEqual(begin.call_count, 2)
        with patch("totp.preferences.transaction.atomic", side_effect=OperationalError) as begin:
            with self.assertRaises(OperationalError):
                _save_preference(self.owner, entry.pk, None, values)
            self.assertEqual(begin.call_count, 1)
        writes = []

        def fail_write(execute, sql, params, many, context):
            if sql.startswith(("INSERT ", "UPDATE ")):
                writes.append(sql)
                raise busy
            return execute(sql, params, many, context)

        with connection.execute_wrapper(fail_write):
            with self.assertRaises(OperationalError):
                _save_preference(self.owner, entry.pk, None, values)
        self.assertEqual(len(writes), 1)

    def test_busy_response_includes_retry_hint(self):
        entry = self.entry("Busy")
        with patch("totp.preferences._save_preference", return_value=None):
            response = self.client.post(reverse("totp:preference", args=[entry.pk]), {"favorite": "1"})
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response["Retry-After"], "2")
        self.assertFalse(entry.preferences.exists())


class PreferenceRaceTests(TransactionTestCase):
    def enable_wal(self):
        if connection.vendor != "sqlite" or connection.is_in_memory_db():
            self.skipTest("需要 SQLite 文件库")

        def restore():
            connection.close()
            with connection.cursor() as cursor:
                cursor.execute("PRAGMA journal_mode=DELETE")
                self.assertEqual(cursor.fetchone(), ("delete",))

        with connection.cursor() as cursor:
            cursor.execute("PRAGMA journal_mode")
            if cursor.fetchone() == ("delete",):
                self.addCleanup(restore)
            cursor.execute("PRAGMA journal_mode=WAL")
            self.assertEqual(cursor.fetchone(), ("wal",))

    def test_wal_checks_access_previous_and_does_not_replay_busy_writes(self):
        self.enable_wal()
        owner = get_user_model().objects.create_user("owner")
        other = get_user_model().objects.create_user("other")
        entry = TOTPEntry.objects.create(user=owner, name="Mail")
        values = {"favorite": True, "pinned": False, "rank": 9}
        with CaptureQueriesContext(connection) as queries:
            self.assertTrue(_save_preference(owner, entry.pk, "0:0:", values))
        self.assertEqual(sum("INSERT INTO" in q["sql"] for q in queries), 1)
        self.assertFalse(any("BEGIN" in q["sql"] for q in queries))
        self.assertFalse(_save_preference(owner, entry.pk, "0:0:", dict(values, rank=5)))
        self.assertTrue(_save_preference(owner, entry.pk, "1:0:9", dict(values, rank=8)))
        with self.assertRaises(Http404):
            _save_preference(other, entry.pk, "0:0:", values)
        with patch("totp.preferences._write_personal_wal") as write:
            busy = OperationalError()
            busy.__cause__ = sqlite3.OperationalError()
            busy.__cause__.sqlite_errorcode = sqlite3.SQLITE_BUSY
            write.side_effect = busy
            self.assertIsNone(_save_preference(owner, entry.pk, "1:0:8", values))
            write.assert_called_once()
        TOTPEntry.objects.filter(pk=entry.pk).update(is_deleted=True)
        with self.assertRaises(Http404):
            _save_preference(owner, entry.pk, "1:0:8", values)
        self.assertEqual(entry.preferences.get().rank, 8)

    def test_wal_probe_is_reused_only_on_the_same_open_connection(self):
        self.enable_wal()
        owner = get_user_model().objects.create_user("owner")
        entry = TOTPEntry.objects.create(user=owner, name="Mail")
        values = {"favorite": True, "pinned": False, "rank": 1}
        with CaptureQueriesContext(connection) as queries:
            self.assertTrue(_save_preference(owner, entry.pk, "0:0:", values))
            self.assertTrue(_save_preference(owner, entry.pk, "1:0:1", dict(values, rank=2)))
        self.assertEqual(sum("PRAGMA main.journal_mode" in q["sql"] for q in queries), 1)

        connection.close()
        with CaptureQueriesContext(connection) as queries:
            self.assertTrue(_save_preference(owner, entry.pk, "1:0:2", dict(values, rank=3)))
        self.assertEqual(sum("PRAGMA main.journal_mode" in q["sql"] for q in queries), 1)

    def test_wal_updates_preserve_preference_ids_and_sequence(self):
        self.enable_wal()
        owner = get_user_model().objects.create_user("owner")
        first, last, new = [
            TOTPEntry.objects.create(user=owner, name=name) for name in ("Mail", "Work", "Chat")
        ]
        low = EntryPreference.objects.create(user=owner, entry=first, favorite=True)
        high = EntryPreference.objects.create(user=owner, entry=last, favorite=True)
        values = {"favorite": True, "pinned": False, "rank": 1}

        def rows():
            prefs = EntryPreference.objects.filter(user=owner).order_by("pk")
            return list(prefs.values_list("pk", "entry_id", "rank"))

        self.assertTrue(_save_preference(owner, first.pk, "1:0:", values))
        self.assertEqual(rows(), [(low.pk, first.pk, 1), (high.pk, last.pk, None)])
        self.assertTrue(_save_preference(owner, last.pk, None, dict(values, rank=2)))
        expected = [(low.pk, first.pk, 1), (high.pk, last.pk, 2)]
        self.assertEqual(rows(), expected)
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT seq FROM sqlite_sequence WHERE name=%s", (EntryPreference._meta.db_table,)
            )
            self.assertEqual(cursor.fetchone(), (high.pk,))
        self.assertTrue(_save_preference(owner, new.pk, "0:0:", dict(values, rank=3)))
        self.assertEqual(rows(), [*expected, (high.pk + 1, new.pk, 3)])

    def test_wal_clear_only_affects_active_personal_entries_with_matching_revision(self):
        self.enable_wal()
        owner = get_user_model().objects.create_user("owner")
        entry = TOTPEntry.objects.create(user=owner, name="Mail")
        pref = EntryPreference.objects.create(user=owner, entry=entry, pinned=True)
        clear = {"favorite": False, "pinned": False, "rank": None}
        self.assertFalse(_save_preference(owner, entry.pk, "0:0:", clear))
        self.assertTrue(EntryPreference.objects.filter(pk=pref.pk).exists())
        with CaptureQueriesContext(connection) as queries:
            self.assertTrue(_save_preference(owner, entry.pk, "0:1:", clear))
        self.assertFalse(any("BEGIN" in q["sql"] for q in queries))
        self.assertFalse(entry.preferences.exists())
        self.assertTrue(_save_preference(owner, entry.pk, "0:0:", clear))

    def test_wal_rechecks_team_grant_on_every_write(self):
        self.enable_wal()
        owner = get_user_model().objects.create_user("team_owner")
        team = Team.objects.create(name="Engineering", owner=owner)
        membership = team.memberships.create(user=owner, role="owner")
        entry = TOTPEntry.objects.create(user=owner, name="Team entry", team=team)
        values = {"favorite": True, "pinned": False, "rank": None}
        self.assertTrue(_save_preference(owner, entry.pk, "0:0:", values))
        membership.delete()
        with self.assertRaises(Http404):
            _save_preference(owner, entry.pk, "1:0:", dict(values, pinned=True))
        self.assertFalse(entry.preferences.get().pinned)

    def test_same_original_value_only_allows_one_concurrent_change(self):
        self.check_concurrent_changes("original")
        self.enable_wal()
        self.check_concurrent_changes("wal")

    def check_concurrent_changes(self, username):
        user = get_user_model().objects.create_user(username)
        entry = TOTPEntry.objects.create(user=user, name="Two tabs", secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"))
        barrier = Barrier(2)

        def save(rank):
            try:
                barrier.wait(timeout=10)
                values = {"favorite": True, "pinned": False, "rank": rank}
                return _save_preference(user, entry.pk, "0:0:", values)
            finally:
                connections.close_all()

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(save, [1, 2]))
        self.assertCountEqual(results, [True, False])
        self.assertEqual(EntryPreference.objects.get(user=user, entry=entry).rank, results.index(True) + 1)

from django.contrib.auth import get_user_model
from django.test import Client, TestCase
from django.urls import reverse

from totp.models import Group, SortPreference, Team, TOTPEntry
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

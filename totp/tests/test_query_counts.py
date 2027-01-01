from django.contrib.auth import get_user_model
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from totp.models import EntryPreference, OneTimeLink, Team, TeamAsset, TeamInvitation, TeamMembership, TOTPEntry
from totp.utils import encrypt_str


class QueryCountGuardrailTests(TestCase):
    def setUp(self):
        user_model = get_user_model()
        self.user = user_model.objects.create_user(
            username="queryguard",
            password="StrongPassword123!",
        )

    def test_list_view_query_count_is_bounded(self):
        self.client.force_login(self.user)
        for i in range(25):
            TOTPEntry.objects.create(
                user=self.user,
                name=f"Entry {i}",
                secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
            )
        with CaptureQueriesContext(connection) as ctx:
            res = self.client.get(reverse("totp:list"))
        self.assertEqual(res.status_code, 200)
        self.assertLessEqual(len(ctx), 25)

    def test_search_counts_preferences_only_for_favorites(self):
        self.client.force_login(self.user)
        entries = TOTPEntry.objects.bulk_create([
            TOTPEntry(user=self.user, name=f"Office {i:02}") for i in range(30)
        ])
        EntryPreference.objects.bulk_create([
            EntryPreference(user=self.user, entry=entry, favorite=True) for entry in entries[:11]
        ])
        for favorites, total, last_page in (("", 30, 3), ("1", 11, 2)):
            with self.subTest(favorites=favorites), CaptureQueriesContext(connection) as queries:
                response = self.client.get(reverse("totp:list"), {
                    "q": "Office", "favorites": favorites, "sort": "custom", "page": 3,
                })
            page = response.context["page_obj"]
            self.assertEqual(page.paginator.count, total)
            self.assertEqual(page.number, last_page)
            joins = [q for q in queries if EntryPreference._meta.db_table in q["sql"]]
            self.assertEqual(len(joins), 2 if favorites else 1)

    def test_share_page_combines_totals_and_rechecks_entry_access(self):
        self.client.force_login(self.user)
        owner = get_user_model().objects.create_user("team-lead")
        team = Team.objects.create(name="Testing", owner=owner)
        membership = team.memberships.create(user=self.user, role="admin")
        entry = TOTPEntry.objects.create(user=owner, team=team, name="Team login")
        expiry = timezone.now() + timezone.timedelta(minutes=10)
        OneTimeLink.objects.bulk_create([
            OneTimeLink(entry=entry, created_by=self.user, token_hash=f"sample{i}",
                        expires_at=expiry, view_count=1 if i < 4 else 0)
            for i in range(23)
        ])
        audits = [reverse("totp:one_time_audit"), reverse("totp:one_time_team_audit", args=[team.pk])]
        for url in audits:
            with self.subTest(url=url), CaptureQueriesContext(connection) as queries:
                response = self.client.get(url, {"space": "team", "page": 2})
            self.assertEqual(response.context["total_count"], 23)
            self.assertEqual(response.context["active_count"], 19)
            self.assertEqual(len(response.context["records"]), 3)
            table = connection.ops.quote_name(OneTimeLink._meta.db_table)
            self.assertEqual(sum(f"FROM {table} " in q["sql"] for q in queries), 2)
            filtered = self.client.get(url, {"space": "team", "status": "used"})
            self.assertEqual(filtered.context["total_count"], 4)
            self.assertEqual(filtered.context["active_count"], 0)
        membership.delete()
        hidden = self.client.get(audits[0], {"space": "team"})
        self.assertEqual(hidden.context["total_count"], 0)
        self.assertEqual(hidden.context["active_count"], 0)
        profile = self.client.get(reverse("accounts:profile"))
        self.assertEqual(profile.context["security_summary"]["active_links"], 0)

    def test_shared_entry_is_counted_once_and_member_search_omits_edit_fields(self):
        owner = get_user_model().objects.create_user("leader")
        teams = [Team.objects.create(name=f"Office {n}", owner=owner) for n in range(2)]
        for team in teams:
            team.memberships.create(user=self.user, role="member")
        shared = TOTPEntry.objects.create(user=owner, name="Shared")
        shared.shared_teams.add(*teams)
        TOTPEntry.objects.create(user=owner, team=teams[0], name="Project", tags="Release", notes="内部资料")
        self.client.force_login(self.user)
        summary = self.client.get(reverse("accounts:profile")).context["security_summary"]
        self.assertEqual(summary["total_entries"], 2)
        self.assertEqual(summary["team_entries"], 2)
        for space in ("teams", f"team:{teams[0].pk}"):
            response = self.client.get(reverse("totp:list"), {"space": space, "q": "Release"})
            self.assertContains(response, "Project")
            self.assertNotContains(response, "内部资料")
            deferred = response.context["entries"][0].get_deferred_fields()
            self.assertTrue({"website", "tags", "notes", "secret_encrypted"} <= deferred)

    def test_large_team_pages_count_and_fetch_visible_rows_once(self):
        self.client.force_login(self.user)
        teams = [Team.objects.create(owner=self.user, name=f"Team {i}") for i in range(10)]
        for team in teams:
            team.memberships.create(user=self.user, role="owner")
        TOTPEntry.objects.bulk_create([
            TOTPEntry(user=self.user, team=team, name=f"Entry {n:02}", tags="Demo")
            for team in teams for n in range(30)
        ])
        url = reverse("totp:list")
        # 预热与列表无关的会话和回收站清理。
        self.client.get(url)
        entry_table = connection.ops.quote_name(TOTPEntry._meta.db_table)
        for space, total in [("teams", 300), (f"team:{teams[0].pk}", 30)]:
            params = {"space": space, "q": "demo", "page": total // 10}
            headers = {"HTTP_X_REQUESTED_WITH": "entry-search"}
            for status in (200, 204):
                with self.subTest(space=space, status=status), CaptureQueriesContext(connection) as ctx:
                    response = self.client.get(url, params, **headers)
                self.assertEqual(response.status_code, status)
                reads = [q["sql"] for q in ctx if f"FROM {entry_table} " in q["sql"]]
                self.assertEqual(len(reads), 1)
                if status == 200:
                    page = response.context["page_obj"]
                    self.assertEqual(page.paginator.count, total)
                    self.assertEqual(page.number, total // 10)
                    self.assertEqual(len(page), 10)
                    headers["HTTP_X_LIST_REVISION"] = response.context["list_revision"]

    def test_teams_overview_query_count_is_bounded(self):
        self.client.force_login(self.user)
        for i in range(8):
            team = Team.objects.create(owner=self.user, name=f"Team {i}")
            TeamMembership.objects.create(team=team, user=self.user, role=TeamMembership.Role.OWNER)
        with CaptureQueriesContext(connection) as ctx:
            res = self.client.get(reverse("totp:teams"))
        self.assertEqual(res.status_code, 200)
        self.assertLessEqual(len(ctx), 25)
        table = connection.ops.quote_name(TeamMembership._meta.db_table)
        self.assertEqual(sum(f"FROM {table} " in q["sql"] for q in ctx), 1)
        self.assertEqual(res.context["page_obj"].paginator.count, 8)

    def test_team_home_query_count_is_bounded(self):
        self.client.force_login(self.user)
        team = Team.objects.create(owner=self.user, name="Perf Home")
        TeamMembership.objects.create(team=team, user=self.user, role=TeamMembership.Role.OWNER)
        asset = TeamAsset.objects.create(team=team, name="Infra")
        TOTPEntry.objects.create(
            user=self.user,
            team=team,
            asset=asset,
            name="Assigned Entry",
            secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )
        TOTPEntry.objects.create(
            user=self.user,
            team=team,
            name="Unassigned Entry",
            secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )
        TeamInvitation.objects.create(
            team=team,
            inviter=self.user,
            invitee=self.user,
            role=TeamMembership.Role.MEMBER,
        )
        with CaptureQueriesContext(connection) as ctx:
            res = self.client.get(reverse("totp:team_home", args=[team.id]))
        self.assertEqual(res.status_code, 200)
        self.assertLessEqual(len(ctx), 12)

    def test_team_actions_panel_query_count_is_bounded(self):
        self.client.force_login(self.user)
        team = Team.objects.create(owner=self.user, name="Perf Risk")
        TeamMembership.objects.create(team=team, user=self.user, role=TeamMembership.Role.OWNER)
        other = get_user_model().objects.create_user(
            username="perfmember",
            password="StrongPassword123!",
        )
        TeamMembership.objects.create(team=team, user=other, role=TeamMembership.Role.MEMBER)
        entry = TOTPEntry.objects.create(
            user=self.user,
            team=team,
            name="Risk Entry",
            secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )
        TeamInvitation.objects.create(
            team=team,
            inviter=self.user,
            invitee=other,
            role=TeamMembership.Role.MEMBER,
        )
        for idx in range(3):
            OneTimeLink.objects.create(
                entry=entry,
                created_by=self.user,
                token_hash=f"{idx:064d}",
                expires_at=timezone.now() + timezone.timedelta(minutes=10),
                max_views=3,
                last_viewed_at=timezone.now() if idx % 2 == 0 else None,
            )
        with CaptureQueriesContext(connection) as ctx:
            res = self.client.get(reverse("totp:team_actions_panel", args=[team.id]))
        self.assertEqual(res.status_code, 200)
        self.assertLessEqual(len(ctx), 15)

    def test_team_assets_query_count_is_bounded(self):
        self.client.force_login(self.user)
        team = Team.objects.create(owner=self.user, name="Perf Assets")
        TeamMembership.objects.create(team=team, user=self.user, role=TeamMembership.Role.OWNER)
        asset = TeamAsset.objects.create(team=team, name="Infra")
        asset.owners.add(self.user)
        TOTPEntry.objects.create(
            user=self.user,
            team=team,
            asset=asset,
            name="Asset Entry",
            secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )
        TOTPEntry.objects.create(
            user=self.user,
            team=team,
            name="Unassigned Asset Entry",
            secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )

        with CaptureQueriesContext(connection) as ctx:
            res = self.client.get(reverse("totp:team_assets", args=[team.id]))
        self.assertEqual(res.status_code, 200)
        self.assertLessEqual(len(ctx), 10)

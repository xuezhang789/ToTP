from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone

from totp.entry_reads import asset_rows, team_entries, token_rows
from totp.models import Team, TeamAsset, TOTPEntry


class EntryReadTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        create = get_user_model().objects.create_user
        cls.owner, cls.member = create("owner"), create("member")
        cls.team = Team.objects.create(owner=cls.owner, name="A")
        cls.other = Team.objects.create(owner=cls.owner, name="B")
        cls.team.memberships.create(user=cls.owner, role="owner")
        cls.membership = cls.team.memberships.create(user=cls.member)
        cls.other.memberships.create(user=cls.member)
        cls.asset = TeamAsset.objects.create(team=cls.team, name="Selected", access="selected")
        cls.asset.viewers.add(cls.membership)
        cls.public = TeamAsset.objects.create(team=cls.other, name="Public")

        def entry(name, **fields):
            return TOTPEntry.objects.create(name=name, secret_encrypted=f"test-{name}", **fields)

        cls.mine = entry("Mine", user=cls.member)
        cls.private = entry("Private", user=cls.owner)
        cls.shared = entry("Shared", user=cls.owner)
        cls.shared.shared_teams.add(cls.team)
        cls.restricted = entry("Restricted", user=cls.owner, team=cls.team, asset=cls.asset)
        cls.second = entry("Second", user=cls.owner, team=cls.other, asset=cls.public)
        cls.ids = [cls.second.pk, cls.restricted.pk, cls.shared.pk, cls.private.pk, cls.mine.pk]

    def check_scopes(self, user, team, ids):
        by_id = ids is not None
        scopes = {
            "team": TOTPEntry.objects.in_team(team, viewer=user, by_id=by_id),
            "teams": TOTPEntry.objects.team_codes(user, by_id=by_id),
            "personal": TOTPEntry.objects.filter(user=user, team__isnull=True),
            "": TOTPEntry.objects.for_user(user, by_id=by_id),
        }
        for space, entries in scopes.items():
            with self.subTest(user=user.pk, team=team.pk, space=space, ids=ids):
                team_id = team.pk if space == "team" else None
                if by_id:
                    entries = entries.filter(pk__in=ids)
                expected = list(entries.order_by("pk").values_list("pk", "secret_encrypted", "algorithm", "digits", "period"))
                with self.assertNumQueries(0 if by_id and not ids else 1):
                    rows = list(token_rows(user, space, team_id, ids))
                self.assertEqual(rows if by_id else sorted(rows), expected)
                if space in ("team", "teams"):
                    with self.assertNumQueries(0 if by_id and not ids else 1):
                        keys = list(team_entries(user, team_id, ids).order_by("pk").values_list("pk", flat=True))
                    self.assertEqual(keys, [row[0] for row in expected])
        assets = TeamAsset.objects.visible_to(user).filter(team=team).order_by("name")
        with self.assertNumQueries(1):
            options = [(pk, name, access) for pk, name, access, _ in asset_rows(user, team.pk)]
        self.assertEqual(options, list(assets.values_list("pk", "name", "access")))

    def test_same_query_shape_binds_current_user_team_and_ids(self):
        for user, team in ((self.member, self.team), (self.owner, self.team), (self.member, self.other)):
            self.check_scopes(user, team, self.ids[:3])
            self.check_scopes(user, team, self.ids[-3:])
        self.assertEqual(
            list(token_rows(self.member, "personal", None, set(self.ids))),
            [(self.mine.pk, self.mine.secret_encrypted, "SHA1", 6, 30)],
        )

    def test_empty_page_full_page_larger_request_and_unfiltered_reads(self):
        extra = TOTPEntry.objects.bulk_create([
            TOTPEntry(user=self.owner, team=self.team, name=f"Item {i}", secret_encrypted=f"test-{i}")
            for i in range(6)
        ])
        ids = [*self.ids, *(entry.pk for entry in extra)]
        for selection in ([], ids[:10], ids, None):
            self.check_scopes(self.member, self.team, selection)

    def test_reused_queries_see_current_data_membership_and_grants(self):
        def check():
            self.check_scopes(self.member, self.team, self.ids)
            self.check_scopes(self.member, self.team, None)

        check()
        self.asset.viewers.clear()
        self.shared.shared_teams.clear()
        check()
        self.asset.editors.add(self.membership)
        self.shared.shared_teams.add(self.team)
        check()
        TOTPEntry.objects.filter(pk=self.restricted.pk).update(is_deleted=True)
        check()
        TOTPEntry.all_objects.filter(pk=self.restricted.pk).update(is_deleted=False, secret_encrypted="replaced")
        check()
        self.membership.delete()
        check()
        replacement = self.team.memberships.create(user=self.member)
        check()
        self.asset.viewers.add(replacement)
        check()
        Team.objects.filter(pk=self.team.pk).update(dissolved_at=timezone.now())
        check()

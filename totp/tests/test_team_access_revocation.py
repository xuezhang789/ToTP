from datetime import timedelta

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from totp.models import OneTimeLink, Team, TeamMembership, TOTPEntry
from totp.utils import encrypt_str


class TeamAccessRevocationTests(TestCase):
    def setUp(self):
        User = get_user_model()
        self.owner = User.objects.create_user("team_owner", password="StrongPassword123!")
        self.member = User.objects.create_user("team_member", password="StrongPassword123!")
        self.team = Team.objects.create(owner=self.owner, name="Ops Team")
        TeamMembership.objects.create(
            team=self.team,
            user=self.owner,
            role=TeamMembership.Role.OWNER,
        )
        TeamMembership.objects.create(
            team=self.team,
            user=self.member,
            role=TeamMembership.Role.MEMBER,
        )
        self.entry = TOTPEntry.objects.create(
            user=self.member,
            team=self.team,
            name="Shared AWS",
            secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )
        self.link = OneTimeLink.objects.create(
            entry=self.entry,
            created_by=self.member,
            token_hash="a" * 64,
            expires_at=timezone.now() + timedelta(minutes=10),
            max_views=3,
        )

    def _reauth(self):
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()

    def test_team_read_rechecks_membership_when_query_executes(self):
        shared = TOTPEntry.objects.create(
            user=self.owner, name="Shared mail", secret_encrypted=self.entry.secret_encrypted,
        )
        shared.shared_teams.add(self.team)
        pending = TOTPEntry.objects.in_team(self.team, viewer=self.member)
        self.assertEqual(pending.count(), 2)
        self.team.memberships.filter(user=self.member).delete()
        self.assertEqual(list(pending), [])
        self.assertEqual(TOTPEntry.objects.in_team(self.team, viewer=self.owner).count(), 2)

    def test_removed_member_loses_access_to_created_team_entries(self):
        self.client.force_login(self.member)
        self.assertTrue(TOTPEntry.objects.for_user(self.member).filter(pk=self.entry.pk).exists())

        TeamMembership.objects.filter(team=self.team, user=self.member).delete()

        self.assertFalse(TOTPEntry.objects.for_user(self.member).filter(pk=self.entry.pk).exists())

        list_response = self.client.get(reverse("totp:list") + f"?space=team:{self.team.id}")
        self.assertEqual(list_response.status_code, 404)

        tokens_response = self.client.get(
            reverse("totp:api_tokens") + f"?ids={self.entry.id}"
        )
        self.assertEqual(tokens_response.status_code, 200)
        self.assertEqual(tokens_response.json()["items"], [])

    def test_removed_member_cannot_manage_old_team_share_links(self):
        self.client.force_login(self.member)
        self._reauth()

        TeamMembership.objects.filter(team=self.team, user=self.member).delete()

        audit_response = self.client.get(reverse("totp:one_time_audit"), {"space": "team"})
        self.assertEqual(audit_response.status_code, 200)
        self.assertNotContains(audit_response, self.entry.name)

        revoke_response = self.client.post(
            reverse("totp:one_time_invalidate", args=[self.link.id])
        )
        self.assertEqual(revoke_response.status_code, 404)

        self.link.refresh_from_db()
        self.assertIsNone(self.link.revoked_at)

    def test_member_sees_codes_but_no_management_data(self):
        self.client.force_login(self.member)
        page = self.client.get(reverse("dashboard"), {"space": f"team:{self.team.id}"})
        self.assertContains(page, self.entry.name)
        for control in ("addModal", "shareLinkModal", "activityModal", "renameModal", "token-toggle"):
            self.assertNotContains(page, control)
        panel = self.client.get(reverse("totp:team_actions_panel", args=[self.team.id]))
        self.assertEqual(panel.status_code, 404)
        self.assertEqual(self.client.post(reverse("totp:one_time_create", args=[self.entry.pk])).status_code, 404)

    def test_demoting_admin_only_revokes_their_delegations_within_this_team(self):
        membership = TeamMembership.objects.get(user=self.member, team=self.team)
        membership.role = TeamMembership.Role.ADMIN
        membership.save()
        other = TOTPEntry.objects.create(user=self.member, name="personal", secret_encrypted=self.entry.secret_encrypted)
        personal = OneTimeLink.objects.create(
            created_by=self.member, entry=other, token_hash="b" * 64, expires_at=self.link.expires_at, max_views=3,
        )
        owner_link = OneTimeLink.objects.create(
            created_by=self.owner, entry=self.entry, token_hash="c" * 64, expires_at=self.link.expires_at, max_views=3,
        )
        target = get_user_model().objects.create_user("new_user")
        invite = self.team.invitations.create(inviter=self.member, invitee=target)
        self.client.force_login(self.owner)
        self.client.post(reverse("totp:team_member_role", args=[self.team.id, membership.id]), {"role": "member"})
        self.link.refresh_from_db()
        invite.refresh_from_db()
        self.assertIsNotNone(self.link.revoked_at)
        self.assertFalse(invite.is_pending)
        self.assertEqual(set(OneTimeLink.active.all()), {personal, owner_link})
        self.assertTrue(TOTPEntry.objects.for_user(self.member).filter(pk=self.entry.pk).exists())

    def test_leave_revokes_active_link_but_preserves_shared_entry(self):
        membership = TeamMembership.objects.get(user=self.member, team=self.team)
        self.client.force_login(self.member)
        self.client.post(reverse("totp:team_remove_member", args=[self.team.id, membership.id]))
        self.link.refresh_from_db()
        self.assertIsNotNone(self.link.revoked_at)
        self.assertTrue(TOTPEntry.objects.filter(pk=self.entry.pk).exists())
        self.assertFalse(TOTPEntry.objects.for_user(self.member).filter(pk=self.entry.pk).exists())

    def test_team_filter_only_returns_current_memberships_and_active_codes(self):
        self.client.force_login(self.member)
        private = TOTPEntry.objects.create(
            user=self.member, name="Private", secret_encrypted=self.entry.secret_encrypted,
        )
        other = Team.objects.create(owner=self.owner, name="Other")
        TOTPEntry.objects.create(
            user=self.member, team=other, name="Former team", secret_encrypted=self.entry.secret_encrypted,
        )
        TOTPEntry.all_objects.create(
            user=self.owner, team=self.team, name="Deleted", is_deleted=True,
            secret_encrypted=self.entry.secret_encrypted,
        )
        url = reverse("dashboard")
        response = self.client.get(url, {"space": "teams", "group": "0", "asset": "0"})
        self.assertEqual(list(response.context["entries"]), [self.entry])
        self.assertFalse(response.context["can_manage"])
        self.assertNotContains(response, 'id="addModal"')
        self.assertNotContains(response, private.name)
        self.assertContains(response, f'href="?space=team:{self.team.pk}"')
        self.assertEqual(list(self.client.get(url, {"space": "personal"}).context["entries"]), [private])
        self.assertContains(response, f'aria-describedby="entry-name-{self.entry.id} source-{self.entry.id} code-{self.entry.id}"')
        self.assertNotContains(response, f'id="manage-{self.entry.pk}"')
        self.assertNotContains(response, "Former team")
        self.assertNotContains(response, "Deleted")
        self.assertNotContains(response, self.entry.secret_encrypted)
        for path in (url, reverse("totp:list")):
            for query in ({}, {"space": "all"}):
                personal = self.client.get(path, query)
                self.assertEqual(personal.context["selected_space"], "personal")
                self.assertEqual(list(personal.context["entries"]), [private])
                self.assertNotContains(personal, 'data-space="all"')
                self.assertNotContains(personal, 'value="all"')
                self.assertNotContains(personal, 'class="token-source"')
                self.assertNotContains(personal, self.entry.name)

        params = {"space": "teams", "q": "ops team"}
        filtered = self.client.get(url, params, HTTP_X_REQUESTED_WITH="entry-search")
        self.assertContains(filtered, self.entry.name)
        self.team.memberships.filter(user=self.member).delete()
        after = self.client.get(url, params, HTTP_X_REQUESTED_WITH="entry-search")
        self.assertNotContains(after, self.entry.name)
        self.assertContains(after, "没有匹配的密钥")
        personal = self.client.get(url, {"space": "all"}, HTTP_X_REQUESTED_WITH="entry-search")
        self.assertEqual(list(personal.context["entries"]), [private])

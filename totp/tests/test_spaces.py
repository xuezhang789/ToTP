from datetime import timedelta

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from totp.models import Group, OneTimeLink, Team, TeamAudit, TeamInvitation, TOTPEntry
from totp.utils import encrypt_str


class WorkspaceTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model().objects
        cls.owner = users.create_user("owner")
        cls.admin = users.create_user("admin")
        cls.member = users.create_user("member")
        cls.other = users.create_user("other")
        cls.team = Team.objects.create(owner=cls.owner, name="Engineering")
        cls.team.memberships.create(user=cls.owner, role="owner")
        cls.manager = cls.team.memberships.create(user=cls.admin, role="admin")
        cls.reader = cls.team.memberships.create(user=cls.member, role="member")
        cls.entry = TOTPEntry.objects.create(
            user=cls.admin, name="shared login", secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
            group=Group.objects.create(user=cls.admin, name="private category"),
        )
        cls.space = f"team:{cls.team.pk}"
        cls.ownership = reverse("totp:team_ownership", args=[cls.team.pk])

    def login(self, user, verified=True):
        self.client.force_login(user)
        session = self.client.session
        if verified:
            session["reauth_at"] = int(timezone.now().timestamp())
        else:
            session.pop("reauth_at", None)
        session.save()

    def share(self, action="share"):
        return self.client.post(reverse("totp:team_share"), {
            "action": action, "entry_id": self.entry.pk, "team_id": self.team.pk,
        })

    def codes(self, space):
        return self.client.get(reverse("totp:api_tokens"), {"space": space, "ids": self.entry.pk})

    def test_dissolved_team_with_residual_memberships_grants_no_access(self):
        self.entry.shared_teams.add(self.team)
        self.team.dissolved_at = timezone.now()
        self.team.save(update_fields=["dissolved_at"])
        self.login(self.member)
        for space in ("teams", ""):
            self.assertEqual(self.codes(space).json()["items"], [])
        self.assertEqual(self.codes(self.space).status_code, 403)
        self.assertNotContains(self.client.get("/", {"space": "teams"}), self.entry.name)
        self.assertTrue(TOTPEntry.objects.for_user(self.admin).filter(pk=self.entry.pk).exists())

    def test_team_switch_opens_only_team_or_empty_view(self):
        self.login(self.member)
        self.assertContains(self.client.get("/"), f'href="?space={self.space}"')
        self.reader.delete()
        self.assertContains(self.client.get("/"), 'href="?space=teams"')
        empty = self.client.get("/", {"space": "teams"})
        self.assertContains(empty, "还没有可用的团队验证码")
        self.assertContains(empty, 'href="?space=personal"')
        self.assertNotContains(self.client.get("/"), "上次使用的团队已不可访问")

    def test_home_recalls_only_accessible_spaces(self):
        self.login(self.member)
        self.client.get("/", {"space": self.space})
        home = self.client.get("/")
        self.assertEqual(home.context["selected_space"], self.space)
        self.assertEqual(home.wsgi_request.GET["space"], self.space)
        self.reader.delete()
        self.assertEqual(self.client.get("/").context["selected_space"], "personal")
        self.assertEqual(self.codes(self.space).status_code, 403)

    def test_shared_code_is_scoped_read_only_and_stored_once(self):
        self.login(self.admin, verified=False)
        self.share()
        self.assertFalse(self.entry.shared_teams.exists())
        self.login(self.admin)
        self.share()
        self.share()
        self.assertEqual(TeamAudit.objects.filter(action=TeamAudit.Action.ACCOUNT_SHARED).count(), 1)
        self.assertEqual(TOTPEntry.objects.get().user, self.admin)
        self.assertIsNone(TOTPEntry.objects.get().team_id)
        hidden = Team.objects.create(owner=self.admin, name="other confidential team")
        self.entry.shared_teams.add(hidden)
        for user in (self.member, self.owner):
            self.login(user)
            for space in (self.space, "teams"):
                page = self.client.get("/", {"space": space})
                self.assertContains(page, self.entry.name)
                for private in (self.entry.secret_encrypted, self.entry.group.name, hidden.name):
                    self.assertNotContains(page, private)
                item, = self.codes(space).json()["items"]
                self.assertRegex(item["code"], r"^\d{6}$")
                self.assertEqual(set(item), {"code", "remaining", "period", "id"})
            self.assertEqual(self.codes("personal").json()["items"], [])
            self.assertEqual(self.codes(f"team:{hidden.pk}").status_code, 403)
            for route in ("one_time_create", "delete", "rename_entry"):
                self.assertEqual(self.client.post(reverse(f"totp:{route}", args=[self.entry.pk])).status_code, 404)
            self.assertEqual(self.share().status_code, 404)
        self.share("revoke")
        self.assertEqual(self.codes(self.space).json()["items"], [])
        self.assertEqual(list(self.entry.shared_teams.all()), [hidden])

    def test_trash_restore_does_not_regrant_access(self):
        self.admin.set_password("Test-Pass-123")
        self.admin.save()
        self.login(self.admin)
        self.share()
        self.assertTrue(self.entry.shared_teams.exists())
        for route in ("delete", "restore"):
            data = {"password": "Test-Pass-123"} if route == "delete" else {}
            self.client.post(reverse(f"totp:{route}", args=[self.entry.pk]), data)
            self.assertFalse(self.entry.shared_teams.exists())
        self.assertTrue(TOTPEntry.objects.filter(pk=self.entry.pk).exists())

    def test_demotion_withdraws_shares_and_blocks_resharing(self):
        self.login(self.admin)
        self.share()
        self.login(self.owner)
        self.client.post(reverse("totp:team_member_role", args=[self.team.pk, self.manager.pk]), {"role": "member"})
        self.assertFalse(self.entry.shared_teams.exists())
        self.login(self.admin)
        self.assertEqual(self.share().status_code, 404)

    def test_live_share_checks_viewer_version_and_reauth(self):
        url = reverse("totp:team_share")
        data = {"entry_id": self.entry.pk, "team_id": self.team.pk, "action": "share"}
        headers = {"HTTP_X_REQUESTED_WITH": "fetch"}
        self.login(self.admin)
        self.assertEqual(self.client.post(url, data, **headers).status_code, 409)
        data["version"] = self.entry.updated_at.isoformat()
        wrong_viewer = self.client.post(url, data, HTTP_X_LIST_VIEWER=str(self.other.pk), **headers)
        self.assertEqual(wrong_viewer.status_code, 404)
        self.login(self.admin, verified=False)
        response = self.client.post(url, data, **headers)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["error"], "reauth_required")
        self.assertFalse(self.entry.shared_teams.exists())

    def test_stale_confirmations_cannot_restore_or_revoke_a_new_grant(self):
        url = reverse("totp:team_share")
        data = {"entry_id": self.entry.pk, "team_id": self.team.pk}

        def submit(action, version):
            return self.client.post(
                url, {**data, "action": action, "version": version}, HTTP_X_REQUESTED_WITH="fetch",
            )

        self.login(self.admin)
        original = self.entry.updated_at.isoformat()
        self.assertTrue(submit("share", original).json()["ok"])
        self.entry.refresh_from_db()
        first_grant = self.entry.updated_at.isoformat()
        self.login(self.owner)
        self.assertTrue(submit("revoke", first_grant).json()["ok"])
        self.login(self.admin)
        self.assertEqual(submit("share", original).status_code, 409)
        self.assertFalse(self.entry.shared_teams.exists())
        self.entry.refresh_from_db()
        self.assertTrue(submit("share", self.entry.updated_at.isoformat()).json()["ok"])
        self.login(self.owner)
        self.assertEqual(submit("revoke", first_grant).status_code, 409)
        self.assertTrue(self.entry.shared_teams.filter(pk=self.team.pk).exists())
        self.assertEqual(TeamAudit.objects.filter(action=TeamAudit.Action.ACCOUNT_UNSHARED).count(), 1)

    def test_share_requires_review_after_rename_on_another_device(self):
        self.login(self.admin)
        data = {
            "entry_id": self.entry.pk, "team_id": self.team.pk, "action": "share",
            "version": self.entry.updated_at.isoformat(),
        }
        self.entry.name = "Different account"
        self.entry.save()
        response = self.client.post(reverse("totp:team_share"), data, follow=True)
        self.assertContains(response, "账号信息已变化")
        self.assertFalse(self.entry.shared_teams.exists())
        self.assertFalse(TeamAudit.objects.filter(action=TeamAudit.Action.ACCOUNT_SHARED).exists())
        data["version"] = self.entry.updated_at.isoformat()
        self.client.post(reverse("totp:team_share"), data)
        self.assertTrue(self.entry.shared_teams.filter(pk=self.team.pk).exists())

    def test_expired_invitation_cannot_be_accepted_and_can_be_reissued(self):
        invite = self.team.invitations.create(invitee=self.other, inviter=self.owner)
        TeamInvitation.objects.update(created_at=timezone.now() - timedelta(days=8))
        self.login(self.other)
        self.client.post(reverse("totp:team_invitation_accept", args=[invite.pk]))
        self.assertFalse(self.team.has_member(self.other))
        self.login(self.owner)
        for _ in range(2):
            self.client.post(reverse("totp:team_add_member", args=[self.team.pk]), {"identifier": self.other.username})
        new = TeamInvitation.pending().get()
        self.assertEqual(new.role, "member")
        self.assertNotEqual(invite.pk, new.pk)
        self.assertEqual(self.client.post(reverse("totp:team_invitation_accept", args=[new.pk])).status_code, 404)

    def test_ambiguous_identifier_does_not_invite_wrong_account(self):
        self.other.email = "test@example.com"
        self.other.save()
        get_user_model().objects.create_user(self.other.email)
        self.login(self.owner)
        self.client.post(reverse("totp:team_add_member", args=[self.team.pk]), {"identifier": self.other.email})
        self.assertFalse(self.team.invitations.exists())

    def test_old_owner_form_cannot_dissolve_after_transfer_round_trip(self):
        self.login(self.owner)
        home = reverse("totp:team_home", args=[self.team.pk])
        version = self.team.updated_at.isoformat()
        old = self.client.get(home)
        self.assertContains(old, f'name="team_version" value="{version}"')
        owner_id = self.team.get_membership(self.owner).pk
        self.client.post(self.ownership, {"action": "transfer", "member_id": self.manager.pk, "team_version": version})
        self.login(self.admin)
        self.client.post(self.ownership, {"action": "transfer", "member_id": owner_id})
        self.login(self.owner)
        self.assertNotEqual(self.client.get(home).context["revision"], old.context["revision"])
        self.client.post(self.ownership, {"action": "dissolve", "confirm_name": self.team.name, "team_version": version})
        self.team.refresh_from_db()
        self.assertEqual(self.team.owner, self.owner)
        self.assertIsNone(self.team.dissolved_at)
        self.assertEqual(self.team.memberships.filter(role="owner").count(), 1)
        self.assertEqual(self.team.audits.filter(action=TeamAudit.Action.TRANSFERRED).count(), 2)

    def test_changed_member_requires_fresh_transfer_and_exit_confirmation(self):
        self.login(self.owner)
        self.client.post(self.ownership, {"action": "transfer", "member_id": self.reader.pk, "recipient": "old-name"})
        self.team.refresh_from_db()
        self.assertEqual(self.team.owner, self.owner)
        self.reader.role = "admin"
        self.reader.save()
        self.client.post(self.ownership, {"action": "transfer", "member_id": self.reader.pk, "previous_role": "member"})
        self.assertEqual(self.team.get_membership(self.owner).role, "owner")
        self.login(self.member)
        url = reverse("totp:team_remove_member", args=[self.team.pk, self.reader.pk])
        self.client.post(url, {"action": "leave", "previous_role": "member"})
        self.assertEqual(self.team.get_membership(self.member).role, "admin")
        self.client.post(url, {"action": "leave", "previous_role": "admin"})
        self.assertFalse(self.team.has_member(self.member))

    def test_transfer_requires_current_owner_and_reauthentication(self):
        transfer = {"action": "transfer", "member_id": self.reader.pk}
        self.login(self.admin)
        self.assertEqual(self.client.post(self.ownership, transfer).status_code, 404)
        self.login(self.owner, verified=False)
        self.client.post(self.ownership, transfer)
        self.team.refresh_from_db()
        self.assertEqual(self.team.owner, self.owner)
        self.login(self.owner)
        self.client.post(self.ownership, transfer)
        self.team.refresh_from_db()
        self.assertEqual(self.team.owner, self.member)
        self.assertEqual(self.team.get_membership(self.owner).role, "admin")
        self.assertEqual(self.team.get_membership(self.member).role, "owner")
        self.assertEqual(self.client.post(self.ownership, {"action": "dissolve"}).status_code, 404)

    def test_dissolution_preserves_entries_and_audit_but_ends_access(self):
        self.entry.shared_teams.add(self.team)
        native = TOTPEntry.objects.create(
            team=self.team, user=self.owner, name="work", secret_encrypted=self.entry.secret_encrypted,
        )
        link = OneTimeLink.objects.create(
            entry=native, created_by=self.owner, token_hash="a" * 64,
            expires_at=timezone.now() + timedelta(minutes=10), max_views=3,
        )
        invite = self.team.invitations.create(invitee=self.other, inviter=self.owner)
        self.login(self.owner)
        self.client.post(self.ownership, {"action": "dissolve", "confirm_name": "wrong"})
        self.assertTrue(self.team.has_member(self.owner))
        self.client.post(self.ownership, {"action": "dissolve", "confirm_name": self.team.name})
        self.team.refresh_from_db()
        invite.refresh_from_db()
        link.refresh_from_db()
        self.assertIsNotNone(self.team.dissolved_at)
        self.assertIsNotNone(link.revoked_at)
        self.assertFalse(invite.is_pending)
        self.assertFalse(self.team.memberships.exists())
        self.assertFalse(self.entry.shared_teams.exists())
        self.assertEqual(TOTPEntry.objects.count(), 2)
        self.assertFalse(TOTPEntry.objects.for_user(self.owner).exists())
        self.assertTrue(TeamAudit.objects.filter(team=self.team, action=TeamAudit.Action.DISSOLVED).exists())

    def test_unassigned_asset_filter_only_includes_assignable_entries(self):
        self.entry.shared_teams.add(self.team)
        native = TOTPEntry.objects.create(
            user=self.owner, team=self.team, name="team entry", secret_encrypted=self.entry.secret_encrypted,
        )
        self.login(self.owner)
        page = self.client.get("/", {"space": self.space, "asset": "0"})
        self.assertEqual(list(page.context["entries"]), [native])

    def test_audit_and_export_match_for_shared_accounts(self):
        self.login(self.admin)
        self.share()
        self.share("revoke")
        params = {"days": "7", "actor": self.admin.pk, "q": self.entry.name, "action": "account_shared"}
        page = self.client.get(reverse("totp:team_audit", args=[self.team.pk]), params)
        export = self.client.get(reverse("totp:team_audit_export", args=[self.team.pk]), params)
        self.assertEqual(page.context["filtered_count"], 1)
        self.assertEqual(export["X-Export-Total"], "1")
        self.assertContains(export, self.entry.name)
        self.assertNotContains(export, self.entry.secret_encrypted)

    def test_admin_cannot_revoke_an_owner_invitation_for_an_admin(self):
        invite = self.team.invitations.create(inviter=self.owner, invitee=self.other, role="admin")
        self.login(self.admin)
        url = reverse("totp:team_invitation_cancel", args=[invite.pk])
        self.assertNotContains(self.client.get(reverse("totp:team_home", args=[self.team.pk])), url)
        self.assertEqual(self.client.post(url).status_code, 404)
        invite.refresh_from_db()
        self.assertTrue(invite.is_pending)

    def test_inactive_inviter_cannot_grant_membership(self):
        invite = self.team.invitations.create(inviter=self.admin, invitee=self.other)
        self.admin.is_active = False
        self.admin.save()
        self.login(self.other)
        self.client.post(reverse("totp:team_invitation_accept", args=[invite.pk]))
        self.assertFalse(self.team.has_member(self.other))
        self.login(self.owner)
        self.client.post(reverse("totp:team_add_member", args=[self.team.pk]), {"identifier": self.other.username})
        self.assertEqual(TeamInvitation.pending().get().inviter, self.owner)

    def test_incremental_rows_recheck_membership_and_role(self):
        self.login(self.admin)
        original = TOTPEntry.objects.create(
            name="Team mail", team=self.team, user=self.admin, secret_encrypted=self.entry.secret_encrypted,
        )
        self.entry.shared_teams.add(self.team)
        query = {"space": self.space}
        page = self.client.get("/", query)
        headers = {
            "HTTP_X_REQUESTED_WITH": "entry-search",
            "HTTP_X_LIST_ROWS": ",".join(row.row_revision for row in page.context["entries"]),
            "HTTP_X_LIST_REVISION": page.context["list_revision"],
        }
        self.assertEqual(self.client.get("/", query, **headers).status_code, 204)
        self.entry.shared_teams.remove(self.team)
        delta = self.client.get("/", query, **headers)
        self.assertNotContains(delta, f'data-id="{self.entry.pk}"')
        self.assertContains(delta, f'data-id="{original.pk}" data-keep=')
        self.assertNotContains(delta, original.name)
        self.manager.role = "member"
        self.manager.save()
        downgraded = self.client.get("/", query, **headers)
        self.assertNotContains(downgraded, "data-keep=")
        self.assertNotContains(downgraded, "token-toggle")
        self.assertContains(downgraded, original.name)
        audit = self.client.get("/", query, HTTP_X_REQUESTED_WITH="entry-activity",
                                HTTP_X_LIST_VIEWER=str(self.admin.pk))
        self.assertEqual(audit.status_code, 404)
        self.login(self.member)
        tokens = self.client.get(reverse("totp:api_tokens"), query, HTTP_X_LIST_VIEWER=str(self.admin.pk))
        self.assertEqual(tokens.status_code, 403)
        self.assertEqual(tokens.json()["items"], [])
        self.reader.delete()
        self.assertEqual(self.client.get("/", query, **headers).status_code, 404)

    def test_shared_source_keeps_account_search_but_not_team_only_search(self):
        self.login(self.admin)
        self.share()
        url = f"?space=team:{self.team.pk}"
        result = self.client.get("/", {"space": "teams", "q": "Shared Login"})
        self.assertContains(result, f'href="{url}&amp;q=Shared%20Login"')
        result = self.client.get("/", {"space": "teams", "q": self.team.name})
        self.assertContains(result, f'href="{url}"')

    def test_reused_team_sources_receive_the_current_query(self):
        self.login(self.member)
        self.entry.shared_teams.add(self.team)
        TOTPEntry.objects.create(user=self.owner, team=self.team, name="Shared Login · Work")
        initial = self.client.get("/", {"space": "teams"})
        headers = {
            "HTTP_X_REQUESTED_WITH": "entry-search",
            "HTTP_X_LIST_ROWS": ",".join(row.row_revision for row in initial.context["entries"]),
            "HTTP_X_LIST_REVISION": initial.context["list_revision"],
        }
        for query, encoded in [("Shared Login", "Shared%20Login"), ("engineering", "")]:
            delta = self.client.get("/", {"space": "teams", "q": query}, **headers)
            self.assertContains(delta, "data-keep=", count=2)
            self.assertContains(delta, f'data-source-query="{encoded}"', count=2)
            self.assertNotContains(delta, "copy-btn")

    def test_team_pages_handle_removed_last_page_and_invalid_page_numbers(self):
        self.login(self.member)
        rows = TOTPEntry.objects.bulk_create([
            TOTPEntry(user=self.owner, team=self.team, name=f"Row {n:02}") for n in range(21)
        ])
        params = {"space": self.space, "sort": "name"}
        page = self.client.get("/", {**params, "page": 3}).context["entries"]
        self.assertEqual([entry.pk for entry in page], [rows[-1].pk])
        rows[-1].delete()
        for value, expected in [(3, 2), (0, 2), ("invalid", 1), (2**63, 2)]:
            page = self.client.get("/", {**params, "page": value}).context["entries"]
            self.assertEqual(page.number, expected)
            self.assertEqual(page.paginator.count, 20)
        empty = self.client.get("/", {**params, "q": "no match"}).context["entries"]
        self.assertEqual((empty.number, empty.paginator.count), (1, 0))

    def test_list_check_uses_current_access_and_detects_share_changes(self):
        self.login(self.admin)
        personal = self.client.get("/", {"space": "personal"})
        team = self.client.get("/", {"space": self.space, "q": self.entry.name})
        self.assertContains(team, "没有匹配的密钥")

        def sync(page):
            return self.client.get(
                "/", page.wsgi_request.GET, HTTP_X_REQUESTED_WITH="entry-search",
                HTTP_X_LIST_REVISION=page.context["list_revision"],
            )

        for page in (personal, team):
            self.assertEqual(sync(page).status_code, 204)
        self.share()
        self.assertContains(sync(personal), "已共享")
        shared = sync(team)
        self.assertContains(shared, self.entry.name)
        self.assertNotContains(shared, self.entry.secret_encrypted)
        self.assertEqual(sync(shared).status_code, 204)
        self.assertEqual(self.share("revoke").status_code, 302)
        self.assertEqual(self.share("revoke").status_code, 302)
        self.assertEqual(TeamAudit.objects.filter(action=TeamAudit.Action.ACCOUNT_UNSHARED).count(), 1)
        self.assertContains(sync(shared), "没有匹配的密钥")
        self.manager.role = "member"
        self.manager.save()
        self.assertNotContains(sync(team), "manage-team")
        self.assertEqual(self.share("revoke").status_code, 404)
        self.manager.delete()
        self.assertEqual(sync(team).status_code, 404)
        self.assertEqual(self.codes(self.space).status_code, 403)

    def test_directory_sync_reflects_membership_and_invitation_changes(self):
        self.login(self.admin)
        directory = reverse("totp:teams")
        home = reverse("totp:team_home", args=[self.team.pk])

        def revision(url):
            response = self.client.get(url, HTTP_X_REQUESTED_WITH="team-sync")
            self.assertEqual(response.status_code, 204)
            return response["X-Team-Revision"]

        initial = self.client.get(home).context["revision"]
        self.assertEqual(revision(home), initial)
        self.team.invitations.create(inviter=self.admin, invitee=self.other)
        self.assertNotEqual(revision(home), initial)
        previous = revision(directory)
        self.manager.role = "member"
        self.manager.save()
        self.assertNotEqual(revision(directory), previous)
        self.assertEqual(self.client.get(home, HTTP_X_REQUESTED_WITH="team-sync")["X-Team-Role"], "member")
        self.manager.delete()
        self.assertEqual(self.client.get(home, HTTP_X_REQUESTED_WITH="team-sync").status_code, 404)

    def test_replacing_invitation_requires_accepting_current_role(self):
        url = reverse("totp:team_add_member", args=[self.team.pk])
        self.login(self.admin)
        self.client.post(url, {"identifier": self.other.username})
        original = TeamInvitation.pending().get()
        self.login(self.owner)
        for _ in range(2):
            self.client.post(url, {"identifier": self.other.username, "role": "admin"})
        latest = TeamInvitation.pending().get()
        original.refresh_from_db()
        self.assertEqual(original.status, TeamInvitation.Status.CANCELLED)
        self.assertNotEqual(original.pk, latest.pk)
        self.assertEqual(TeamAudit.objects.filter(action=TeamAudit.Action.INVITE_UPDATED).count(), 1)

        self.login(self.other)
        for action in ("accept", "decline"):
            self.client.post(reverse(f"totp:team_invitation_{action}", args=[original.pk]))
        self.assertFalse(self.team.has_member(self.other))
        self.assertEqual(TeamInvitation.pending().get(), latest)
        self.client.post(reverse("totp:team_invitation_accept", args=[latest.pk]))
        self.assertEqual(self.team.get_membership(self.other).role, "admin")

    def test_stale_invite_form_never_grants_a_different_role(self):
        url = reverse("totp:team_add_member", args=[self.team.pk])
        self.login(self.admin)
        self.client.post(url, {"identifier": self.other.username, "role": "admin"})
        self.assertFalse(self.team.invitations.exists())
        self.manager.role = "member"
        self.manager.save()
        result = self.client.post(url, {"identifier": self.other.username}, follow=True)
        self.assertContains(result, "未发送邀请")
        self.assertFalse(self.team.invitations.exists())
        self.assertNotContains(result, "invite-line")

    def test_member_exit_and_removal_are_safe_to_repeat_after_rejoining(self):
        self.login(self.owner)
        remove = reverse("totp:team_remove_member", args=[self.team.pk, self.reader.pk])
        role = reverse("totp:team_member_role", args=[self.team.pk, self.reader.pk])
        self.client.post(role, {"role": "admin"})
        self.client.post(remove, {"previous_role": "member"})
        self.assertEqual(self.team.get_membership(self.member).role, "admin")
        self.client.post(remove, {"previous_role": "admin"})
        self.assertFalse(self.team.has_member(self.member))
        for path in (role, remove):
            self.assertEqual(self.client.post(path, {"role": "member"}).status_code, 302)
        self.login(self.member)
        self.assertRedirects(self.client.post(remove, {"action": "leave"}), reverse("totp:list") + "?space=personal")
        new = self.team.memberships.create(user=self.member, role="member")
        self.client.post(remove, {"action": "leave"})
        self.assertEqual(self.team.get_membership(self.member), new)
        self.assertEqual(TeamAudit.objects.filter(action=TeamAudit.Action.MEMBER_REMOVED).count(), 1)
        self.assertFalse(TeamAudit.objects.filter(action=TeamAudit.Action.MEMBER_LEFT).exists())

    def test_departing_manager_revokes_only_own_grants(self):
        self.login(self.admin)
        self.share()
        private = TOTPEntry.objects.create(user=self.owner, name="owner source", secret_encrypted=self.entry.secret_encrypted)
        private.shared_teams.add(self.team)
        invite = self.team.invitations.create(inviter=self.admin, invitee=self.other)
        self.client.post(reverse("totp:team_remove_member", args=[self.team.pk, self.manager.pk]), {"action": "leave"})
        self.assertEqual(self.codes(self.space).status_code, 403)
        self.assertEqual(self.codes("personal").json()["items"][0]["id"], self.entry.pk)
        self.assertFalse(self.entry.shared_teams.exists())
        self.assertEqual(list(self.team.shared_entries.all()), [private])
        self.login(self.other)
        self.client.post(reverse("totp:team_invitation_accept", args=[invite.pk]))
        self.assertFalse(self.team.has_member(self.other))
        self.login(self.member)
        self.assertEqual(self.codes(self.space).json()["items"], [])
        self.assertEqual(list(TOTPEntry.objects.in_team(self.team, viewer=self.member)), [private])

    def test_transfer_after_recipient_leaves_does_not_change_owner(self):
        self.login(self.owner)
        target = self.reader.pk
        self.reader.delete()
        response = self.client.post(self.ownership, {"action": "transfer", "member_id": target}, follow=True)
        self.assertContains(response, "未转让团队")
        self.team.refresh_from_db()
        self.assertEqual(self.team.owner, self.owner)
        self.assertFalse(self.team.audits.filter(action=TeamAudit.Action.TRANSFERRED).exists())

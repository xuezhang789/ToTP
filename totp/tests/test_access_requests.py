from datetime import timedelta

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from totp.entry_reads import asset_rows, token_rows
from totp.models import Team, TeamAccessRequest, TeamAsset, TOTPEntry
from totp.utils import encrypt_str


class AccessRequestTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model().objects
        cls.owner = users.create_user("lead")
        cls.team = Team.objects.create(name="Ops", owner=cls.owner)
        cls.lead = cls.team.memberships.create(user=cls.owner, role="owner")
        cls.reader = cls.team.memberships.create(user=users.create_user("applicant"))
        cls.second = cls.team.memberships.create(user=users.create_user("another"))
        cls.asset = cls.team.assets.create(name="Cloud", access="selected")
        cls.hidden = cls.team.assets.create(name="Managers", access="managers")
        cls.entry = TOTPEntry.objects.create(
            user=cls.owner, team=cls.team, asset=cls.asset, name="Mail",
            secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )
        cls.url = reverse("totp:team_requests", args=[cls.team.pk])
        cls.data = {"action": "request", "asset_name": cls.asset.name, "duration": 120, "reason": "轮值维护"}

    def setUp(self):
        self.client.force_login(self.reader.user)

    def apply(self, **params):
        self.client.force_login(self.reader.user)
        self.assertRedirects(self.client.post(self.url, {**self.data, **params}), self.url)
        return self.reader.access_requests.first()

    def approve(self, record):
        self.client.force_login(self.owner)
        page = self.client.get(self.url)
        item = next(i for i in page.context["page_obj"] if i.pk == record.pk)
        data = {"action": "approve", "request_id": record.pk, "asset_revision": item.revision}
        self.assertRedirects(self.client.post(self.url, data), self.url)
        record.refresh_from_db()
        self.assertEqual(record.state, "approved")

    def assert_access(self, expected):
        self.assertEqual(self.entry.user_can_view(self.reader.user), expected)
        self.assertEqual(bool(asset_rows(self.reader.user, self.team.pk)), expected)
        rows = token_rows(self.reader.user, "team", self.team.pk, [self.entry.pk])
        self.assertEqual(bool(list(rows)), expected)
        self.assertFalse(self.asset.can_edit_details(self.reader))

    def test_only_approved_window_visible_to_api_and_reused_sql(self):
        self.assertNotContains(self.client.get(self.url), self.hidden.name)
        self.assert_access(False)
        record = self.apply()
        self.assert_access(False)
        self.assertEqual(self.client.post(self.url, self.data).status_code, 400)
        self.approve(record)
        self.assert_access(True)
        self.assertContains(self.client.get(reverse("totp:member_access", args=[self.team.pk, self.reader.pk])), "临时授权至")
        self.client.force_login(self.reader.user)
        api = reverse("totp:api_tokens")
        self.assertEqual(self.client.get(api, {"ids": self.entry.pk}).json()["items"][0]["id"], self.entry.pk)
        self.assertEqual(self.client.post(reverse("totp:one_time_create", args=[self.entry.pk])).status_code, 404)
        record.starts_at = timezone.now() - timedelta(hours=2)
        record.ends_at = timezone.now() - timedelta(minutes=1)
        record.save()
        self.assert_access(False)
        self.assertEqual(self.client.get(api, {"ids": self.entry.pk}).json()["items"], [])
        self.assertContains(self.client.get(self.url), "已到期")
        self.assertEqual(self.team.audits.filter(action="asset_access").count(), 2)
        self.assertNotIn(self.data["reason"], str(self.team.audits.first().metadata))

    def test_future_grant_not_active_and_revoke_does_not_remove_permanent_access(self):
        start = timezone.localtime() + timedelta(days=1)
        record = self.apply(starts_at=start.strftime("%Y-%m-%dT%H:%M"))
        self.approve(record)
        self.assertContains(self.client.get(self.url), "待生效")
        self.assert_access(False)
        self.asset.viewers.add(self.reader)
        self.client.post(self.url, {"action": "revoke", "request_id": record.pk})
        record.refresh_from_db()
        self.assertEqual(record.state, "revoked")
        self.assert_access(True)

    def test_member_cannot_read_or_decide_for_another_and_no_self_approval(self):
        record = self.apply()
        self.assertEqual(self.client.post(self.url, {"action": "approve", "request_id": record.pk}).status_code, 404)
        self.client.force_login(self.second.user)
        self.assertNotContains(self.client.get(self.url), self.data["reason"])
        self.assertEqual(self.client.post(self.url, {"action": "withdraw", "request_id": record.pk}).status_code, 404)
        self.reader.role = "admin"
        self.reader.save()
        self.client.force_login(self.reader.user)
        self.client.post(self.url, {"action": "approve", "request_id": record.pk})
        record.refresh_from_db()
        self.assertEqual(record.state, "pending")

    def test_reject_unknown_hidden_and_stale_asset_and_allow_decline_or_withdraw(self):
        for name in ("unknown", self.hidden.name):
            record = self.apply(asset_name=name)
            self.client.force_login(self.owner)
            self.client.post(self.url, {"action": "approve", "request_id": record.pk, "asset_revision": "stale"})
            record.refresh_from_db()
            self.assertEqual(record.state, "pending")
            self.client.post(self.url, {"action": "decline", "request_id": record.pk})
            record.refresh_from_db()
            self.assertEqual(record.state, "denied")
        record = self.apply()
        self.client.force_login(self.owner)
        revision = self.client.get(self.url).context["page_obj"][0].revision
        self.asset.save()
        self.client.post(self.url, {"action": "approve", "request_id": record.pk, "asset_revision": revision})
        self.assert_access(False)
        self.client.force_login(self.reader.user)
        self.client.post(self.url, {"action": "withdraw", "request_id": record.pk})
        record.refresh_from_db()
        self.assertEqual(record.state, "withdrawn")

    def test_new_membership_and_other_team_do_not_inherit(self):
        record = self.apply()
        self.approve(record)
        self.assert_access(True)
        team = Team.objects.create(name="Another", owner=self.owner)
        team.memberships.create(user=self.owner, role="owner")
        self.assertEqual(self.client.post(
            reverse("totp:team_requests", args=[team.pk]), {"action": "revoke", "request_id": record.pk}
        ).status_code, 404)
        self.reader.delete()
        self.reader = self.team.memberships.create(user=self.reader.user)
        self.assertFalse(TeamAccessRequest.objects.exists())
        self.assert_access(False)

    def test_switching_asset_scope_cancels_existing_grants(self):
        record = self.apply()
        self.approve(record)
        url = reverse("totp:team_asset_edit", args=[self.team.pk, self.asset.pk])
        for scope in ("managers", "selected"):
            self.client.post(url, {"name": self.asset.name, "access": scope, "revision": self.client.get(url).context["revision"]})
            self.assert_access(False)
        record.refresh_from_db()
        self.assertEqual(record.state, "revoked")

    def test_requested_end_overrides_duration_and_is_bounded(self):
        start = timezone.localtime().replace(second=0, microsecond=0) + timedelta(hours=1)
        end = start + timedelta(minutes=45)
        with self.subTest("过长"):
            self.assertEqual(self.client.post(self.url, {
                **self.data, "starts_at": start.isoformat(), "ends_at": (start + timedelta(hours=25)).isoformat(),
            }).status_code, 400)
        record = self.apply(starts_at=start.isoformat(), ends_at=end.isoformat())
        self.assertEqual(record.ends_at, end)

    def test_invalid_dates_and_durations_do_not_create_requests(self):
        for values in ({"starts_at": "fake"}, {"starts_at": "2000-01-01T00:00"}, {"duration": 99999}, {"reason": ""}):
            self.assertEqual(self.client.post(self.url, {**self.data, **values}).status_code, 400)
        self.assertFalse(TeamAccessRequest.objects.exists())

    def test_promotion_ends_pending_and_scheduled_requests_even_after_demotion(self):
        scheduled = self.apply(starts_at=(timezone.now() + timedelta(days=1)).isoformat())
        self.approve(scheduled)
        pending = self.apply()
        self.client.force_login(self.owner)
        url = reverse("totp:team_member_role", args=[self.team.pk, self.reader.pk])
        for role in ("admin", "member"):
            self.client.post(url, {"role": role})
        for item in (scheduled, pending):
            item.refresh_from_db()
            self.assertEqual(item.state, "revoked")
        self.assertEqual(self.client.get(self.url, {"show": "pending"}).context["page_obj"].paginator.count, 0)

    def test_pending_request_cannot_bind_to_an_unrelated_asset_reusing_an_old_name(self):
        original = self.apply()
        self.asset.name = "Renamed"
        self.asset.save()
        self.team.assets.create(name=self.data["asset_name"], access="selected")
        self.client.force_login(self.owner)
        response = self.client.get(self.url)
        self.assertNotContains(response, 'value="approve"')
        self.assertEqual(response.context["page_obj"][0].pk, original.pk)

    def test_approval_revision_is_specific_to_time_window_and_member(self):
        original = self.apply()
        self.client.force_login(self.owner)
        revision = self.client.get(self.url).context["page_obj"][0].revision
        self.client.force_login(self.second.user)
        self.client.post(self.url, self.data)
        other = self.second.access_requests.get()
        self.client.force_login(self.owner)
        self.client.post(self.url, {"request_id": other.pk, "action": "approve", "asset_revision": revision})
        other.refresh_from_db()
        self.assertEqual(other.state, "pending")
        filtered = self.client.get(self.url, {"member": self.reader.pk})
        self.assertEqual([i.pk for i in filtered.context["page_obj"]], [original.pk])
        self.client.force_login(self.second.user)
        restricted = self.client.get(self.url, {"member": self.reader.pk})
        self.assertEqual([i.pk for i in restricted.context["page_obj"]], [other.pk])

    def test_rename_closes_pending_but_an_approved_grant_follows_its_asset(self):
        active = self.apply()
        self.approve(active)
        pending = self.apply(starts_at=(timezone.now() + timedelta(days=1)).isoformat())
        self.client.force_login(self.owner)
        url = reverse("totp:team_asset_edit", args=[self.team.pk, self.asset.pk])
        self.client.post(url, {"name": "Cloud new", "revision": self.client.get(url).context["revision"]})
        active.refresh_from_db()
        pending.refresh_from_db()
        self.assertEqual((active.state, active.asset_name), ("approved", "Cloud new"))
        self.assertEqual(pending.state, "revoked")
        self.assert_access(True)

    def test_expired_pending_cannot_be_approved_and_adjacent_slots_do_not_overlap(self):
        start = timezone.now() + timedelta(days=1)
        end = start + timedelta(minutes=30)
        first = self.apply(starts_at=start.isoformat(), ends_at=end.isoformat())
        other = self.apply(starts_at=end.isoformat(), duration=30)
        self.assertNotEqual(first.pk, other.pk)
        self.client.force_login(self.owner)
        item = self.client.get(self.url).context["page_obj"][0]
        now = timezone.now()
        TeamAccessRequest.objects.filter(pk=other.pk).update(starts_at=now - timedelta(hours=1), ends_at=now)
        self.client.post(self.url, {"action": "approve", "request_id": other.pk, "asset_revision": item.revision})
        self.assert_access(False)
        other.refresh_from_db()
        self.assertEqual(other.state, "pending")
        self.assertEqual(self.client.get(self.url, {"show": "pending"}).context["page_obj"].paginator.count, 1)

    def test_ownership_transfer_closes_requests_in_the_recipient_old_role(self):
        pending = self.apply()
        self.client.force_login(self.owner)
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()
        response = self.client.post(reverse("totp:team_ownership", args=[self.team.pk]), {
            "action": "transfer", "member_id": self.reader.pk, "previous_role": "member",
            "recipient": self.reader.user.username, "team_version": self.team.updated_at.isoformat(),
        })
        self.assertEqual(response.status_code, 302)
        pending.refresh_from_db()
        self.assertEqual(pending.state, "revoked")
        self.assertEqual(self.team.audits.get(action="transferred").metadata["revoked_requests"], 1)

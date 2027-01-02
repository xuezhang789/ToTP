from datetime import timedelta

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from totp.models import OneTimeLink, Team, TeamAsset, TeamAudit, TeamMembership, TeamPolicy, TOTPEntry
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase
from totp.utils import encrypt_str


class TeamPolicyTests(TestCase):
    def setUp(self):
        self.owner, self.admin, self.member, self.outside = [
            get_user_model().objects.create_user(name) for name in ("owner", "admin", "member", "other")
        ]
        self.team = Team.objects.create(name="Test", owner=self.owner)
        for user, role in [(self.owner, "owner"), (self.admin, "admin"), (self.member, "member")]:
            TeamMembership.objects.create(team=self.team, user=user, role=role)
        self.entry = TOTPEntry.objects.create(user=self.owner, team=self.team, name="team",
                                              secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"))
        self.url = reverse("totp:team_policy", args=[self.team.pk])
        self.create = reverse("totp:one_time_create", args=[self.entry.pk])
        self.client.force_login(self.owner)

    def verify(self):
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()

    def form(self, **values):
        data = dict(action="save", version=self.client.get(self.url).context["version"],
                    sharing="members", duration=30, max_views=2, asset_default="managers",
                    idle_minutes=0, review_days=30)
        return {**data, **values}

    def test_owner_only_verified_write_and_conflict(self):
        data = self.form()
        self.assertIn(reverse("accounts:reauth"), self.client.post(self.url, data).url)
        self.verify()
        self.assertEqual(self.client.post(self.url, {**data, "max_views": "abc"}).status_code, 400)
        self.assertEqual(self.client.post(self.url, data).status_code, 302)
        self.assertEqual(self.client.post(self.url, data).status_code, 409)
        self.assertTrue(TeamAudit.objects.filter(action="policy_changed").exists())
        self.client.force_login(self.admin)
        self.assertEqual(self.client.get(self.url).status_code, 200)
        self.assertEqual(self.client.post(self.url, data).status_code, 404)
        self.client.force_login(self.member)
        self.assertEqual(self.client.get(self.url).status_code, 404)

    def test_restrictions_rechecked_and_link_scope(self):
        self.verify()
        payload = dict(audience="user", recipient=self.member.username, duration=10, max_views=1)
        allowed = self.client.post(self.create, payload).json()
        outdated = self.client.post(self.create, {"duration": 60}).json()
        own = TOTPEntry.objects.create(user=self.owner, name="personal")
        personal = self.client.post(reverse("totp:one_time_create", args=[own.pk])).json()
        data = self.form()
        preview = self.client.post(self.url, data)
        self.assertEqual(preview.context["revoked"], [outdated["id"]])
        self.assertFalse(TeamPolicy.objects.exists())
        self.assertEqual(OneTimeLink.active.count(), 3)
        consent = preview.context["preview"]
        another = self.client.post(self.create, {"duration": 10}).json()
        preview = self.client.post(self.url, {**data, "confirm": consent})
        self.assertEqual(preview.context["revoked"], [outdated["id"], another["id"]])
        self.client.post(self.url, {**data, "confirm": preview.context["preview"]})
        self.assertCountEqual(OneTimeLink.active.values_list("id", flat=True), [allowed["id"], personal["id"]])
        self.assertEqual(self.client.post(self.create, payload).status_code, 200)
        for changes in [dict(audience="anyone", recipient=""), dict(recipient="other"),
                        dict(max_views=3), dict(duration=60)]:
            self.assertIn(self.client.post(self.create, {**payload, **changes}).status_code, {400,403})
        self.team.memberships.filter(user=self.member).delete()
        self.client.force_login(self.member)
        response = self.client.get(allowed["path"])
        self.assertNotEqual(response.status_code, 200)
        self.assertEqual(OneTimeLink.objects.get(pk=allowed["id"]).view_count, 0)

    def test_review_and_new_asset_defaults(self):
        self.verify()
        self.client.post(self.url, self.form())
        url = reverse("totp:team_asset_create", args=[self.team.pk])
        self.assertEqual(self.client.get(url).context["form"]["access"], "managers")
        self.client.post(url, {"name": "New"})
        self.assertEqual(TeamAsset.objects.get().access, "managers")
        TeamPolicy.objects.update(review_started_at=timezone.now() - timedelta(days=31))
        home = reverse("totp:team_home", args=[self.team.pk])
        self.assertContains(self.client.get(home), "待复核")
        self.client.post(self.url, {"action": "review", "version": self.form()["version"]})
        self.assertIsNotNone(TeamPolicy.objects.get().reviewed_at)
        self.assertNotContains(self.client.get(home), "待复核")

    def test_protected_team_writes_and_personal_link(self):
        TeamPolicy.objects.create(team=self.team, sharing="verified", require_reauth=True)
        for name in ["team_groups", "team_asset_create", "team_add_member", "team_requests"]:
            with self.subTest(name=name):
                response = self.client.post(reverse("totp:"+name, args=[self.team.pk]), {"action":"approve"})
                self.assertIn(reverse("accounts:reauth"), response.url)
        self.assertEqual(self.client.post(self.create).json()["error"], "reauth_required")
        self.verify()
        self.assertEqual(self.client.post(self.create).status_code, 403)
        user = {"audience": "user", "recipient": self.outside.username}
        self.assertEqual(self.client.post(self.create, user).status_code, 200)
        TeamPolicy.objects.update(sharing="off")
        self.assertEqual(self.client.post(self.create, user).status_code, 403)
        personal = TOTPEntry.objects.create(user=self.owner, name="personal")
        self.assertEqual(self.client.post(reverse("totp:one_time_create", args=[personal.pk])).status_code, 200)


class TeamPolicyBrowserTests(BrowserLiveServerTestCase):
    def test_required_verification_before_drafting_restores_correct_share_dialog(self):
        user = self.user_model.objects.create_user("policy_user", password="SampleTest123!")
        team = Team.objects.create(owner=user, name="Work")
        team.memberships.create(user=user, role="owner")
        TeamPolicy.objects.create(team=team, sharing="members", require_reauth=True)
        entry = TOTPEntry.objects.create(user=user, team=team, name="Work email", tags="ops",
                                        secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"))
        page = self.page
        self._login_via_form(page, user.username, "SampleTest123!")
        page.goto(reverse("totp:list") + f"?space=team:{team.pk}&tag=ops")
        page.click(".token-toggle")
        page.click(".share-link-btn")
        page.fill("#reauthPassword", "SampleTest123!")
        page.click(".auth-submit-btn")
        page.wait_for_selector("#shareLinkModal.show")
        self.assertEqual(page.input_value("#shareLinkEntryId"), str(entry.pk))
        self.assertEqual(page.input_value("#shareAudience"), "user")
        self.assertIn("tag=ops", page.url)
        self.assertNotIn("link_entry", page.url)
        self.assertFalse(OneTimeLink.objects.exists())

    def test_policy_scope_controls_and_share_dialog(self):
        user = self.user_model.objects.create_user("lead", password="SampleTest123!")
        team = Team.objects.create(owner=user, name="Development")
        TeamMembership.objects.create(team=team, user=user, role="owner")
        TeamPolicy.objects.create(team=team, sharing="members", duration=5, max_views=1)
        TOTPEntry.objects.create(user=user, team=team, name="Test",
                                 secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"))
        page = self.page
        page.set_viewport_size({"width": 360, "height": 780})
        self._login_via_form(page, user.username, "SampleTest123!")
        page.goto(reverse("totp:team_home", args=[team.pk]))
        page.get_by_role("link", name="安全策略", exact=True).click()
        self.assertEqual(page.input_value("#id_sharing"), "members")
        self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        page.goto(reverse("totp:list")+f"?space=team:{team.pk}")
        page.click(".token-toggle")
        page.click(".share-link-btn")
        page.wait_for_selector("#shareLinkModal.show")
        self.assertEqual(page.input_value("#shareAudience"), "user")
        self.assertEqual(page.input_value("#shareLinkDuration"), "5")
        self.assertEqual(page.input_value("#shareLinkMaxViews"), "1")
        self.assertTrue(page.is_visible("#shareRecipient"))

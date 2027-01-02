from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from accounts.backends import UsernameOrEmailBackend
from accounts.models import WorkspacePrivacy
from accounts.privacy import idle_remaining
from totp.models import Team, TeamMembership, TeamPolicy
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase


class TeamIdleLimitTests(TestCase):
    def setUp(self):
        self.owner = get_user_model().objects.create_user("idle_owner")
        self.user = get_user_model().objects.create_user("idle_member")
        self.client.force_login(self.user)
        self.start = timezone.datetime.fromtimestamp(
            self.client.session["interactive_at"], tz=timezone.get_current_timezone()
        )

    def add_team(self, name, minutes, *, user=None, joined=None):
        team = Team.objects.create(owner=self.owner, name=name)
        member = TeamMembership.objects.create(user=user or self.user, team=team)
        TeamMembership.objects.filter(pk=member.pk).update(joined_at=joined or self.start)
        TeamPolicy.objects.create(team=team, idle_minutes=minutes)
        return team

    def probe(self):
        return self.client.post(reverse("accounts:touch"), {"viewer": self.user.pk, "check": "1"})

    def test_strictest_current_membership_and_personal_limit(self):
        self.add_team("Dormant", 0)
        self.add_team("Unrelated", 1, user=self.owner)
        a = self.add_team("Main", 10)
        b = self.add_team("Finance", 3)
        self.assertFalse(WorkspacePrivacy.objects.filter(user=self.user).exists())
        profile = self.client.get(reverse("accounts:profile"))
        self.assertContains(profile, 'data-minutes="3"')
        self.assertContains(profile, "所属团队要求空闲不超过 3 分钟")
        self.assertEqual(self.probe().headers["X-Idle-Timeout"], "180")
        for personal, seconds in [(2, 120), (9, 180), (0, 180)]:
            self.client.post(reverse("accounts:privacy"), {"minutes": personal})
            self.assertEqual(self.probe().headers["X-Idle-Timeout"], str(seconds))
            self.assertEqual(WorkspacePrivacy.objects.get(user=self.user).idle_minutes, personal)
        b.memberships.filter(user=self.user).delete()
        self.assertEqual(self.probe().headers["X-Idle-Timeout"], "600")
        a.dissolved_at = timezone.now()
        a.save(update_fields=["dissolved_at"])
        self.assertEqual(self.probe().headers["X-Idle-Timeout"], "0")
        self.assertNotContains(self.client.get(reverse("accounts:profile")), "teamIdleLimit")

    def test_join_starts_first_limit_and_policy_edit_never_renews_session(self):
        joined = self.start + timedelta(hours=1)
        team = self.add_team("Support", 1, joined=joined)
        with patch("accounts.privacy.timezone.now", return_value=joined + timedelta(seconds=45)):
            policy = team.security_policy
            policy.max_views = 2
            policy.save()
            self.assertEqual(self.probe().headers["X-Idle-Left"], "15")
            self.assertEqual(self.client.session["interactive_at"], int(self.start.timestamp()))
        with patch("accounts.privacy.timezone.now", return_value=joined + timedelta(seconds=60)):
            response = self.client.get(reverse("totp:api_tokens"))
        self.assertIn(response.status_code, (302, 401))
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_deadlines_use_matching_team_join_time_and_never_extend_earlier_limit(self):
        self.add_team("Existing", 5)
        self.add_team("New", 1, joined=self.start + timedelta(seconds=260))
        with patch("accounts.privacy.timezone.now", return_value=self.start + timedelta(seconds=270)):
            probe = self.probe()
            self.assertEqual(probe.headers["X-Idle-Left"], "30")
            self.assertEqual(probe.headers["X-Idle-Timeout"], "60")
        with patch("accounts.privacy.timezone.now", return_value=self.start + timedelta(seconds=300)):
            self.assertEqual(self.probe().status_code, 302)

    def test_removal_and_dissolution_keep_active_devices_but_not_expired_ones(self):
        team = self.add_team("Ops", 1)
        team.memberships.create(user=self.owner, role="owner")
        member = team.memberships.get(user=self.user)
        owner, active, second = self.client_class(), self.client_class(), self.client_class()
        other = get_user_model().objects.create_user("second_member")
        team.memberships.create(user=other)
        team.memberships.filter(user=other).update(joined_at=self.start)
        with patch("accounts.privacy.timezone.now", return_value=self.start):
            second.force_login(other)
        with patch("accounts.privacy.timezone.now", return_value=self.start + timedelta(seconds=65)):
            owner.force_login(self.owner)
            active.force_login(self.user)
            url = reverse("totp:team_remove_member", args=[team.pk, member.pk])
            self.assertEqual(owner.post(url).status_code, 302)
            self.assertFalse(team.memberships.filter(user=self.user).exists())
            self.assertEqual(self.probe().status_code, 302)
            self.assertEqual(active.get(reverse("accounts:profile")).status_code, 200)
            self.assertIn("_auth_user_id", second.session)
            session = owner.session
            session["reauth_at"] = int(timezone.now().timestamp())
            session.save()
            owner.post(reverse("totp:team_ownership", args=[team.pk]), {
                "action": "dissolve", "confirm_name": team.name,
            })
            self.assertFalse(team.memberships.exists())
            self.assertEqual(second.get(reverse("accounts:profile")).status_code, 302)

    def test_other_device_and_personal_lock_change_respect_earlier_team_deadline(self):
        self.add_team("Ops", 1)
        stale = self.client_class()
        with patch("accounts.privacy.timezone.now", return_value=self.start):
            stale.force_login(self.user)
        with patch("accounts.privacy.timezone.now", return_value=self.start + timedelta(seconds=50)):
            self.client.post(reverse("accounts:privacy"), {"minutes": 10})
            self.assertEqual(self.probe().headers["X-Idle-Left"], "60")
        with patch("accounts.privacy.timezone.now", return_value=self.start + timedelta(seconds=65)):
            self.assertEqual(len(self.client.get(reverse("accounts:devices")).context["devices"]), 1)
            self.assertEqual(stale.get(reverse("accounts:devices")).status_code, 302)

    def test_team_only_navigation_renews_without_personal_record(self):
        self.add_team("Sales", 2)
        with patch("accounts.privacy.timezone.now", return_value=self.start + timedelta(seconds=50)):
            headers = {"Sec-Fetch-User": "?1", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "same-origin"}
            response = self.client.get(reverse("accounts:profile"), headers=headers)
            self.assertContains(response, 'data-left="120" data-minutes="2"')
        with patch("accounts.privacy.timezone.now", return_value=self.start + timedelta(seconds=145)):
            result = self.client.post(reverse("accounts:touch"), {"viewer": self.user.pk})
            self.assertEqual(result.headers["X-Idle-Left"], "120")
            self.assertEqual(result.headers["X-Mask-Codes"], "0")

    def test_relaxing_team_limit_keeps_active_devices_and_other_users(self):
        team = self.add_team("Team", 1)
        team.memberships.create(user=self.owner, role=TeamMembership.Role.OWNER)
        owner, stale, unrelated = self.client_class(), self.client_class(), self.client_class()
        with patch("accounts.privacy.timezone.now", return_value=self.start):
            stale.force_login(self.user)
            unrelated.force_login(get_user_model().objects.create_user("idle_unrelated"))
        with patch("accounts.privacy.timezone.now", return_value=self.start + timedelta(seconds=35)):
            self.client.post(reverse("accounts:touch"), {"viewer": self.user.pk})
        with patch("accounts.privacy.timezone.now", return_value=self.start + timedelta(seconds=61)):
            owner.force_login(self.owner)
            session = owner.session
            session["reauth_at"] = int(timezone.now().timestamp())
            session.save()
            url = reverse("totp:team_policy", args=[team.pk])
            before = owner.get(url).context
            values = {**before["form"].initial, "idle_minutes": "0", "version": before["version"], "action": "save"}
            self.assertEqual(owner.post(url, values).status_code, 302)
            self.assertEqual(stale.get(reverse("accounts:devices")).status_code, 302)
            self.assertEqual(self.probe().headers["X-Idle-Timeout"], "0")
            self.assertEqual(unrelated.get(reverse("accounts:devices")).status_code, 200)

    def test_many_teams_and_devices_keep_polling_read_only(self):
        for n in range(15):
            self.add_team(f"Team{n}", 80 - n)
        with self.assertNumQueries(1):
            user = UsernameOrEmailBackend().get_user(self.user.pk)
            for n in range(25):
                self.assertGreater(idle_remaining(user, {"interactive_at": 0}), 0)
        self.assertEqual(user.team_idle_minutes, 66)
        with CaptureQueriesContext(connection) as queries:
            result = self.probe()
        self.assertEqual(result.headers["X-Idle-Timeout"], str(66 * 60))
        self.assertLessEqual(len(queries), 2)
        self.assertTrue(all(q["sql"].startswith("SELECT") for q in queries))


class TeamIdleBrowserTests(BrowserLiveServerTestCase):
    def test_team_limit_applies_without_individual_settings_on_mobile(self):
        user = self.user_model.objects.create_user("idle_mobile", password="StrongPass123!")
        team = Team.objects.create(owner=user, name="Mobile")
        team.memberships.create(user=user, role=TeamMembership.Role.OWNER)
        TeamPolicy.objects.create(team=team, idle_minutes=1)
        page = self.page
        page.set_viewport_size({"width": 320, "height": 685})
        self._login_via_form(page, user.username, "StrongPass123!")
        page.goto(reverse("accounts:profile"))
        self.assertEqual(page.input_value("#idleMinutes"), "0")
        self.assertIn("空闲 1 分钟后锁定", page.inner_text("#teamIdleLimit"))
        self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        with patch("accounts.privacy.timezone.now", return_value=timezone.now() + timedelta(seconds=65)):
            page.evaluate("""() => {
                const now = Date.now;
                Date.now = () => now() + 65000;
                document.dispatchEvent(new Event('visibilitychange'));
            }""")
            page.wait_for_url(f"**{reverse('accounts:login')}**")
        self.assertIn("长时间未操作，已自动锁定", page.inner_text("main"))

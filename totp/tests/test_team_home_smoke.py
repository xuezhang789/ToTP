from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from totp.models import Team, TeamMembership


class TeamHomeSmokeTests(TestCase):
    def setUp(self):
        User = get_user_model()
        self.user = User.objects.create_user(username="team_home_user", password="StrongPassword123!")
        self.team = Team.objects.create(owner=self.user, name="Home Team")
        TeamMembership.objects.create(team=self.team, user=self.user, role=TeamMembership.Role.OWNER)

    def test_team_home_renders_core_shell(self):
        self.client.force_login(self.user)
        res = self.client.get(reverse("totp:team_home", args=[self.team.id]))
        self.assertEqual(res.status_code, 200)
        html = res.content.decode("utf-8")
        self.assertIn('id="teamSidebarPanel"', html)
        self.assertIn('id="teamActionsOffcanvas"', html)
        self.assertIn('id="renameTeamModal"', html)
        self.assertContains(res, reverse("totp:team_add_member", args=[self.team.id]))
        self.assertContains(res, reverse("totp:team_assets", args=[self.team.id]))
        self.assertContains(res, reverse("totp:team_audit", args=[self.team.id]))
        self.assertContains(res, f"?space=team:{self.team.id}")
        self.assertContains(res, 'id="members"')
        self.assertContains(res, self.user.username)

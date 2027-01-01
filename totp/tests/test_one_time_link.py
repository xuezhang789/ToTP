import hashlib
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from totp.models import Group, OneTimeLink, Team, TeamAsset, TeamMembership, TOTPEntry
from totp.utils import encrypt_str


class OneTimeLinkTests(TestCase):
    def setUp(self):
        User = get_user_model()
        self.user = User.objects.create_user(
            username="alice",
            password="TestPass123!",
            email="alice@example.com",
        )
        secret = "JBSWY3DPEHPK3PXP"
        self.entry = TOTPEntry.objects.create(
            user=self.user,
            name="GitHub",
            secret_encrypted=encrypt_str(secret),
        )

    def _create_link(self, **payload):
        self.client.force_login(self.user)
        response = self.client.post(
            reverse("totp:one_time_create", args=[self.entry.pk]),
            payload or {"duration": 5, "max_views": 2},
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertTrue(data["ok"])
        self.client.logout()
        return data

    def test_disabled_creator_cannot_supply_codes(self):
        data = self._create_link()
        self.user.is_active = False
        self.user.save(update_fields=["is_active"])
        self.assertEqual(self.client.get(data["path"]).status_code, 410)
        self.assertEqual(OneTimeLink.objects.get().view_count, 0)

    def test_link_rechecks_creator_role_before_counting_a_view(self):
        team = Team.objects.create(owner=self.user, name="Support")
        membership = team.memberships.create(user=self.user, role="owner")
        self.entry.team = team
        self.entry.save()
        data = self._create_link()
        membership.delete()
        self.assertEqual(self.client.get(data["path"]).status_code, 410)
        self.assertEqual(OneTimeLink.objects.get().view_count, 0)

    def test_head_does_not_consume_view_and_get_keeps_group_private(self):
        self.entry.group = Group.objects.create(user=self.user, name="private-group")
        self.entry.save()
        data = self._create_link(max_views=1)
        self.assertEqual(self.client.head(data["path"]).status_code, 405)
        self.assertEqual(OneTimeLink.objects.get().view_count, 0)
        response = self.client.get(data["path"])
        self.assertNotContains(response, self.entry.group.name)
        self.assertIn(response["Referrer-Policy"], {"strict-origin", "no-referrer"})
        self.assertIn("no-store", response["Cache-Control"])
        self.assertEqual(OneTimeLink.objects.get().view_count, 1)

    def test_create_link_persists_record(self):
        data = self._create_link(duration=10, max_views=3, note="for oncall")
        link = OneTimeLink.objects.get(pk=data["id"])
        self.assertEqual(link.entry, self.entry)
        self.assertEqual(link.max_views, 3)
        self.assertEqual(link.note, "for oncall")
        self.assertTrue(link.expires_at)
        self.assertEqual(link.view_count, 0)
        self.assertTrue(data["path"].startswith("/s/"))
        self.assertTrue(data["url"].endswith(data["path"]))
        self.assertTrue(self.entry.audits.filter(action="one_time_link_created").exists())

    def test_create_link_supports_12_hours_and_10_views(self):
        data = self._create_link(duration=720, max_views=10)
        link = OneTimeLink.objects.get(pk=data["id"])
        self.assertEqual(link.max_views, 10)
        delta = link.expires_at - link.created_at
        self.assertGreaterEqual(delta.total_seconds(), 11.5 * 60 * 60)

    def test_create_link_does_not_require_reauth(self):
        self.client.force_login(self.user)
        response = self.client.post(
            reverse("totp:one_time_create", args=[self.entry.pk]),
            {"duration": 5, "max_views": 2},
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["ok"])

    def test_create_link_clamps_duration_and_views(self):
        data = self._create_link(duration=99999, max_views=999)
        link = OneTimeLink.objects.get(pk=data["id"])
        self.assertEqual(link.max_views, 10)
        delta = link.expires_at - link.created_at
        self.assertLessEqual(delta.total_seconds(), 12 * 60 * 60 + 5)

    def test_view_consumes_quota(self):
        data = self._create_link(max_views=1)
        token = data["url"].rstrip("/").split("/")[-1]
        view_url = reverse("totp:one_time_view", args=[token])

        first = self.client.get(view_url)
        self.assertEqual(first.status_code, 200)
        self.assertContains(first, "当前验证码")

        link = OneTimeLink.objects.get(pk=data["id"])
        self.assertEqual(link.view_count, 1)

        second = self.client.get(view_url)
        self.assertEqual(second.status_code, 410)
        self.assertContains(second, "已被使用", status_code=410)

    def test_invalidate_endpoint(self):
        data = self._create_link()
        link_id = data["id"]
        token = data["url"].rstrip("/").split("/")[-1]

        self.client.force_login(self.user)
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()
        resp = self.client.post(
            reverse("totp:one_time_invalidate", args=[link_id])
        )
        self.assertEqual(resp.status_code, 200)
        self.client.logout()
        self.assertTrue(self.entry.audits.filter(action="one_time_link_revoked").exists())

        view_resp = self.client.get(reverse("totp:one_time_view", args=[token]))
        self.assertEqual(view_resp.status_code, 410)
        self.assertContains(view_resp, "撤销", status_code=410)

    def test_undecryptable_secret_does_not_consume_view_quota(self):
        self.entry.secret_encrypted = "not-a-valid-token"
        self.entry.save(update_fields=["secret_encrypted"])
        data = self._create_link(max_views=2)
        token = data["url"].rstrip("/").split("/")[-1]

        response = self.client.get(reverse("totp:one_time_view", args=[token]))

        self.assertEqual(response.status_code, 503)
        self.assertContains(response, "链接暂时不可用", status_code=503)
        link = OneTimeLink.objects.get(pk=data["id"])
        self.assertEqual(link.view_count, 0)

    def test_audit_requires_login(self):
        self.client.logout()
        response = self.client.get(reverse("totp:one_time_audit"))
        self.assertEqual(response.status_code, 302)
        self.assertIn(reverse("accounts:login"), response.url)

    def test_audit_displays_links_with_status(self):
        now = timezone.now()
        OneTimeLink.objects.create(
            entry=self.entry,
            created_by=self.user,
            token_hash=hashlib.sha256(b"token-active").hexdigest(),
            expires_at=now + timedelta(minutes=10),
            max_views=3,
            view_count=1,
            first_viewed_at=now - timedelta(minutes=2),
            last_viewed_at=now - timedelta(minutes=1),
            last_view_ip="1.2.3.4",
            last_view_user_agent="UnitTestAgent/1.0",
        )
        OneTimeLink.objects.create(
            entry=self.entry,
            created_by=self.user,
            token_hash=hashlib.sha256(b"token-used").hexdigest(),
            expires_at=now + timedelta(minutes=5),
            max_views=2,
            view_count=2,
        )

        self.client.force_login(self.user)
        response = self.client.get(reverse("totp:one_time_audit"))

        self.assertEqual(response.status_code, 200)
        content = response.content.decode("utf-8")
        self.assertIn("<title>个人分享链接审计 · totp.pro</title>", content)
        self.assertIn(self.entry.name, content)
        self.assertIn("可用", content)
        self.assertIn("已用尽", content)
        self.assertIn("剩余 2 次", content)
        self.assertIn("1.2.3.4", content)
        self.assertIn("UnitTestAgent/1.0", content)

    def test_audit_search_by_team_and_filtered_counts(self):
        team = Team.objects.create(owner=self.user, name="Development")
        TeamMembership.objects.create(team=team, user=self.user, role=TeamMembership.Role.OWNER)
        asset = TeamAsset.objects.create(team=team, name="Build server")
        self.entry.team = team
        self.entry.asset = asset
        self.entry.save()
        data = self._create_link()
        self.client.force_login(self.user)
        url = reverse("totp:one_time_audit")
        self.assertEqual(self.client.get(url, {"q": "development"}).context["total_count"], 0)
        result = self.client.get(url, {"space": "team", "q": "development"})
        self.assertEqual(result.context["total_count"], 1)
        self.assertContains(result, "Development · Build server")
        export = reverse("totp:one_time_audit_export")
        personal_csv = b"".join(self.client.get(export).streaming_content)
        team_csv = b"".join(self.client.get(export, {"space": "team", "team": team.pk}).streaming_content)
        self.assertNotIn(b"Development", personal_csv)
        self.assertIn(b"Development", team_csv)
        result = self.client.get(url, {"team": team.pk, "status": "revoked"})
        self.assertEqual(result.context["active_count"], 0)
        self.assertEqual(result.context["total_count"], 0)
        OneTimeLink.objects.filter(pk=data["id"]).update(view_count=3, expires_at=timezone.now())
        self.assertEqual(self.client.get(url, {"space": "team", "status": "used"}).context["total_count"], 0)
        self.assertEqual(self.client.get(url, {"space": "team", "status": "expired"}).context["total_count"], 1)

    def test_display_lifetime_is_bounded_by_link_expiry(self):
        data = self._create_link()
        OneTimeLink.objects.filter(pk=data["id"]).update(expires_at=timezone.now() + timedelta(seconds=3))
        result = self.client.get(data["path"])
        self.assertEqual(result.status_code, 200)
        self.assertLessEqual(result.context["remaining_ms"], 3000)

    def test_audit_paginates_records(self):
        self.client.force_login(self.user)
        now = timezone.now()
        for idx in range(25):
            OneTimeLink.objects.create(
                entry=self.entry,
                created_by=self.user,
                token_hash=hashlib.sha256(f"token-{idx}".encode()).hexdigest(),
                expires_at=now + timedelta(minutes=idx + 1),
                max_views=3,
            )

        response = self.client.get(reverse("totp:one_time_audit"))
        self.assertEqual(response.status_code, 200)
        self.assertIn("page_obj", response.context)
        page_obj = response.context["page_obj"]
        records = response.context["records"]
        self.assertEqual(page_obj.paginator.count, 25)
        self.assertEqual(len(records), 20)
        self.assertTrue(page_obj.has_next())

        response_page2 = self.client.get(reverse("totp:one_time_audit") + "?page=2")
        self.assertEqual(response_page2.status_code, 200)
        page_obj2 = response_page2.context["page_obj"]
        records2 = response_page2.context["records"]
        self.assertEqual(page_obj2.number, 2)
        self.assertEqual(len(records2), 5)

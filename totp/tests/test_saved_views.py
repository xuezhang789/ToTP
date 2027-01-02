from datetime import timedelta

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from totp.models import EntryPreference, SavedView, Team, TeamAsset, TeamMembership, TOTPEntry
from totp.tests.test_browser_e2e import BrowserLiveServerTestCase
from totp.utils import encrypt_str


class SavedViewTests(TestCase):
    def setUp(self):
        self.owner = get_user_model().objects.create_user("viewer")
        self.client.force_login(self.owner)
        self.url = reverse("totp:saved_views")
        self.data = dict(name="常用", action="save", tag="工作", service="Gmail、Google", recent="7",
                         mark="either", sort="name", default=1)

    def test_dynamic_view_and_bulk_selection_match(self):
        self.client.post(self.url, self.data)
        target = self.client.get(reverse("dashboard")).url
        self.assertEqual(self.client.get(target).context["entries"].paginator.count, 0)
        for i, (service, tag, days) in enumerate([("Gmail","工作",1), ("Google","工作",2),
                                                  ("Other","工作",1), ("Google","个人",1), ("Gmail","工作",11)]):
            row = TOTPEntry.objects.create(user=self.owner, name=str(i), service=service, tags=tag,
                                           created_at=timezone.now()-timedelta(days=days))
            EntryPreference.objects.create(user=self.owner, entry=row, pinned=i == 0, favorite=i != 0)
        self.assertEqual(self.client.get(target).context["entries"].paginator.count, 2)
        res = self.client.post(reverse("totp:bulk") + "?" + target.split("?")[1], dict(operation="trash", all=1))
        self.assertEqual(res.json()["names"], ["0", "1"])

    def test_private_views_limit_and_actions(self):
        self.client.post(self.url, self.data)
        self.client.post(self.url, self.data)
        view = SavedView.objects.get()
        self.client.post(self.url, {**self.data, "name": "第二组"})
        self.assertEqual(SavedView.objects.filter(is_default=True).count(), 1)
        self.client.post(self.url, {"action": "default", "id": view.pk})
        self.assertEqual(SavedView.objects.get(is_default=True), view)
        self.client.force_login(get_user_model().objects.create_user("other"))
        self.assertEqual(self.client.get(self.url, {"id": view.pk}).status_code, 404)
        self.assertEqual(self.client.post(self.url, {"action": "delete", "id": view.pk}).status_code, 404)
        self.client.force_login(self.owner)
        self.client.post(self.url, {"action": "delete", "id": view.pk})
        self.assertFalse(SavedView.objects.filter(pk=view.pk).exists())

    def test_service_fallback_matches_boundaries_in_list_and_bulk(self):
        names = ["Git", "git 工作", "Git·公司", "GIT:dev", "Git：个人", "Git　邮箱"]
        for name in [*names, "GitHub 工作", "GitLab", "Git.abc"]:
            TOTPEntry.objects.create(user=self.owner, name=name)
        TOTPEntry.objects.create(user=self.owner, name="Git 旧名", service="GitHub")
        TOTPEntry.objects.create(user=self.owner, name="账号", service="Git")
        expected = [*names, "账号"]
        result = self.client.get(reverse("totp:list"), {"service": "gIt"})
        self.assertCountEqual([e.name for e in result.context["entries"]], expected)
        preview = self.client.post(reverse("totp:bulk") + "?service=gIt", {"operation": "pin", "all": 1})
        self.assertCountEqual(preview.json()["names"], expected)

    def test_team_rechecks_membership_and_borrowed_details(self):
        other = get_user_model().objects.create_user("manager")
        team = Team.objects.create(owner=other, name="team")
        membership = TeamMembership.objects.create(user=self.owner, team=team)
        row = TOTPEntry.objects.create(user=other, name="work", tags="internal")
        row.shared_teams.add(team)
        space = f"team:{team.pk}"
        res = self.client.get(reverse("totp:list"), {"space": space, "tag": "internal"})
        self.assertEqual(len(res.context["entries"]), 0)
        asset = TeamAsset.objects.create(team=team, name="ops")
        self.client.post(self.url, {**self.data, "space": space, "asset": asset.pk})
        asset.access = TeamAsset.Access.MANAGERS
        asset.save()
        self.assertEqual(self.client.get("/").url, "/codes/?space=personal")
        membership.delete()
        self.assertEqual(self.client.get("/").url, "/codes/?space=personal")

    def test_filter_only_validates_conditions(self):
        self.client.post(self.url, {**self.data, "action": "filter"})
        self.client.post(self.url, {**self.data, "recent": "invalid"})
        self.assertFalse(SavedView.objects.exists())


class ViewBrowserTests(BrowserLiveServerTestCase):
    def test_filter_without_name_and_duplicate_save_keep_team_context(self):
        user = self.user_model.objects.create_user("view_admin", password="SampleTest123!")
        team = Team.objects.create(owner=user, name="运营")
        TeamMembership.objects.create(team=team, user=user, role="owner")
        TOTPEntry.objects.create(user=user, team=team, name="Google 邮箱", tags="work",
                                 secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"))
        SavedView.objects.create(user=user, name="常用")
        page = self.page
        self._login_via_form(page, user.username, "SampleTest123!")
        page.goto(reverse("totp:list") + f"?space=team:{team.pk}")
        page.click("#openViews")
        page.fill("#viewFilter [name=tag]", "work")
        with page.expect_navigation():
            page.click('#viewsModal [value=filter]')
        self.assertEqual(page.locator(".entry-name").count(), 1)
        self.assertIn("work", page.inner_text(".smart-summary"))
        page.click("#openViews")
        page.fill("#viewName", "常用")
        with page.expect_navigation():
            page.click('#viewsModal [value=save]')
        self.assertEqual(page.input_value("#space"), f"team:{team.pk}")
        self.assertIn("work", page.inner_text(".smart-summary"))
        self.assertIn("该视图名称已使用", page.inner_text("main"))

    def test_open_save_and_remove_mobile(self):
        user = self.user_model.objects.create_user("smart", password="SampleTest123!")
        for i in range(2):
            TOTPEntry.objects.create(user=user, name=f"Mail {i}", service="Gmail" if i else "Other",
                                     secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"))
        page = self.page
        page.set_viewport_size({"width": 375, "height": 760})
        self._login_via_form(page, user.username, "SampleTest123!")
        page.click("#openViews")
        page.fill("#viewFilter [name=service]", "Gmail")
        page.fill("#viewName", "工作")
        page.check("#viewFilter [name=default]")
        with page.expect_navigation():
            page.click('#viewsModal [value=save]')
        page.goto("/")
        page.wait_for_selector(".copy-btn:enabled")
        self.assertEqual(page.locator(".entry-name").count(), 1)
        page.click("#openViews")
        with page.expect_navigation():
            page.click('.saved-view [value=delete]')
        self.assertFalse(SavedView.objects.exists())

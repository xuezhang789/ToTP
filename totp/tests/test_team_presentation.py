from urllib.parse import parse_qs, urlsplit

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.test.html import parse_html
from django.urls import reverse

from totp.models import Group, Team, TeamAsset, TeamAudit, TeamMembership, TOTPEntry
from totp.utils import encrypt_str


def _elements(node, tag=None):
    """按语义查找元素，不依赖标签嵌套层数、图标或属性顺序。"""
    for child in node.children:
        if isinstance(child, str):
            continue
        if tag is None or child.name == tag:
            yield child, dict(child.attributes)
        yield from _elements(child, tag)


class TeamPresentationTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model().objects
        cls.owner = users.create_user("owner", email="owner@example.org")
        cls.admin = users.create_user("admin")
        cls.member = users.create_user("member")
        cls.team = Team.objects.create(owner=cls.owner, name="Engineering")
        cls.team.memberships.create(user=cls.owner, role=TeamMembership.Role.OWNER)
        cls.team.memberships.create(user=cls.admin, role=TeamMembership.Role.ADMIN)
        cls.reader = cls.team.memberships.create(user=cls.member, role=TeamMembership.Role.MEMBER)
        cls.asset = TeamAsset.objects.create(team=cls.team, name="Infrastructure")
        cls.entry = TOTPEntry.objects.create(
            user=cls.owner, team=cls.team, asset=cls.asset, name="Mail",
            secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )

    def team_url(self, route, *args):
        return reverse("totp:" + route, args=[self.team.pk, *args])

    def workspace(self, response):
        self.assertEqual(response.status_code, 200)
        document = parse_html(response.content.decode())
        matches = [
            node for node, attrs in _elements(document)
            if {"settings-workspace", "team-workspace"}.issubset(attrs.get("class", "").split())
        ]
        self.assertEqual(len(matches), 1)
        workspace = matches[0]
        attrs = dict(workspace.attributes)
        # 只有团队目录和成员页应使用整页同步，资产和审计有独立的局部刷新流程。
        route = response.resolver_match.url_name
        sync = route in ("teams", "team_home")
        self.assertEqual("teams-workspace" in attrs["class"].split(), sync)
        if sync:
            self.assertEqual(attrs.get("data-revision"), response.context["revision"])
        if route == "team_home":
            self.assertEqual(attrs.get("data-role"), response.context["membership"].role)
        return workspace

    def check_navigation(self, response, current, *, manager):
        workspace = self.workspace(response)
        self.assertIn(reverse("totp:teams"), [a.get("href") for _, a in _elements(workspace, "a")])
        self.check_team_links(workspace, self.team_url(current), manager=manager)
        return workspace

    def check_team_links(self, workspace, current_url, *, manager):
        menus = [node for node, attrs in _elements(workspace, "nav") if attrs.get("aria-label") == "团队导航"]
        self.assertEqual(len(menus), 1)
        self.assertIn("team-nav", dict(menus[0].attributes)["class"].split())
        links = [attrs for _, attrs in _elements(menus[0], "a")]
        expected = [
            self.team_url("team_home"), self.team_url("team_assets"),
            reverse("totp:list") + f"?space=team:{self.team.pk}",
        ]
        if manager:
            expected.extend((self.team_url("team_audit"), self.team_url("one_time_team_audit")))
        self.assertCountEqual([a["href"] for a in links], expected)
        self.assertEqual([a["href"] for a in links if a.get("aria-current") == "page"], [current_url])

    def check_code_layout(self, response, nav_class):
        self.assertEqual(response.status_code, 200)
        document = parse_html(response.content.decode())
        workspace = next(n for n, a in _elements(document) if "entry-workspace" in a.get("class", "").split())
        children = [n for n in workspace.children if not isinstance(n, str)]
        attrs = [dict(n.attributes) for n in children]
        search = next(i for i, a in enumerate(attrs) if a.get("id") == "searchForm")
        classes = [a.get("class", "").split() for a in attrs]
        self.assertIn(nav_class, classes[search + 1])
        self.assertIn("workspace-tools", classes[search + 2])
        panels = [children[i] for i, names in enumerate(classes) if i > search + 2 and "token-panel" in names]
        self.assertEqual(len(panels), 1)
        return children[search + 1], children[search + 2], panels[0]

    def test_personal_navigation_and_group_filters_stay_in_personal_space(self):
        self.client.force_login(self.owner)
        group = Group.objects.create(user=self.owner, name="Work")
        entry = TOTPEntry.objects.create(
            user=self.owner, group=group, name="Inbox", secret_encrypted=self.entry.secret_encrypted,
        )
        url = reverse("totp:list")
        response = self.client.get(url, {"space": "personal", "group": group.pk, "q": "Inbox", "sort": "name"})
        context, tools, panel = self.check_code_layout(response, "personal-code-nav")
        self.assertNotContains(response, "team-code-nav")
        nav = next(n for n, a in _elements(context, "nav") if "personal-nav" in a.get("class", "").split())
        links = [a for _, a in _elements(nav, "a")]
        current = [a["href"] for a in links if a.get("aria-current") == "page"]
        self.assertEqual(current, [url + "?space=personal"])
        for route in ("backup_center", "one_time_audit"):
            self.assertIn(reverse("totp:" + route), [a.get("href") for a in links])
        targets = {a.get("data-bs-target") for _, a in _elements(nav)}
        self.assertIn("#addGroupModal", targets)
        self.assertIn("#activityModal", targets)

        select, attrs = next((n, a) for n, a in _elements(tools, "select") if a.get("id") == "group")
        self.assertEqual(attrs.get("form"), "searchForm")
        self.assertEqual(attrs.get("name"), "group")
        self.assertEqual([a["value"] for _, a in _elements(select, "option") if "selected" in a], [str(group.pk)])
        row = next(n for n, a in _elements(panel, "tr") if a.get("data-id") == str(entry.pk))
        active = [a.get("data-filter-group") for _, a in _elements(row) if a.get("aria-pressed") == "true"]
        self.assertIn(str(group.pk), active)
        heading = next(n for n, a in _elements(panel) if "token-heading" in a.get("class", "").split())
        reset = next(a for _, a in _elements(heading, "a") if a.get("id") == "resetPersonalFilters")
        self.assertNotIn("hidden", reset)
        self.assertEqual(parse_qs(urlsplit(reset["href"]).query), {"space": ["personal"], "sort": ["name"]})

        for space in ("teams", f"team:{self.team.pk}"):
            with self.subTest(space=space):
                response = self.client.get(url, {"space": space})
                for marker in ("personal-code-nav", "resetPersonalFilters", "data-filter-group", 'id="group"'):
                    self.assertNotContains(response, marker)

    def test_team_code_navigation_follows_search_only_for_a_selected_team(self):
        url = reverse("totp:list")
        team_url = url + f"?space=team:{self.team.pk}"
        roles = TeamMembership.Role
        for user, role in ((self.owner, roles.OWNER), (self.admin, roles.ADMIN), (self.member, roles.MEMBER)):
            with self.subTest(role=role):
                self.client.force_login(user)
                response = self.client.get(team_url)
                context, _, _ = self.check_code_layout(response, "team-code-nav")
                identity = next(n for n, a in _elements(context) if "team-identity" in a.get("class", "").split())
                self.assertIn(self.team.name, identity)
                self.assertIn(role.label, identity)
                self.check_team_links(context, team_url, manager=role != roles.MEMBER)

        for space in ("personal", "teams"):
            with self.subTest(space=space):
                self.assertNotContains(self.client.get(url, {"space": space}), "team-code-nav")

    def test_directory_keeps_live_sync_without_selecting_a_team(self):
        self.client.force_login(self.member)
        response = self.client.get(reverse("totp:teams"))
        self.workspace(response)
        self.assertNotContains(response, 'aria-label="团队导航"')

    def test_trash_navigation_follows_current_team_and_keeps_its_own_filters(self):
        self.client.force_login(self.admin)
        trash = reverse("totp:trash")
        team_trash = trash + f"?space=team&team={self.team.pk}"
        filtered = team_trash + "&q=Mail%26Ops&expiring=1"
        codes = reverse("totp:list")
        history = reverse("totp:one_time_audit")
        for source, destination in (
            (codes, trash),
            (reverse("totp:teams"), trash + "?space=team"),
            (codes + "?space=teams", trash + "?space=team"),
            (codes + f"?space=team:{self.team.pk}", team_trash),
            (self.team_url("team_home") + "?q=admin", team_trash),
            (self.team_url("team_assets"), team_trash),
            (self.team_url("team_asset_detail", self.asset.pk), team_trash),
            (self.team_url("team_audit") + "?days=7", team_trash),
            (self.team_url("one_time_team_audit"), team_trash),
            (history + f"?space=team&team={self.team.pk}", team_trash),
            (filtered, filtered),
        ):
            with self.subTest(source=source):
                response = self.client.get(source)
                self.assertEqual(response.status_code, 200)
                links = [
                    a["href"] for _, a in _elements(parse_html(response.content.decode()), "a")
                    if "nav-link" in a.get("class", "").split() and a.get("href", "").startswith(trash)
                ]
                self.assertEqual(links, [destination])

    def test_link_history_returns_to_selected_team_and_respects_trash_role(self):
        self.client.force_login(self.member)
        history = reverse("totp:one_time_audit")
        for team_id, scope in ((self.team.pk, f"team:{self.team.pk}"), (self.team.pk + 1, "teams")):
            with self.subTest(team_id=team_id):
                response = self.client.get(history, {"space": "team", "team": team_id})
                self.assertContains(response, f'href="{reverse("totp:list")}?space={scope}"')
                self.assertContains(response, f'href="{reverse("totp:trash")}?space=team"')

    def test_security_drawer_uses_the_same_risk_groups_as_the_audit_filter(self):
        self.client.force_login(self.owner)
        for action in (TeamAudit.Action.INVITE_SENT, TeamAudit.Action.MEMBER_LEFT, TeamAudit.Action.ASSET_ACCESS):
            self.team.audits.create(action=action, actor=self.owner)
        drawer = self.client.get(self.team_url("team_actions_panel"))
        audit = self.client.get(self.team_url("team_audit"), {"risk": "high"})
        self.assertCountEqual(drawer.context["recent_high_risk"], audit.context["records"])
        self.assertEqual(len(drawer.context["recent_high_risk"]), audit.context["high_risk_count"])
        self.assertEqual(len(drawer.context["recent_audits"]), 1)

    def test_membership_controls_and_navigation_follow_the_viewers_role(self):
        for user, manager, owner in ((self.owner, True, True), (self.admin, True, False), (self.member, False, False)):
            with self.subTest(user=user.username):
                self.client.force_login(user)
                response = self.client.get(self.team_url("team_home"))
                workspace = self.check_navigation(response, "team_home", manager=manager)
                actions = {attrs.get("action", "").split("?")[0] for _, attrs in _elements(workspace, "form")}
                self.assertEqual(self.team_url("team_add_member") in actions, manager)
                self.assertEqual(self.team_url("team_member_role", self.reader.pk) in actions, owner)
                self.assertEqual(self.team_url("team_ownership") in actions, owner)
                self.assertEqual(self.owner.email in response.content.decode(), manager)

    def test_asset_subpages_highlight_assets_without_promoting_a_delegated_editor(self):
        self.asset.editors.add(self.reader)
        for user, manager in ((self.member, False), (self.admin, True)):
            self.client.force_login(user)
            pages = [
                self.team_url("team_assets"), self.team_url("team_asset_detail", self.asset.pk),
                self.team_url("team_asset_entry_edit", self.asset.pk, self.entry.pk),
            ]
            if manager:
                pages.extend((self.team_url("team_asset_create"), self.team_url("team_asset_edit", self.asset.pk)))
            for url in pages:
                with self.subTest(user=user.username, url=url):
                    self.check_navigation(self.client.get(url), "team_assets", manager=manager)

    def test_team_audits_and_personal_link_history_have_distinct_navigation(self):
        self.client.force_login(self.admin)
        for route in ("team_audit", "one_time_team_audit"):
            with self.subTest(route=route):
                self.check_navigation(self.client.get(self.team_url(route)), route, manager=True)
        for params in ({}, {"space": "team", "team": self.team.pk}):
            response = self.client.get(reverse("totp:one_time_audit"), params)
            self.assertNotContains(response, 'aria-label="团队导航"')

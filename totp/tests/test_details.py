from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from totp.models import Team, TOTPEntry


class DetailsTests(TestCase):
    def setUp(self):
        self.owner = get_user_model().objects.create_user("owner")
        self.client.force_login(self.owner)
        self.fields = {
            "service": "GitHub", "account": "work@example.org", "website": "https://github.com",
            "notes": "普通说明", "tags": "研发", "secret": "JBSWY3DPEHPK3PXP",
        }

    def test_round_trip_search_and_legacy_rename(self):
        self.client.post(reverse("totp:add"), self.fields)
        entry = TOTPEntry.objects.get()
        self.assertEqual(entry.name, "GitHub work@example.org")
        url = reverse("totp:rename_entry", args=[entry.pk])
        self.assertEqual(self.client.post(url, {"name": "开发"}).status_code, 200)
        entry.refresh_from_db()
        self.assertEqual(entry.tags, "研发")
        for q in ("研发", "github", "work@example.org"):
            self.assertContains(self.client.get("/", {"q": q}), "普通说明")
        res = self.client.post(url, {"name": "开发", "service": "GitLab", "version": "old"})
        self.assertEqual(res.status_code, 409)

    def test_shared_personal_details_stay_private(self):
        self.client.post(reverse("totp:add"), {**self.fields, "name": "开发"})
        team = Team.objects.create(owner=self.owner, name="Ops")
        viewer = get_user_model().objects.create_user("viewer")
        team.memberships.create(user=viewer, role="member")
        TOTPEntry.objects.get().shared_teams.add(team)
        self.client.force_login(viewer)
        for space in ("teams", f"team:{team.pk}"):
            response = self.client.get("/", {"space": space})
            self.assertNotContains(response, "普通说明")
            self.assertNotContains(response, "work@example.org")
            self.assertEqual(self.client.get("/", {"space": space, "q": "研发"}).context["page_obj"].paginator.count, 0)

    def test_invalid_details_rejected(self):
        for data in ({"website": "file:///tmp"}, {"account": "x" * 129}, {"notes": "x" * 501}):
            response = self.client.post(reverse("totp:add"), {**self.fields, **data}, HTTP_X_REQUESTED_WITH="fetch")
            self.assertEqual(response.status_code, 400)
        self.assertFalse(TOTPEntry.objects.exists())

    def test_editing_notes_only_audits_field_names(self):
        self.client.post(reverse("totp:add"), self.fields)
        entry = TOTPEntry.objects.get()
        url = reverse("totp:rename_entry", args=[entry.pk])
        self.assertEqual(self.client.post(url, {"name": entry.name, "notes": "新说明"}).status_code, 200)
        audit = entry.audits.first()
        self.assertEqual(audit.action, "details_updated")
        self.assertEqual(audit.metadata["fields"], ["notes"])
        self.assertNotIn("新说明", str(audit.metadata))
        self.assertFalse(audit.old_value or audit.new_value)

    def test_multiline_notes_and_error_focus_target(self):
        fields = {**self.fields, "notes": "a" * 498 + "\r\nb"}
        response = self.client.post(reverse("totp:add"), fields, HTTP_X_REQUESTED_WITH="fetch")
        self.assertEqual(response.status_code, 200)
        entry = TOTPEntry.objects.get()
        self.assertEqual(len(entry.notes), 500)
        for name, value in (("tags", "x" * 129), ("notes", "x" * 501), ("website", "ftp://example.com")):
            response = self.client.post(reverse("totp:add"), {**fields, name: value}, HTTP_X_REQUESTED_WITH="fetch")
            self.assertEqual(response.json()["field"], name)
            response = self.client.post(reverse("totp:rename_entry", args=[entry.pk]), {"name": entry.name, name: value})
            self.assertEqual(response.json()["field"], name)

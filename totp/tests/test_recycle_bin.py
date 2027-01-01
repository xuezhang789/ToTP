import json
from datetime import timedelta
from unittest.mock import patch
from urllib.parse import urlencode

from django.contrib.auth import get_user_model
from django.db import connection
from django.test import TestCase, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from accounts.models import GoogleIdentity
from totp.models import Group, OneTimeLink, Team, TeamAsset, TeamMembership, TOTPEntry
from totp.utils import encrypt_str


class RecycleBinTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user(
            username="bob", password="password"
        )
        self.client.force_login(self.user)
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()
        self.secret = encrypt_str("JBSWY3DPEHPK3PXP")

    def test_recent_reauth_does_not_authorize_deletion(self):
        entry = TOTPEntry.objects.create(user=self.user, name="Mail", secret_encrypted=self.secret)
        url = reverse("totp:delete", args=[entry.pk])
        for data in ({}, {"password": "incorrect"}, {"delete_ticket": "a" * 48}):
            self.assertEqual(self.client.post(url, data).status_code, 403)
        self.assertTrue(TOTPEntry.objects.filter(pk=entry.pk).exists())
        self.client.post(url, {"password": "password"})
        data = {"action": "delete", "selected": [entry.pk]}
        self.assertEqual(self.client.post(reverse("totp:trash_bulk"), data).status_code, 403)
        self.assertTrue(TOTPEntry.all_objects.filter(pk=entry.pk, is_deleted=True).exists())

    @override_settings(GOOGLE_CLIENT_ID="test.apps.googleusercontent.com")
    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_google_delete_proof_is_fresh_scoped_and_single_use(self, verify):
        self.user.set_unusable_password()
        self.user.email = "bob@example.org"
        self.user.save()
        GoogleIdentity.objects.create(user=self.user, sub="bob-id")
        self.client.force_login(self.user)
        session = self.client.session
        session["google_sub"] = "bob-id"
        session.save()
        first, second = [TOTPEntry.objects.create(user=self.user, name=n, secret_encrypted=self.secret)
                         for n in ("Mail", "Other")]
        url = reverse("totp:delete", args=[first.pk])
        self.assertEqual(self.client.post(url, {"password": "password"}).status_code, 403)
        target = f"trash-{first.pk}"
        page = self.client.get(reverse("accounts:reauth"), {"delete": target})
        nonce = page.context["google_nonce"]
        claims = {"email": self.user.email, "email_verified": True, "sub": "bob-id", "nonce": nonce}
        verify.side_effect = [dict(claims, sub="other"), dict(claims, nonce="wrong"), claims, claims]

        def confirm():
            return self.client.post(reverse("accounts:reauth_google"), json.dumps({
                "credential": "test", "delete_target": target,
            }), content_type="application/json")

        self.assertEqual(confirm().status_code, 403)
        self.assertEqual(confirm().status_code, 403)
        data = {"delete_ticket": confirm().json()["delete_ticket"]}
        self.assertEqual(confirm().status_code, 403)
        self.assertEqual(self.client.post(reverse("totp:delete", args=[second.pk]), data).status_code, 403)
        self.assertEqual(self.client.post(url, data).status_code, 302)
        self.assertEqual(self.client.post(url, data).status_code, 403)
        self.assertTrue(TOTPEntry.all_objects.get(pk=first.pk).is_deleted)
        self.assertFalse(TOTPEntry.all_objects.get(pk=second.pk).is_deleted)

    def test_restore_does_not_reactivate_share_links(self):
        entry = TOTPEntry.objects.create(user=self.user, name="Mail", secret_encrypted=self.secret)
        link = OneTimeLink.objects.create(
            entry=entry, created_by=self.user, token_hash="example",
            expires_at=timezone.now() + timedelta(hours=1),
        )
        self.client.post(reverse("totp:delete", args=[entry.pk]), {"password": "password"})
        link.refresh_from_db()
        self.assertIsNotNone(link.revoked_at)
        self.client.post(reverse("totp:restore", args=[entry.pk]))
        self.assertTrue(TOTPEntry.objects.filter(pk=entry.pk).exists())
        self.assertFalse(OneTimeLink.active.filter(pk=link.pk).exists())

    def test_stale_delete_form_cannot_trash_a_restored_entry(self):
        entry = TOTPEntry.objects.create(user=self.user, name="Mail", secret_encrypted=self.secret)
        url = reverse("totp:delete", args=[entry.pk])
        data = {"previous": entry.name, "version": entry.updated_at.isoformat(), "password": "password"}
        page = self.client.get(reverse("totp:list"))
        self.assertContains(page, f'name="version" value="{data["version"]}"')
        response = self.client.post(url, data, HTTP_X_REQUESTED_WITH="fetch")
        self.assertTrue(response.json()["ok"])
        self.assertFalse(TOTPEntry.objects.filter(pk=entry.pk).exists())
        duplicate = self.client.post(url, data, HTTP_X_REQUESTED_WITH="fetch")
        self.assertEqual(duplicate.status_code, 409)
        self.assertFalse(duplicate.json()["ok"])
        self.client.post(reverse("totp:trash_bulk"), {"action": "restore", "selected": [entry.pk]})
        stale = self.client.post(url, data, HTTP_X_REQUESTED_WITH="fetch")
        self.assertEqual(stale.status_code, 409)
        self.assertFalse(stale.json()["ok"])
        self.assertTrue(TOTPEntry.objects.filter(pk=entry.pk).exists())
        renamed = self.client.post(reverse("totp:rename_entry", args=[entry.pk]), {"name": "New"}).json()
        self.client.post(url, {**data, "previous": renamed["name"], "version": renamed["version"]})
        self.assertFalse(TOTPEntry.objects.filter(pk=entry.pk).exists())

    def test_bulk_restore_same_name_keeps_older_copy_and_revokes_legacy_link(self):
        now = timezone.now()
        old, new = [
            TOTPEntry.all_objects.create(
                user=self.user, name="Repeated", secret_encrypted=self.secret,
                is_deleted=True, deleted_at=now - timedelta(hours=age),
            )
            for age in (2, 1)
        ]
        link = OneTimeLink.objects.create(
            entry=new, created_by=self.user, token_hash="old-link",
            expires_at=now + timedelta(hours=1),
        )
        response = self.client.post(
            reverse("totp:trash_bulk"), {"action": "restore", "selected": [old.pk, new.pk]}
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(TOTPEntry.all_objects.get(pk=old.pk).is_deleted)
        self.assertTrue(TOTPEntry.objects.filter(pk=new.pk).exists())
        link.refresh_from_db()
        self.assertIsNotNone(link.revoked_at)

    def test_delete_moves_entry_to_trash_and_restore(self):
        entry = TOTPEntry.objects.create(
            user=self.user,
            name="Sample",
            secret_encrypted=self.secret,
        )

        response = self.client.post(reverse("totp:delete", args=[entry.pk]), {"password": "password"}, follow=True)
        self.assertEqual(response.status_code, 200)

        trash_entry = TOTPEntry.all_objects.get(pk=entry.pk)
        self.assertTrue(trash_entry.is_deleted)
        self.assertIsNotNone(trash_entry.deleted_at)

        trash_page = self.client.get(reverse("totp:trash"))
        self.assertEqual(trash_page.status_code, 200)
        page_entries = list(trash_page.context["entries"].object_list)
        self.assertEqual(len(page_entries), 1)
        self.assertEqual(page_entries[0].name, "Sample")

        restore_response = self.client.post(
            reverse("totp:restore", args=[entry.pk]), follow=True
        )
        self.assertEqual(restore_response.status_code, 200)
        restored = TOTPEntry.objects.get(pk=entry.pk)
        self.assertFalse(restored.is_deleted)
        self.assertIsNone(restored.deleted_at)

    def test_restore_blocked_when_name_conflict(self):
        TOTPEntry.objects.create(
            user=self.user,
            name="Duplicate",
            secret_encrypted=self.secret,
        )
        trashed = TOTPEntry.all_objects.create(
            user=self.user,
            name="Duplicate",
            secret_encrypted=self.secret,
            is_deleted=True,
            deleted_at=timezone.now(),
        )

        response = self.client.post(
            reverse("totp:restore", args=[trashed.pk]), follow=True
        )
        self.assertEqual(response.status_code, 200)
        trashed.refresh_from_db()
        self.assertTrue(trashed.is_deleted)
        messages = list(response.context["messages"])
        self.assertTrue(messages)
        self.assertIn("无法恢复", str(messages[0]))

    def test_delete_allows_multiple_entries_in_trash_with_same_name(self):
        first = TOTPEntry.objects.create(
            user=self.user,
            name="Sample",
            secret_encrypted=self.secret,
        )
        resp1 = self.client.post(reverse("totp:delete", args=[first.pk]), {"password": "password"}, follow=True)
        self.assertEqual(resp1.status_code, 200)

        second = TOTPEntry.objects.create(
            user=self.user,
            name="Sample",
            secret_encrypted=self.secret,
        )

        resp2 = self.client.post(reverse("totp:delete", args=[second.pk]), {"password": "password"}, follow=True)
        self.assertEqual(resp2.status_code, 200)

        trashed = TOTPEntry.all_objects.filter(
            user=self.user, name="Sample", is_deleted=True
        )
        self.assertEqual(trashed.count(), 2)

    def test_bulk_reauth_preserves_page_and_selection_without_restoring(self):
        TOTPEntry.all_objects.bulk_create([
            TOTPEntry(user=self.user, name=f"Mail {idx}", secret_encrypted=self.secret,
                      is_deleted=True, deleted_at=timezone.now())
            for idx in range(18)
        ])
        session = self.client.session
        session.pop("reauth_at")
        session.save()
        url = reverse("totp:trash") + "?page=2"
        pk = self.client.get(url).context["entries"][0].pk
        payload = {"action": "restore", "page": "2", "selected": [pk]}
        response = self.client.post(reverse("totp:trash_bulk"), payload)
        self.assertIn(reverse("accounts:reauth"), response.url)
        session = self.client.session
        session["reauth_at"] = int(timezone.now().timestamp())
        session.save()
        self.assertEqual(self.client.get(url).context["selected"], [pk])
        self.assertFalse(TOTPEntry.objects.filter(pk=pk).exists())
        response = self.client.post(reverse("totp:trash_bulk"), payload)
        self.assertRedirects(response, url)
        self.assertTrue(TOTPEntry.objects.filter(pk=pk).exists())

    def test_purge_expired_trash_on_visit(self):
        expired = TOTPEntry.all_objects.create(
            user=self.user,
            name="Expired",
            secret_encrypted=self.secret,
            is_deleted=True,
            deleted_at=timezone.now() - timedelta(days=31),
        )

        response = self.client.get(reverse("totp:trash"))
        self.assertEqual(response.status_code, 200)
        self.assertFalse(TOTPEntry.all_objects.filter(pk=expired.pk).exists())
        # 页面提示回收站为空
        self.assertIn("回收站为空", response.content.decode())

    def _trashed(self, name, age=timedelta(days=24), **fields):
        return TOTPEntry.all_objects.create(
            user=self.user, name=name, secret_encrypted=self.secret,
            is_deleted=True, deleted_at=timezone.now() - age, **fields,
        )

    def test_trash_icons_use_scoped_service_names_without_per_row_queries(self):
        team = Team.objects.create(owner=self.user, name="Work")
        team.memberships.create(user=self.user, role="owner")
        personal = self._trashed("个人邮箱", service="Gmail", account="personal@example.org")
        personal.shared_teams.add(team)
        self._trashed("旧账号")
        self._trashed("研发账号", team=team, service="GitLab", notes="内部说明")
        self._trashed("另一个账号", team=team)
        url = reverse("totp:trash")
        for space, service in (("personal", "Gmail"), ("team", "GitLab")):
            with self.subTest(space=space):
                with CaptureQueriesContext(connection) as queries:
                    result = self.client.get(url, {"space": space})
                reads = [q["sql"] for q in queries if '"totp_totpentry"."service"' in q["sql"]]
                self.assertEqual(len(reads), 1)
                self.assertContains(result, 'data-service="', count=1)
                self.assertContains(result, f'data-service="{service}"')
                self.assertNotContains(result, "personal@example.org")
                self.assertNotContains(result, "内部说明")
                self.assertNotContains(result, self.secret)

    def test_trash_sync_detects_service_change_without_returning_details(self):
        entry = self._trashed("我的邮箱", service="Gmail")
        url = reverse("totp:trash")
        revision = self.client.get(url).context["revision"]
        TOTPEntry.all_objects.filter(pk=entry.pk).update(service="Outlook")
        sync = self.client.get(url, HTTP_X_REQUESTED_WITH="trash-sync", HTTP_X_TRASH_REVISION=revision)
        self.assertEqual(sync.status_code, 204)
        self.assertNotEqual(sync["X-Trash-Revision"], revision)
        self.assertNotIn("Outlook", str(sync.headers))

    def test_search_matches_names_and_assignments_but_not_account_details(self):
        group = Group.objects.create(user=self.user, name="财务")
        personal = self._trashed("Mail", group=group)
        self._trashed("Docs", service="Mail", account="Mail", tags="Mail", notes="Mail")
        team = Team.objects.create(owner=self.user, name="开发部")
        team.memberships.create(user=self.user, role="owner")
        asset = TeamAsset.objects.create(team=team, name="生产环境")
        shared = self._trashed("Mail", team=team, asset=asset)
        self._trashed("Wiki", team=team, notes="生产环境")
        url = reverse("totp:trash")

        for query in ("mail", "财务"):
            result = self.client.get(url, {"q": query})
            self.assertEqual(list(result.context["entries"]), [personal])
        result = self.client.get(url, {"space": "team", "q": "开发部"})
        self.assertCountEqual([e.name for e in result.context["entries"]], ["Mail", "Wiki"])
        result = self.client.get(url, {"space": "team", "team": team.pk, "q": "生产环境"})
        self.assertEqual(list(result.context["entries"]), [shared])

    def test_expiring_search_filters_before_pagination_in_deletion_order(self):
        now = timezone.now()
        TOTPEntry.all_objects.bulk_create([
            TOTPEntry(user=self.user, name=f"Mail {i}", secret_encrypted=self.secret, is_deleted=True,
                      deleted_at=now - timedelta(days=23, hours=i + 1))
            for i in range(15)
        ])
        self._trashed("Mail later", timedelta(days=22, hours=23))
        self._trashed("Other", timedelta(days=25))
        self._trashed("Mail expired", timedelta(days=30, hours=1))
        last = self._trashed("Mail last", timedelta(days=29, hours=23))
        filters = {"q": "Mail", "expiring": "1"}
        url = reverse("totp:trash")
        first = self.client.get(url, filters).context["entries"]
        self.assertEqual(first.paginator.count, 16)
        self.assertEqual([e.name for e in first], [f"Mail {i}" for i in range(15)])
        second = self.client.get(url, {**filters, "page": "2"}).context["entries"]
        self.assertEqual(list(second), [last])

    def test_restore_review_and_return_url_retain_both_filters(self):
        entry = self._trashed("研发 & Mail")
        filters = {"q": "研发 & Mail", "expiring": "1"}
        url = reverse("totp:trash")
        filtered_url = url + "?" + urlencode(filters)
        payload = {**filters, "action": "restore", "selected": [entry.pk]}
        session = self.client.session
        session.pop("reauth_at")
        session.save()
        prompt = self.client.post(reverse("totp:trash_bulk"), payload)
        self.assertIn(reverse("accounts:reauth"), prompt.url)
        verified = self.client.post(prompt.url, {"password": "password"})
        self.assertRedirects(verified, filtered_url, fetch_redirect_response=False)
        # 两种不同的筛选也能看到该记录，但不能提前取走原页面的待确认选择。
        for other in ({"q": entry.name}, {"q": "Mail", "expiring": "1"}):
            self.assertEqual(self.client.get(url, other).context["selected"], [])
        self.assertEqual(self.client.get(verified.url).context["selected"], [entry.pk])
        self.assertFalse(TOTPEntry.objects.filter(pk=entry.pk).exists())
        self.assertRedirects(self.client.post(reverse("totp:trash_bulk"), payload), filtered_url)
        self.assertTrue(TOTPEntry.objects.filter(pk=entry.pk).exists())

    def test_team_restore_rechecks_asset_visibility_for_the_entire_selection(self):
        team = Team.objects.create(owner=self.user, name="Ops")
        team.memberships.create(user=self.user, role="owner")
        asset = TeamAsset.objects.create(team=team, name="项目", access="managers")
        restricted = self._trashed("Mail", team=team, asset=asset)
        other = self._trashed("Docs", team=team)
        filters = {"space": "team", "team": str(team.pk)}
        url = reverse("totp:trash")
        old = self.client.get(url, filters)
        payload = {**filters, "action": "restore", "selected": [restricted.pk, other.pk]}
        payload.update({f"version_{e.pk}": e.trash_version for e in old.context["entries"]})
        asset.access = "all"
        asset.save()
        sync = self.client.get(
            url, filters, HTTP_X_REQUESTED_WITH="trash-sync", HTTP_X_TRASH_REVISION=old.context["revision"],
        )
        self.assertNotEqual(sync.headers["X-Trash-Revision"], old.context["revision"])
        response = self.client.post(reverse("totp:trash_bulk"), payload, HTTP_X_REQUESTED_WITH="fetch")
        self.assertEqual(response.status_code, 409)
        self.assertEqual(TOTPEntry.all_objects.filter(is_deleted=True).count(), 2)
        current = self.client.get(url, filters)
        self.assertContains(current, "全员可用")
        payload.update({f"version_{e.pk}": e.trash_version for e in current.context["entries"]})
        self.client.post(reverse("totp:trash_bulk"), payload)
        self.assertEqual(TOTPEntry.objects.filter(team=team).count(), 2)

    def test_team_bulk_actions_recheck_filters_before_changing_any_selection(self):
        team = Team.objects.create(owner=self.user, name="Ops")
        team.memberships.create(user=self.user, role="owner")
        match = self._trashed("Mail", team=team)
        wrong_name = self._trashed("Docs", team=team)
        too_recent = self._trashed("Mail new", timedelta(days=22), team=team)
        filters = {"space": "team", "team": str(team.pk), "q": "Mail", "expiring": "1"}
        url = reverse("totp:trash_bulk")
        for action, other in (("restore", wrong_name), ("delete", too_recent)):
            payload = {**filters, "action": action, "selected": [match.pk, other.pk], "password": "password"}
            response = self.client.post(url, payload, HTTP_X_REQUESTED_WITH="fetch")
            self.assertEqual(response.status_code, 409)
            self.assertEqual(TOTPEntry.all_objects.filter(is_deleted=True).count(), 3)
        response = self.client.post(url, {
            **filters, "action": "delete", "selected": [match.pk], "password": "password",
        }, HTTP_X_REQUESTED_WITH="fetch")
        self.assertTrue(response.json()["ok"])
        self.assertURLEqual(response.json()["redirect"], reverse("totp:trash") + "?" + urlencode(filters))
        self.assertFalse(TOTPEntry.all_objects.filter(pk=match.pk).exists())

    def test_restore_review_is_scoped_and_never_partially_preselected(self):
        team = Team.objects.create(owner=self.user, name="Work")
        TeamMembership.objects.create(team=team, user=self.user, role="owner")
        first, second, shared = [
            TOTPEntry.all_objects.create(
                user=self.user, team=scope, name=name, is_deleted=True,
                deleted_at=timezone.now(), secret_encrypted=self.secret,
            ) for scope, name in ((None, "A"), (None, "B"), (team, "A"))
        ]
        session = self.client.session
        session.pop("reauth_at")
        session.save()
        review = {"space": "team", "team": str(team.pk)}
        for scope, ids in ((review, [shared.pk]), ({}, [first.pk, second.pk])):
            response = self.client.post(reverse("totp:trash_bulk"), {"action": "restore", "selected": ids, **scope})
            self.assertIn(reverse("accounts:reauth"), response.url)
        TOTPEntry.all_objects.filter(pk=second.pk).update(deleted_at=timezone.now() - timedelta(seconds=1))
        self.client.post(reverse("accounts:reauth"), {"password": "password"})
        url = reverse("totp:trash")
        self.assertEqual(self.client.get(url, {"space": "team"}).context["selected"], [])
        self.assertEqual(self.client.get(url, review).context["selected"], [shared.pk])
        page = self.client.get(url)
        self.assertEqual(page.context["selected"], [])
        self.assertContains(page, "请重新选择要恢复的密钥")
        self.assertFalse(TOTPEntry.objects.exists())

    def test_invalid_batch_does_not_apply_a_subset(self):
        entry = TOTPEntry.all_objects.create(
            user=self.user, name="Mail", secret_encrypted=self.secret, is_deleted=True, deleted_at=timezone.now()
        )
        for action in ("restore", "delete"):
            for invalid in ("invalid", "0", str(entry.pk), "01"):
                payload = {"action": action, "password": "password", "selected": [entry.pk, invalid]}
                self.assertEqual(self.client.post(reverse("totp:trash_bulk"), payload).status_code, 400)
                self.assertTrue(TOTPEntry.all_objects.get(pk=entry.pk).is_deleted)

    def test_bulk_restore_with_conflicts(self):
        ok_entry = TOTPEntry.all_objects.create(
            user=self.user,
            name="Alpha",
            secret_encrypted=self.secret,
            is_deleted=True,
            deleted_at=timezone.now(),
        )
        conflict_entry = TOTPEntry.all_objects.create(
            user=self.user,
            name="Beta",
            secret_encrypted=self.secret,
            is_deleted=True,
            deleted_at=timezone.now(),
        )
        # Active entry with same name as conflict_entry
        TOTPEntry.objects.create(
            user=self.user,
            name="Beta",
            secret_encrypted=self.secret,
        )

        response = self.client.post(
            reverse("totp:trash_bulk"),
            {
                "action": "restore",
                "selected": [str(ok_entry.pk), str(conflict_entry.pk)],
            },
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        ok_entry.refresh_from_db()
        conflict_entry.refresh_from_db()
        self.assertFalse(ok_entry.is_deleted)
        self.assertIsNone(ok_entry.deleted_at)
        self.assertTrue(conflict_entry.is_deleted)
        messages = list(response.context["messages"])
        self.assertTrue(any("已恢复 1 条" in str(msg) for msg in messages))
        self.assertTrue(any("名称冲突" in str(msg) for msg in messages))

    def test_bulk_permanent_delete(self):
        entry_a = TOTPEntry.all_objects.create(
            user=self.user,
            name="Alpha",
            secret_encrypted=self.secret,
            is_deleted=True,
            deleted_at=timezone.now(),
        )
        entry_b = TOTPEntry.all_objects.create(
            user=self.user,
            name="Beta",
            secret_encrypted=self.secret,
            is_deleted=True,
            deleted_at=timezone.now(),
        )

        response = self.client.post(
            reverse("totp:trash_bulk"),
            {
                "action": "delete", "password": "password",
                "selected": [str(entry_a.pk), str(entry_b.pk)],
            },
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertFalse(TOTPEntry.all_objects.filter(pk__in=[entry_a.pk, entry_b.pk]).exists())
        messages = list(response.context["messages"])
        self.assertTrue(any("已永久删除 2 条" in str(msg) for msg in messages))

    def test_stale_trash_confirmation_cannot_delete_newer_version_or_partial_batch(self):
        first, second = [
            TOTPEntry.all_objects.create(
                user=self.user, name=name, is_deleted=True, deleted_at=timezone.now(), secret_encrypted=self.secret
            ) for name in ("Mail", "Docs")
        ]
        page = self.client.get(reverse("totp:trash"))
        payload = {"action": "delete", "password": "password", "selected": [first.pk, second.pk]}
        for row in page.context["entries"]:
            payload[f"version_{row.pk}"] = row.trash_version
            self.assertContains(page, f'name="version_{row.pk}" value="{row.trash_version}"')

        self.client.post(reverse("totp:restore", args=[first.pk]))
        self.client.post(reverse("totp:delete", args=[first.pk]), {"password": "password"})
        result = self.client.post(reverse("totp:trash_bulk"), payload, HTTP_X_REQUESTED_WITH="fetch")
        self.assertEqual(result.status_code, 409)
        self.assertFalse(result.json()["ok"])
        self.assertEqual(result.json()["redirect"], reverse("totp:trash"))
        self.assertEqual(TOTPEntry.all_objects.filter(is_deleted=True).count(), 2)

    def test_expired_entries_cannot_be_restored_from_old_pages(self):
        entry = TOTPEntry.all_objects.create(
            user=self.user, name="Old", secret_encrypted=self.secret,
            is_deleted=True, deleted_at=timezone.now() - timedelta(days=31),
        )
        self.client.post(reverse("totp:trash_bulk"), {"action": "restore", "selected": [entry.pk]})
        self.client.post(reverse("totp:restore", args=[entry.pk]))
        self.assertFalse(TOTPEntry.objects.exists())

    def test_trash_scopes_do_not_mix_in_view_or_bulk_delete(self):
        team = Team.objects.create(owner=self.user, name="Work")
        TeamMembership.objects.create(team=team, user=self.user, role="owner")
        personal, shared = [
            TOTPEntry.all_objects.create(user=self.user, team=scope, name=name, is_deleted=True,
                                         deleted_at=timezone.now(), secret_encrypted=self.secret)
            for scope, name in ((None, "Private"), (team, "Company"))
        ]
        url = reverse("totp:trash")
        self.assertNotContains(self.client.get(url), shared.name)
        result = self.client.get(url, {"space": "team", "team": team.pk})
        self.assertContains(result, shared.name)
        self.assertNotContains(result, personal.name)
        self.client.post(reverse("totp:trash_bulk"), {
            "selected": [personal.pk, shared.pk], "space": "team", "team": team.pk,
            "password": "password", "action": "delete",
        })
        self.assertEqual(TOTPEntry.all_objects.filter(is_deleted=True).count(), 2)

    def test_trash_sync_and_post_recheck_manager_access(self):
        owner = get_user_model().objects.create_user(username="owner")
        team = Team.objects.create(owner=owner, name="Team")
        member = TeamMembership.objects.create(team=team, user=self.user, role="admin")
        entry = TOTPEntry.all_objects.create(
            user=self.user, team=team, name="Team mail", secret_encrypted=self.secret,
            is_deleted=True, deleted_at=timezone.now(),
        )
        url = reverse("totp:trash") + "?space=team"
        page = self.client.get(url)
        self.assertContains(page, entry.name)
        headers = {"HTTP_X_REQUESTED_WITH": "trash-sync", "HTTP_X_TRASH_REVISION": page.context["revision"]}
        self.assertNotIn("X-Trash-Versions", self.client.get(url, **headers))
        member.role = "member"
        member.save()
        sync = self.client.get(url, **headers)
        self.assertEqual(sync.status_code, 204)
        self.assertNotEqual(sync["X-Trash-Revision"], page.context["revision"])
        self.assertNotEqual(sync["X-Trash-Access"], page.context["trash_access"])
        self.assertEqual(sync["X-Trash-Versions"], "")
        self.assertNotContains(self.client.get(url), entry.name)
        for action in ("restore", "delete"):
            self.client.post(reverse("totp:trash_bulk"), {"action": action, "selected": [entry.pk], "password": "password", "space": "team"})
            self.assertTrue(TOTPEntry.all_objects.get(pk=entry.pk).is_deleted)

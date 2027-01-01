from unittest import skipUnless

from django.contrib.auth import get_user_model
from django.contrib.auth.forms import PasswordResetForm
from django.db import connection
from django.test import Client, TestCase
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from accounts.backends import email_matches, find_login_user
from accounts.devices import _activity
from accounts.forms import RecoveryForm
from accounts.models import AuthAudit, WorkspacePrivacy

User = get_user_model()


class AccountQueryTests(TestCase):
    def test_password_reset_uses_index_and_keeps_django_recipient_rules(self):
        User.objects.create_user("reset-demo", email="Work_1@example.org", password="Account-123!")
        User.objects.create_user("other", email="WorkX1@example.org", password="Account-123!")
        User.objects.create_user("disabled", email="disabled@example.org", password="Account-123!", is_active=False)
        User.objects.create_user("no-password", email="unusable@example.org")
        for email in ("WORK_1@EXAMPLE.ORG", "disabled@example.org", "unusable@example.org", "absent@example.org"):
            with self.subTest(email=email):
                expected = list(PasswordResetForm().get_users(email))
                with CaptureQueriesContext(connection) as queries:
                    self.assertEqual(list(RecoveryForm().get_users(email)), expected)
                self.assertEqual(len(queries), 1)
                if connection.vendor == "sqlite":
                    with connection.cursor() as cursor:
                        cursor.execute("EXPLAIN QUERY PLAN " + queries[0]["sql"])
                        self.assertIn("accounts_user_email_ci_uniq", str(cursor.fetchall()))

    @skipUnless(connection.vendor == "sqlite", "检查项目 SQLite 部分索引的查询计划")
    def test_email_lookup_uses_existing_partial_index(self):
        for address in ("Mail_1@Example.org", "missing"):
            with self.subTest(address=address):
                plan = User.objects.filter(email_matches(address)).explain()
                self.assertIn("accounts_user_email_ci_uniq", plan)

    def test_email_lookup_preserves_iexact_semantics_and_username_priority(self):
        addresses = (
            "Mail_1@example.org", "Mail%1@example.org", "MailA1@example.org",
            "MÄil@example.org", "Mäil@example.org", "测试@example.org", "", "",
        )
        User.objects.bulk_create([
            User(username=f"sample{i}", email=address) for i, address in enumerate(addresses)
        ])
        for address in (*addresses, "mail%1@EXAMPLE.org", "MäIL@example.ORG", "missing", "bad\x00value"):
            with self.subTest(address=address):
                self.assertSetEqual(
                    set(User.objects.filter(email_matches(address))),
                    set(User.objects.filter(email__iexact=address)),
                )
        preferred = User.objects.create_user(username=addresses[0])
        self.assertEqual(find_login_user(addresses[0]), preferred)

    def test_polling_reads_current_session_and_policy_without_writes(self):
        user = User.objects.create_user("polling")
        self.client.force_login(user)
        _activity.clear()
        WorkspacePrivacy.objects.create(user=user, idle_minutes=5, mask_codes=True)
        with CaptureQueriesContext(connection) as queries:
            refresh = self.client.get(
                reverse("totp:api_tokens"), {"space": "personal", "ids": "1"}, HTTP_X_REQUESTED_WITH="fetch",
            )
            probe = self.client.post(reverse("accounts:touch"), {"viewer": user.pk, "check": "1"})
        self.assertEqual(refresh.status_code, 200)
        self.assertEqual(probe.status_code, 204)
        self.assertEqual(probe.headers["X-Mask-Codes"], "1")
        self.assertEqual(probe.headers["X-Idle-Timeout"], "300")
        self.assertTrue(all(q["sql"].startswith("SELECT") for q in queries))
        self.assertLessEqual(len(queries), 5)

    def test_device_history_omits_metadata_and_limits_rows(self):
        user = User.objects.create_user("devices")
        self.client.force_login(user)
        for _ in range(3):
            Client().force_login(user)
        AuthAudit.objects.bulk_create([
            AuthAudit(action="login", user=user, method="password", status="success", metadata={"n": n})
            for n in range(30)
        ])
        with CaptureQueriesContext(connection) as queries:
            response = self.client.get(reverse("accounts:devices"))
        self.assertEqual(len(response.context["devices"]), 4)
        self.assertTrue(response.context["devices"][0].current)
        self.assertEqual(len(response.context["history"]), 20)
        audit_queries = [q["sql"] for q in queries if AuthAudit._meta.db_table in q["sql"]]
        self.assertEqual(len(audit_queries), 1)
        self.assertNotIn("metadata", audit_queries[0])
        self.assertNotIn("identifier", audit_queries[0])

import sqlite3
from contextlib import closing
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import make_password
from django.core.cache import cache
from django.db import IntegrityError, connection
from django.test import TestCase, TransactionTestCase
from django.urls import reverse

from accounts.tests.captcha_helpers import VerifiedClient


class UserEmailUniquenessConstraintTests(TransactionTestCase):
    reset_sequences = True

    def test_db_rejects_case_insensitive_duplicate_email(self):
        user_model = get_user_model()
        user_model.objects.create_user(
            username="alpha",
            password="StrongPass123!",
            email="Dup@example.com",
        )

        with self.assertRaises(IntegrityError):
            user_model.objects.create_user(
                username="beta",
                password="StrongPass123!",
                email="dup@example.com",
            )


class SignupEmailUniquenessTests(TestCase):
    client_class = VerifiedClient

    def test_signup_rejects_case_insensitive_duplicate_email(self):
        user_model = get_user_model()
        user_model.objects.create_user(
            username="existing",
            password="StrongPass123!",
            email="taken@example.com",
        )

        response = self.client.post(
            reverse("accounts:signup"),
            {
                "username": "newuser",
                "email": "Taken@Example.com",
                "password": "EvenStronger456!",
            },
        )

        self.assertEqual(response.status_code, 400)
        messages = list(response.context["messages"])
        self.assertEqual(len(messages), 1)
        self.assertIn("用户名或邮箱不可用", str(messages[0]))
        self.assertNotContains(response, "邮箱已存在", status_code=400)
        self.assertFalse(get_user_model().objects.filter(username="newuser").exists())


class SignupWriteTests(TransactionTestCase):
    client_class = VerifiedClient

    def setUp(self):
        if connection.vendor != "sqlite" or connection.is_in_memory_db():
            self.skipTest("需要独立的 SQLite 文件连接验证并发写入")
        cache.clear()
        self.addCleanup(cache.clear)
        self.other = get_user_model().objects.create_user(username="another")
        self.data = {
            "username": "newuser",
            "email": "new@example.com",
            "password": "EvenStronger456!",
        }

    def signup_while_other_user_binds_email(self, email):
        def hash_while_writing(password):
            with closing(sqlite3.connect(connection.settings_dict["NAME"], timeout=0.25)) as db, db:
                db.execute("UPDATE auth_user SET email=? WHERE id=?", (email, self.other.pk))
            return make_password(password)

        with patch("django.contrib.auth.models.make_password", side_effect=hash_while_writing):
            response = self.client.post(reverse("accounts:signup"), self.data)
        self.other.refresh_from_db()
        self.assertEqual(self.other.email, email)
        return response

    def test_password_hashing_does_not_block_other_sqlite_writers(self):
        response = self.signup_while_other_user_binds_email("other@example.com")
        self.assertEqual(response.status_code, 302)
        user = get_user_model().objects.get(username=self.data["username"])
        self.assertTrue(user.check_password(self.data["password"]))
        self.assertEqual(self.client.session["_auth_user_id"], str(user.pk))

    def test_email_taken_after_validation_returns_conflict_and_no_partial_user(self):
        response = self.signup_while_other_user_binds_email("New@example.com")
        self.assertContains(response, "用户名或邮箱不可用", status_code=400)
        self.assertEqual(get_user_model().objects.count(), 1)
        self.assertNotIn("_auth_user_id", self.client.session)

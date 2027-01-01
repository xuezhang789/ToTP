"""仅供隔离测试服务器使用，测试进程记录本次出题值，浏览器不接收答案。"""
import json
from unittest.mock import patch
from urllib.parse import urlsplit

from django.test import Client
from django.urls import reverse

from accounts.captcha import _puzzle


class PuzzleFixture:
    def __call__(self):
        self.position, images = _puzzle()
        return self.position, images


class VerifiedClient(Client):
    """让既有业务测试在提交前走一遍真实的出题、校验和消费流程。"""

    def post(self, path, data=None, **kwargs):
        scene = next((name for name in ("login", "signup", "password_reset", "google_onetap", "recovery_login")
                      if urlsplit(path).path == reverse("accounts:" + name)), None)
        if scene:
            if scene == "google_onetap":
                scene = "google"
            url = reverse("accounts:captcha")
            fixture = PuzzleFixture()
            with patch("accounts.captcha._puzzle", fixture):
                puzzle = super().post(url, {"action": "issue", "scene": scene}).json()
            proof = super().post(url, {
                "action": "verify", "scene": scene,
                "challenge": puzzle["challenge"], "position": fixture.position,
            }).json()
            fields = json.loads(data) if isinstance(data, str) else data
            data = {**fields, "captcha_ticket": proof["ticket"]}
        return super().post(path, data, **kwargs)

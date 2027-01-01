import logging

from django.apps import AppConfig

from project.utils import redact_request_url


class AccountsConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "accounts"

    def ready(self):
        from . import devices  # noqa: F401  注册登录设备信号

        for name in ("django.server", "django.request", "django.security.csrf"):
            logging.getLogger(name).addFilter(redact_request_url)

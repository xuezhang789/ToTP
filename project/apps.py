from django.contrib.admin.apps import AdminConfig
from django.core import checks

from .checks import check_deployment


class ProtectedAdminConfig(AdminConfig):
    default_site = "project.admin.ProtectedAdminSite"

    def ready(self):
        super().ready()
        checks.register(check_deployment, checks.Tags.security, deploy=True)

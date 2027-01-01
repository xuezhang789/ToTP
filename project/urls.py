from django.conf import settings
from django.contrib import admin
from django.urls import include, path
from django.views.generic import RedirectView

from totp import views as totp_views

from . import seo

# 全站路由入口。首页由 dashboard 根据登录状态展示欢迎页或个人工作台。
# 业务模块的具体路径分别在 totp/urls.py 和 accounts/urls.py 中维护。
urlpatterns = [
    path("robots.txt", seo.robots, name="robots"),
    path("sitemap.xml", seo.sitemap, name="sitemap"),
    path("favicon.svg", seo.favicon, name="favicon"),
    path("favicon.ico", RedirectView.as_view(pattern_name="favicon", permanent=True)),
    path("", totp_views.dashboard, name="dashboard"),
    path("totp/", include(("totp.urls", "totp"), namespace="totp")),
    path("auth/", include("accounts.urls")),
]

if settings.ADMIN_PATH:
    urlpatterns.append(path(f"{settings.ADMIN_PATH}/", admin.site.urls))

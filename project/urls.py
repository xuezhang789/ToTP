from django.conf import settings
from django.contrib import admin
from django.core.exceptions import ImproperlyConfigured
from django.urls import include, path
from django.views.generic import RedirectView

from accounts import urls as account_urls
from totp import urls as totp_urls
from totp import views as totp_views

from . import help_center, pwa, seo

# 全站路由入口。首页由 dashboard 根据登录状态展示欢迎页或个人工作台。
# 业务模块的具体路径分别在 totp/urls.py 和 accounts/urls.py 中维护。
urlpatterns = [
    path(pwa.WORKER_PATH.lstrip("/"), pwa.worker, name="pwa_worker"),
    path("robots.txt", seo.robots, name="robots"),
    path("sitemap.xml", seo.sitemap, name="sitemap"),
    path("favicon.svg", seo.favicon, name="favicon"),
    path("favicon.ico", RedirectView.as_view(pattern_name="favicon", permanent=True)),
    path("", totp_views.dashboard, name="dashboard"),
    path("help/", help_center.index, name="help"),
    path("", include(account_urls)),
    path("", include(totp_urls)),
]

if settings.ADMIN_PATH:
    # 后台使用独立的第一段，避免与前台页面或接口互相遮挡。
    prefixes = {
        str(route.pattern).partition("/")[0]
        for route in (*urlpatterns, *account_urls.urlpatterns, *totp_urls.urlpatterns)
    }
    if settings.ADMIN_PATH.lower() in prefixes:
        raise ImproperlyConfigured("DJANGO_ADMIN_PATH 不能与前台页面或接口的路径重名")
    urlpatterns.append(path(f"{settings.ADMIN_PATH}/", admin.site.urls))

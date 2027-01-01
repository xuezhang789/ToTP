"""管理后台的短路径。保留 Django 注册的视图、权限包装与路由名。"""

from django.core.exceptions import ImproperlyConfigured
from django.urls import URLResolver, path, re_path

# 前缀由 DJANGO_ADMIN_PATH 设置。原始路由名继续供后台模板、外键控件与审计链接使用。
ROUTES = {
    "password_change": "password/",
    "password_change_done": "password-ok/",
    "autocomplete": "find/",
    "view_on_site": "view-<int:content_type_id>-<str:object_id>/",
    "auth_user_password_change": "pwd-<str:id>/",
}
MODELS = {
    "auth_user": "user",
    "auth_group": "role",
    "totp_group": "group",
    "totp_team": "team",
    "totp_teammembership": "member",
    "totp_teaminvitation": "invite",
    "totp_totpentry": "entry",
    "totp_totpentryaudit": "audit",
}


# 关联对象弹窗先反向解析 __fk__，选定对象后才替换为主键。
for model, slug in MODELS.items():
    ROUTES.update({
        f"{model}_changelist": f"{slug}/",
        f"{model}_add": f"new-{slug}/",
        f"{model}_change": f"{slug}-<str:object_id>/",
        f"{model}_history": f"log-{slug}-<str:object_id>/",
        f"{model}_delete": f"del-{slug}-<str:object_id>/",
    })


def compact_admin_urls(patterns):
    urls = []
    for original in patterns:
        if isinstance(original, URLResolver):
            # 展开模型目录，省略 Django 为 1.9 以前的修改页提供的无名重定向。
            for child in original.url_patterns:
                if not child.name:
                    continue
                if child.name not in ROUTES:
                    raise ImproperlyConfigured(f"请为管理后台路由 {child.name} 配置短路径")
                urls.append(path(ROUTES[child.name], child.callback, child.default_args, name=child.name))
        elif original.name in ROUTES:
            urls.append(path(ROUTES[original.name], original.callback, original.default_args, name=original.name))
        elif not original.name and "url" in original.pattern.regex.groupindex:
            # 保留 Django 对后台短地址的兜底检查，已移除的多级地址直接返回 404。
            urls.append(re_path(r"^(?P<url>[^/]+/?)$", original.callback))
        else:
            # 首页、登录、退出与应用索引仍由 Django 提供。
            urls.append(original)
    return urls

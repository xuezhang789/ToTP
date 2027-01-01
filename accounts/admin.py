"""使用后台具名路由定位用户密码表单，避免依赖 Django 默认的相对目录。"""

from django.contrib import admin
from django.contrib.admin.options import IS_POPUP_VAR, TO_FIELD_VAR
from django.contrib.auth.admin import UserAdmin
from django.contrib.auth.forms import ReadOnlyPasswordHashWidget
from django.contrib.auth.models import User
from django.urls import reverse


class PasswordSummary(ReadOnlyPasswordHashWidget):
    def __init__(self, password_url):
        super().__init__()
        self.password_url = password_url

    def get_context(self, name, value, attrs):
        context = super().get_context(name, value, attrs)
        context["password_url"] = self.password_url
        return context


def _navigation_query(request):
    # 改密往返仅保留后台的列表筛选与关联对象弹窗信息。
    keys = ("_changelist_filters", IS_POPUP_VAR, TO_FIELD_VAR)
    return {key: request.GET[key] for key in keys if key in request.GET}


admin.site.unregister(User)


@admin.register(User)
class AccountAdmin(UserAdmin):
    def render_change_form(self, request, context, add=False, change=False, form_url="", obj=None):
        field = context["adminform"].form.fields.get("password")
        if obj and field:
            field.widget = PasswordSummary(reverse(
                "admin:auth_user_password_change", args=[obj.pk], query=_navigation_query(request),
            ))
        return super().render_change_form(request, context, add, change, form_url, obj)

    def user_change_password(self, request, id, form_url=""):
        response = super().user_change_password(request, id, form_url)
        if response.status_code == 302 and response.url == reverse("admin:auth_user_change", args=[id]):
            response["Location"] = reverse("admin:auth_user_change", args=[id], query=_navigation_query(request))
        return response

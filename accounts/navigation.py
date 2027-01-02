"""登录、注册、恢复和复验共用的页面返回规则。"""
from urllib.parse import parse_qsl, unquote, urlsplit

from django.conf import settings
from django.urls import Resolver404, resolve, reverse
from django.utils.http import url_has_allowed_host_and_scheme

# 只保留可以直接访问的页面，以及需要复验后继续的下载。分享和重置链接不参与回跳。
RETURN_PAGES = {
    "dashboard", "help", "accounts:profile", "accounts:devices", "accounts:reauth",
    "accounts:passkeys", "accounts:recovery",
    "totp:list", "totp:teams", "totp:team_home", "totp:team_audit", "totp:team_audit_export",
    "totp:team_policy", "totp:member_access", "totp:team_groups", "totp:team_requests",
    "totp:team_assets", "totp:team_asset_create", "totp:team_asset_detail",
    "totp:team_asset_edit", "totp:team_asset_entry_edit",
    "totp:one_time_audit", "totp:one_time_team_audit", "totp:one_time_audit_export",
    "totp:one_time_team_audit_export", "totp:trash", "totp:backup_center",
    "totp:export", "totp:export_download", "totp:export_offline", "totp:external_totp_tool",
}

# 会话到期时，login_required 会把提交地址或局部刷新地址作为 next。
# 重新登录只返回操作所属页面，丢弃操作参数，避免用 GET 重放表单。
ACTION_PAGES = {
    "accounts:privacy": "accounts:profile",
    "accounts:device_revoke": "accounts:devices",
    "accounts:device_notices": "accounts:devices",
    "totp:trash_bulk": "totp:trash",
    "totp:restore": "totp:trash",
    "totp:one_time_batch_invalidate": "totp:one_time_audit",
    "totp:export_encrypted": "totp:backup_center",
    "totp:team_create": "totp:teams",
    "totp:team_invitation_accept": "totp:teams",
    "totp:team_invitation_decline": "totp:teams",
    "totp:team_invitation_cancel": "totp:teams",
}


def next_url(request, fallback="/"):
    target = (request.GET.get("next") or request.POST.get("next") or "").strip()
    if not target or not url_has_allowed_host_and_scheme(
        target, allowed_hosts={request.get_host()}, require_https=request.is_secure(),
    ):
        return fallback
    parts = urlsplit(target)
    if not parts.path.startswith("/") or any(
        key.lower() in {"secret", "otp", "token", "password", "credential"}
        for key, _ in parse_qsl(parts.query)
    ):
        return fallback
    path = unquote(parts.path)
    if not path.endswith("/"):
        path += "/"
        target = parts._replace(path=parts.path + "/").geturl()
    try:
        match = resolve(path)
    except Resolver404:
        return fallback

    name = match.view_name
    if name == "totp:external_totp_tool" and not settings.EXTERNAL_TOOL_ENABLED:
        return fallback
    if name in RETURN_PAGES:
        return target
    if name in ACTION_PAGES:
        return reverse(ACTION_PAGES[name])
    if match.namespace != "totp" or name in {"totp:one_time_view", "totp:external_totp"}:
        return fallback

    team = match.kwargs.get("team_id")
    if team is None:
        return reverse("totp:list")
    if name in {"totp:one_time_team_batch_invalidate", "totp:one_time_team_batch_remind"}:
        return reverse("totp:one_time_team_audit", args=[team])
    if name in {"totp:team_asset_assign_entries", "totp:team_asset_remove_entries"}:
        return reverse("totp:team_asset_detail", args=[team, match.kwargs["asset_id"]])
    if name in {"totp:team_asset_delete", "totp:team_asset_options"}:
        return reverse("totp:team_assets", args=[team])
    return reverse("totp:team_home", args=[team])

from django.urls import path

from . import api, backup_center, bulk, preferences, saved_views, team_policy, views
from .access_requests import team_requests
from .group_access import team_groups
from .member_access import member_access

app_name = "totp"
urlpatterns = [
    path("backups/", backup_center.center, name="backup_center"),
    path("views/", saved_views.manage, name="saved_views"),
    path("prefs/sort/", preferences.sort_preference, name="sort_preference"),
    path("prefs/<int:pk>/", preferences.preference, name="preference"),
    path("codes/", views.list_view, name="list"),
    # 团队与成员。
    path("teams/", views.teams_overview, name="teams"),
    path("teams/new/", views.team_create, name="team_create"),
    path("teams/<int:team_id>-policy/", team_policy.manage, name="team_policy"),
    path("teams/<int:team_id>-owner/", views.team_ownership, name="team_ownership"),
    path("teams/share/", views.team_share, name="team_share"),
    path("teams/<int:team_id>-rename/", views.team_rename, name="team_rename"),
    path("teams/<int:team_id>/", views.team_home, name="team_home"),
    path("audit/<int:team_id>/", views.team_audit, name="team_audit"),
    path("teams/<int:team_id>-panel/", views.team_actions_panel, name="team_actions_panel"),
    # 资产地址依次保留团队、资产和可选的账号编号。
    path("assets/<int:team_id>/", views.team_assets, name="team_assets"),
    path("assets/<int:team_id>-options/", views.team_asset_options, name="team_asset_options"),
    path("assets/<int:team_id>-new/", views.team_asset_create, name="team_asset_create"),
    path("assets/<int:team_id>-<int:asset_id>/", views.team_asset_detail, name="team_asset_detail"),
    path("assets/<int:team_id>-<int:asset_id>-edit/", views.team_asset_edit, name="team_asset_edit"),
    path(
        "assets/<int:team_id>-<int:asset_id>-<int:entry_id>-edit/",
        views.team_asset_entry_edit,
        name="team_asset_entry_edit",
    ),
    path(
        "assets/<int:team_id>-<int:asset_id>-delete/",
        views.team_asset_delete,
        name="team_asset_delete",
    ),
    path(
        "assets/<int:team_id>-<int:asset_id>-add/",
        views.team_asset_assign_entries,
        name="team_asset_assign_entries",
    ),
    path(
        "assets/<int:team_id>-<int:asset_id>-remove/",
        views.team_asset_remove_entries,
        name="team_asset_remove_entries",
    ),
    path("audit/<int:team_id>-export/", views.team_audit_export, name="team_audit_export"),
    path(
        "teams/<int:team_id>-revoke/",
        views.team_revoke_all_share_links,
        name="team_revoke_all_share_links",
    ),
    # 成员与邀请。
    path("members/<int:team_id>-requests/", team_requests, name="team_requests"),
    path("members/<int:team_id>-groups/", team_groups, name="team_groups"),
    path("members/<int:team_id>-<int:member_id>/", member_access, name="member_access"),
    path("members/<int:team_id>-add/", views.team_add_member, name="team_add_member"),
    path(
        "members/<int:team_id>-<int:member_id>-role/",
        views.team_update_member_role,
        name="team_member_role",
    ),
    path(
        "members/<int:team_id>-<int:member_id>-remove/",
        views.team_remove_member,
        name="team_remove_member",
    ),
    path(
        "invites/<int:invitation_id>-accept/",
        views.team_invitation_accept,
        name="team_invitation_accept",
    ),
    path(
        "invites/<int:invitation_id>-decline/",
        views.team_invitation_decline,
        name="team_invitation_decline",
    ),
    path(
        "invites/<int:invitation_id>-cancel/",
        views.team_invitation_cancel,
        name="team_invitation_cancel",
    ),
    # 个人分组、验证码和回收站。
    path("codes/bulk/", bulk.manage, name="bulk"),
    path("codes/add/", views.add_entry, name="add"),
    path("groups/add/", views.add_group, name="add_group"),
    path("groups/<int:pk>-rename/", views.rename_group, name="rename_group"),
    path("groups/<int:pk>-delete/", views.delete_group, name="delete_group"),
    path("codes/<int:pk>-rename/", views.rename_entry, name="rename_entry"),
    path("codes/<int:pk>-group/", views.update_entry_group, name="update_group"),
    path("codes/<int:pk>-asset/", views.update_entry_asset, name="update_asset"),
    path("codes/<int:pk>-delete/", views.delete_entry, name="delete"),
    path("trash/", views.trash_view, name="trash"),
    path("trash/bulk/", views.trash_bulk_action, name="trash_bulk"),
    path("trash/<int:pk>-restore/", views.restore_entry, name="restore"),
    # 导入与导出。
    path("import/preview/", views.batch_import_preview, name="batch_import_preview"),
    path("import/apply/", views.batch_import_apply, name="batch_import_apply"),
    path("export/", views.export_entries, name="export"),
    path("export/download/", views.export_download, name="export_download"),
    path("export/encrypted/", views.export_encrypted_package, name="export_encrypted"),
    path("export/offline/", views.export_offline_package, name="export_offline"),
    # 分享链接和管理记录。
    path("links/", views.one_time_link_audit, name="one_time_audit"),
    path("links/export/", views.one_time_link_audit_export, name="one_time_audit_export"),
    path("links/<int:team_id>/", views.one_time_link_team_audit, name="one_time_team_audit"),
    path(
        "links/<int:team_id>-export/",
        views.one_time_link_team_audit_export,
        name="one_time_team_audit_export",
    ),
    path("links/revoke/", views.batch_invalidate_one_time_links, name="one_time_batch_invalidate"),
    path(
        "links/<int:team_id>-revoke/",
        views.batch_invalidate_one_time_links_team,
        name="one_time_team_batch_invalidate",
    ),
    path(
        "links/<int:team_id>-remind/",
        views.batch_remind_one_time_links_team,
        name="one_time_team_batch_remind",
    ),
    path("links/<int:pk>-new/", views.create_one_time_link, name="one_time_create"),
    path("links/<int:pk>-stop/", views.invalidate_one_time_link, name="one_time_invalidate"),
    path("s/<str:token>/", views.one_time_view, name="one_time_view"),
    # 临时工具及刷新接口。
    path("otp/", views.external_totp_tool, name="external_totp_tool"),
    path("api/generate/", views.external_totp, name="external_totp"),
    path("api/tokens/", api.api_tokens, name="api_tokens"),
    # 在补尾斜杠前处理允许的生成参数，避免重定向时带上密钥。
    path("otp", views.external_totp_tool, {"normalize": True}),
]

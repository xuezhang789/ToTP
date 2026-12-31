from django.urls import path

from . import api, views

app_name = "totp"
# TOTP 功能相关路由
urlpatterns = [
    path("list/", views.list_view, name="list"),
    path("teams/", views.teams_overview, name="teams"),
    path("teams/create/", views.team_create, name="team_create"),
    path("teams/<int:team_id>/rename/", views.team_rename, name="team_rename"),
    path("teams/<int:team_id>/", views.team_home, name="team_home"),
    path("teams/<int:team_id>/audit/", views.team_audit, name="team_audit"),
    path(
        "teams/<int:team_id>/tab/<slug:tab>/",
        views.team_tab_fragment,
        name="team_tab_fragment",
    ),
    path(
        "teams/<int:team_id>/panel/",
        views.team_actions_panel,
        name="team_actions_panel",
    ),
    path("teams/<int:team_id>/assets/", views.team_assets, name="team_assets"),
    path(
        "teams/<int:team_id>/assets/options/",
        views.team_asset_options,
        name="team_asset_options",
    ),
    path("teams/<int:team_id>/assets/create/", views.team_asset_create, name="team_asset_create"),
    path("teams/<int:team_id>/assets/<int:asset_id>/", views.team_asset_detail, name="team_asset_detail"),
    path("teams/<int:team_id>/assets/<int:asset_id>/edit/", views.team_asset_edit, name="team_asset_edit"),
    path("teams/<int:team_id>/assets/<int:asset_id>/delete/", views.team_asset_delete, name="team_asset_delete"),
    path(
        "teams/<int:team_id>/assets/<int:asset_id>/entries/assign/",
        views.team_asset_assign_entries,
        name="team_asset_assign_entries",
    ),
    path(
        "teams/<int:team_id>/assets/<int:asset_id>/entries/remove/",
        views.team_asset_remove_entries,
        name="team_asset_remove_entries",
    ),
    path(
        "teams/<int:team_id>/audit/export/",
        views.team_audit_export,
        name="team_audit_export",
    ),
    path(
        "teams/<int:team_id>/share/revoke-all/",
        views.team_revoke_all_share_links,
        name="team_revoke_all_share_links",
    ),
    path(
        "teams/<int:team_id>/members/add/",
        views.team_add_member,
        name="team_add_member",
    ),
    path(
        "teams/<int:team_id>/members/<int:member_id>/role/",
        views.team_update_member_role,
        name="team_member_role",
    ),
    path(
        "teams/<int:team_id>/members/<int:member_id>/remove/",
        views.team_remove_member,
        name="team_remove_member",
    ),
    path(
        "teams/invitations/<int:invitation_id>/accept/",
        views.team_invitation_accept,
        name="team_invitation_accept",
    ),
    path(
        "teams/invitations/<int:invitation_id>/decline/",
        views.team_invitation_decline,
        name="team_invitation_decline",
    ),
    path(
        "teams/invitations/<int:invitation_id>/cancel/",
        views.team_invitation_cancel,
        name="team_invitation_cancel",
    ),
    path("add/", views.add_entry, name="add"),
    path("group/add/", views.add_group, name="add_group"),
    path("group/<int:pk>/rename/", views.rename_group, name="rename_group"),
    path("group/<int:pk>/delete/", views.delete_group, name="delete_group"),
    path("rename/<int:pk>/", views.rename_entry, name="rename_entry"),
    path("update-group/<int:pk>/", views.update_entry_group, name="update_group"),
    path("update-asset/<int:pk>/", views.update_entry_asset, name="update_asset"),
    path("delete/<int:pk>/", views.delete_entry, name="delete"),
    path("trash/", views.trash_view, name="trash"),
    path("trash/bulk/", views.trash_bulk_action, name="trash_bulk"),
    path("restore/<int:pk>/", views.restore_entry, name="restore"),
    path("import/preview/", views.batch_import_preview, name="batch_import_preview"),
    path("import/apply/", views.batch_import_apply, name="batch_import_apply"),
    path("export/", views.export_entries, name="export"),
    path("export/download/", views.export_download, name="export_download"),
    path("export/encrypted/", views.export_encrypted_package, name="export_encrypted"),
    path("export/offline/", views.export_offline_package, name="export_offline"),
    path(
        "share/one-time/audit/",
        views.one_time_link_audit,
        name="one_time_audit",
    ),
    path(
        "share/one-time/audit/export/",
        views.one_time_link_audit_export,
        name="one_time_audit_export",
    ),
    path(
        "share/one-time/audit/team/<int:team_id>/",
        views.one_time_link_team_audit,
        name="one_time_team_audit",
    ),
    path(
        "share/one-time/audit/team/<int:team_id>/export/",
        views.one_time_link_team_audit_export,
        name="one_time_team_audit_export",
    ),
    path(
        "share/one-time/batch-invalidate/",
        views.batch_invalidate_one_time_links,
        name="one_time_batch_invalidate",
    ),
    path(
        "share/one-time/team/<int:team_id>/batch-invalidate/",
        views.batch_invalidate_one_time_links_team,
        name="one_time_team_batch_invalidate",
    ),
    path(
        "share/one-time/team/<int:team_id>/batch-remind/",
        views.batch_remind_one_time_links_team,
        name="one_time_team_batch_remind",
    ),
    path(
        "share/one-time/<int:pk>/create/",
        views.create_one_time_link,
        name="one_time_create",
    ),
    path(
        "share/one-time/<int:pk>/invalidate/",
        views.invalidate_one_time_link,
        name="one_time_invalidate",
    ),
    path("link/<str:token>/", views.one_time_view, name="one_time_view"),
    # 免登录工具由 TOTP_EXTERNAL_TOOL_ENABLED 控制，生成接口按 IP 限流。
    path("generator/", views.external_totp_tool, name="external_totp_tool"),
    path("api/generate/", views.external_totp, name="external_totp"),
    # 旧地址和缺少尾斜杠的请求也先清理参数，避免自动补斜杠时回显敏感查询串。
    path("generator", views.external_totp_tool, {"legacy": True}),
    path("external/tool", views.external_totp_tool, {"legacy": True}),
    path("external/tool/", views.external_totp_tool, {"legacy": True}),
    path("external/otp/", views.external_totp),
    # 登录后的验证码刷新接口。列表页通过 ids 参数仅请求当前页的条目。
    path("api/tokens/", api.api_tokens, name="api_tokens"),
]

from django.urls import path

from . import api, backup_center, preferences, views

app_name = "totp"
# 以下路径统一挂在 /totp/ 下。列表页通过 space 参数切换个人和团队空间。
urlpatterns = [
    path("backups/", backup_center.center, name="backup_center"),
    path("preferences/sort/", preferences.sort_preference, name="sort_preference"),
    path("preferences/<int:pk>/", preferences.preference, name="preference"),
    path("list/", views.list_view, name="list"),
    # 团队管理、审计及按需加载的页面片段。
    path("teams/", views.teams_overview, name="teams"),
    path("teams/create/", views.team_create, name="team_create"),
    path("teams/<int:team_id>/ownership/", views.team_ownership, name="team_ownership"),
    path("share/team/", views.team_share, name="team_share"),
    path("teams/<int:team_id>/rename/", views.team_rename, name="team_rename"),
    path("teams/<int:team_id>/", views.team_home, name="team_home"),
    path("teams/<int:team_id>/audit/", views.team_audit, name="team_audit"),
    path(
        "teams/<int:team_id>/panel/",
        views.team_actions_panel,
        name="team_actions_panel",
    ),
    # 团队资产及其关联的密钥。team_id 确定团队，asset_id 确定团队内的资产。
    path("teams/<int:team_id>/assets/", views.team_assets, name="team_assets"),
    path(
        "teams/<int:team_id>/assets/options/",
        views.team_asset_options,
        name="team_asset_options",
    ),
    path("teams/<int:team_id>/assets/create/", views.team_asset_create, name="team_asset_create"),
    path("teams/<int:team_id>/assets/<int:asset_id>/", views.team_asset_detail, name="team_asset_detail"),
    path("teams/<int:team_id>/assets/<int:asset_id>/edit/", views.team_asset_edit, name="team_asset_edit"),
    path(
        "teams/<int:team_id>/assets/<int:asset_id>/entries/<int:entry_id>/edit/",
        views.team_asset_entry_edit,
        name="team_asset_entry_edit",
    ),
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
    # 成员角色、移除操作和邀请处理。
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
    # 添加密钥、维护个人分组及调整密钥归属。
    path("add/", views.add_entry, name="add"),
    path("group/add/", views.add_group, name="add_group"),
    path("group/<int:pk>/rename/", views.rename_group, name="rename_group"),
    path("group/<int:pk>/delete/", views.delete_group, name="delete_group"),
    path("rename/<int:pk>/", views.rename_entry, name="rename_entry"),
    path("update-group/<int:pk>/", views.update_entry_group, name="update_group"),
    path("update-asset/<int:pk>/", views.update_entry_asset, name="update_asset"),
    # 删除先移入回收站。批量恢复和永久删除由 trash/bulk/ 处理。
    path("delete/<int:pk>/", views.delete_entry, name="delete"),
    path("trash/", views.trash_view, name="trash"),
    path("trash/bulk/", views.trash_bulk_action, name="trash_bulk"),
    path("restore/<int:pk>/", views.restore_entry, name="restore"),
    # 普通导入与加密备份恢复共用预览、确认写入两步流程。
    path("import/preview/", views.batch_import_preview, name="batch_import_preview"),
    path("import/apply/", views.batch_import_apply, name="batch_import_apply"),
    # 个人空间导出，包括明文 TXT、下载引导页、加密 JSON 和离线 HTML。
    path("export/", views.export_entries, name="export"),
    path("export/download/", views.export_download, name="export_download"),
    path("export/encrypted/", views.export_encrypted_package, name="export_encrypted"),
    path("export/offline/", views.export_offline_package, name="export_offline"),
    # 临时分享链接的审计、创建和撤销。访问链接会消耗可用查看次数。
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

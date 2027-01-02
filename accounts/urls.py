from django.urls import path

from . import captcha, devices, passkeys, privacy, pwa_reports, recovery, views

app_name = "accounts"
urlpatterns = [
    # 登录、注册和找回密码。
    path("api/captcha/", captcha.challenge, name="captcha"),
    path("login/", views.login_view, name="login"),
    path("signup/", views.signup_view, name="signup"),
    path("forgot/", views.password_reset, name="password_reset"),
    path("forgot/sent/", views.password_reset_done, name="password_reset_done"),
    path("reset/<uidb64>.<token>/", views.ResetPasswordConfirm.as_view(), name="password_reset_confirm"),
    path("logout/", views.logout_view, name="logout"),
    # 敏感操作确认和个人设置。
    path("reauth/", views.reauth_view, name="reauth"),
    path("api/reauth/", views.reauth_api, name="reauth_api"),
    path("api/reauth-google/", views.reauth_google, name="reauth_google"),
    path("profile/", views.profile_view, name="profile"),
    path("passkeys/", passkeys.manage, name="passkeys"),
    path("passkeys/<str:mode>-<str:step>/", passkeys.ceremony, name="passkey_ceremony"),
    path("recovery/", recovery.manage, name="recovery"),
    path("recover/", recovery.recover, name="recovery_login"),
    path("privacy/", privacy.configure, name="privacy"),
    path("activity/", privacy.touch, name="touch"),
    path("api/pwa/", pwa_reports.report, name="pwa_report"),
    path("devices/", devices.device_list, name="devices"),
    path("devices/revoke/", devices.revoke, name="device_revoke"),
    path("devices/notices/", devices.notices, name="device_notices"),
    path("api/google/", views.google_onetap, name="google_onetap"),
]

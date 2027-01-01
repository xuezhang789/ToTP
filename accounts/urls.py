from django.urls import path

from . import captcha, devices, passkeys, privacy, recovery, views

app_name = "accounts"
# 以下路径统一挂在 /auth/ 下，模板和视图通过 accounts 命名空间引用。
urlpatterns = [
    path("api/captcha/", captcha.challenge, name="captcha"),
    path("login/", views.login_view, name="login"),
    path("signup/", views.signup_view, name="signup"),
    path("password-reset/", views.password_reset, name="password_reset"),
    path("password-reset/sent/", views.password_reset_done, name="password_reset_done"),
    path("reset/<uidb64>/<token>/", views.ResetPasswordConfirm.as_view(), name="password_reset_confirm"),
    path("logout/", views.logout_view, name="logout"),
    # 敏感操作前的身份确认，分别提供表单、密码接口和 Google 凭证接口。
    path("reauth/", views.reauth_view, name="reauth"),
    path("api/reauth/", views.reauth_api, name="reauth_api"),
    path("api/reauth/google/", views.reauth_google, name="reauth_google"),
    # 个人资料与 Google One Tap 登录。
    path("profile/", views.profile_view, name="profile"),
    path("passkeys/", passkeys.manage, name="passkeys"),
    path("passkeys/<str:mode>/<str:step>/", passkeys.ceremony, name="passkey_ceremony"),
    path("recovery/", recovery.manage, name="recovery"),
    path("recover/", recovery.recover, name="recovery_login"),
    path("privacy/", privacy.configure, name="privacy"),
    path("activity/", privacy.touch, name="touch"),
    path("devices/", devices.device_list, name="devices"),
    path("devices/revoke/", devices.revoke, name="device_revoke"),
    path("devices/notices/", devices.notices, name="device_notices"),
    path("api/google/one-tap/", views.google_onetap, name="google_onetap"),
    # 旧客户端的 POST 直接交给同一视图，避免重定向丢失凭据或请求体。
    path("captcha/", captcha.challenge),
    path("reauth/api", views.reauth_api),
    path("reauth/google", views.reauth_google),
    path("google/onetap", views.google_onetap),
]

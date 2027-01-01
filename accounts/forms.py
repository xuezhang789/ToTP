import re
from unicodedata import normalize

from django import forms
from django.contrib.auth import get_user_model
from django.contrib.auth.forms import (
    PasswordChangeForm,
    PasswordResetForm,
    SetPasswordForm,
    UsernameField,
)
from django.contrib.auth.validators import UnicodeUsernameValidator
from django.db import transaction
from django.template.loader import render_to_string
from django.views.decorators.debug import sensitive_variables

from project.mail import send_message

from .backends import email_matches

User = get_user_model()

COMMON_WEAK_PASSWORDS = {
    "password",
    "123456",
    "123456789",
    "qwerty",
    "abc123",
    "password1",
    "111111",
    "12345678",
    "123123",
    "qwertyuiop",
    "letmein",
    "admin",
    "welcome",
    "iloveyou",
    "dragon",
    "monkey",
    "login",
    "000000",
    "1q2w3e4r",
    "zaq12wsx",
}


def password_strength_errors(password: str, username: str = ""):
    """复用注册页的密码强度校验规则。"""

    errors: list[str] = []
    pwd = password or ""

    if len(pwd) < 8:
        errors.append("密码长度至少需要 8 个字符")

    categories = {
        "upper": bool(re.search(r"[A-Z]", pwd)),
        "lower": bool(re.search(r"[a-z]", pwd)),
        "digit": bool(re.search(r"\d", pwd)),
        "symbol": bool(re.search(r"[^A-Za-z0-9]", pwd)),
    }
    if sum(categories.values()) < 3:
        errors.append("密码需至少包含大写字母、小写字母、数字、符号中的三类")

    if re.search(r"\s", pwd):
        errors.append("密码不能包含空白字符")

    if username and username.lower() in pwd.lower():
        errors.append("密码不能包含用户名")

    if pwd and pwd.lower() in COMMON_WEAK_PASSWORDS:
        errors.append("密码与常见弱口令一致，请重新设置")

    return errors


class SignupForm(forms.Form):
    conflict_message = "用户名或邮箱不可用，请更换后重试，或直接登录。"
    username = UsernameField(
        max_length=150,
        validators=[UnicodeUsernameValidator()],
        error_messages={"required": "请输入用户名。", "max_length": "用户名最多 150 个字符。"},
    )
    email = forms.EmailField(required=False, max_length=254, error_messages={"invalid": "请输入有效的邮箱地址。"})
    password = forms.CharField(strip=False, widget=forms.PasswordInput, error_messages={"required": "请输入密码。"})

    def clean_username(self):
        username = self.cleaned_data["username"]
        if User.objects.filter(username=username).exists() or User.objects.filter(email_matches(username)).exists():
            raise forms.ValidationError(self.conflict_message)
        return username

    def clean_email(self):
        email = self.cleaned_data["email"]
        if email and (
            User.objects.filter(email_matches(email)).exists() or User.objects.filter(username__iexact=email).exists()
        ):
            raise forms.ValidationError(self.conflict_message)
        return email

    def clean_password(self):
        password = self.cleaned_data["password"]
        errors = password_strength_errors(password, self.cleaned_data.get("username", ""))
        if errors:
            raise forms.ValidationError(errors)
        return password


class ProfileForm(forms.ModelForm):
    """邮箱也是登录和找回密码的凭据，只有密码账号可以更改。"""

    class Meta:
        model = User
        fields = ["email", "first_name", "last_name"]
        widgets = {
            "email": forms.EmailInput(attrs={
                "class": "form-control", "autocomplete": "email", "placeholder": "name@example.com",
                "autocapitalize": "none", "spellcheck": "false", "aria-describedby": "id_email_helptext",
            }),
            "first_name": forms.TextInput(attrs={"class": "form-control", "autocomplete": "given-name", "enterkeyhint": "next"}),
            "last_name": forms.TextInput(attrs={"class": "form-control", "autocomplete": "family-name", "enterkeyhint": "next"}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        email = self.fields["email"]
        if not self.instance.has_usable_password():
            # 禁用的单行输入框无法在手机上滑动查看完整地址。
            email.disabled = True
            email.widget = forms.Textarea(attrs={**email.widget.attrs, "rows": 2})

    def clean_email(self):
        email = self.cleaned_data.get("email") or ""
        if not email or email == self.instance.email:
            return email
        others = User.objects.exclude(pk=self.instance.pk)
        if others.filter(email_matches(email)).exists() or others.filter(username__iexact=email).exists():
            raise forms.ValidationError("该邮箱已被其他账号使用")
        return email


class RecoveryForm(PasswordResetForm):
    def get_users(self, email):
        # 复用登录时的邮箱索引，保留 Django 对收件人的 NFKC 和大小写复核。
        # 早期 Google 账号的空字符串也表示没有本地密码。
        users = User._default_manager.filter(email_matches(email), is_active=True)
        expected = normalize("NFKC", email).casefold()
        return (
            user for user in users
            if user.password and user.has_usable_password()
            and normalize("NFKC", user.email).casefold() == expected
        )

    @sensitive_variables()
    def send_mail(self, subject_template_name, email_template_name, context, from_email, to_email,
                  html_email_template_name=None):
        # 沿用 Django 的令牌和收件人校验，避免 SMTP 拒收详情进入异常日志。
        subject = "".join(render_to_string(subject_template_name, context).splitlines())
        body = render_to_string(email_template_name, context)
        html = render_to_string(html_email_template_name, context) if html_email_template_name else None
        send_message(subject, body, to_email, sender=from_email, html=html)


class PasswordStateChanged(Exception):
    """表单校验后，另一设备已经更改了登录凭据。"""


class PasswordStrengthMixin:
    """账号设置和邮件重置使用相同的字段、密码规则和反馈。"""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["new_password1"].help_text = ""
        self.fields["new_password1"].widget.attrs["aria-describedby"] = "passwordHint password-strength-label"
        if "old_password" in self.fields:
            self.fields["old_password"].widget.attrs.pop("autofocus", None)
        configs = {
            "old_password": ("当前密码", "请输入当前密码"),
            "new_password1": ("新密码", "设置新密码"),
            "new_password2": ("确认新密码", "再次输入新密码"),
        }
        for name, field in self.fields.items():
            label, placeholder = configs[name]
            field.label = label
            field.widget.attrs.update({
                "class": "form-control",
                "placeholder": placeholder,
                "enterkeyhint": "done" if name == "new_password2" else "next",
                "autocomplete": "current-password" if name == "old_password" else "new-password",
            })

    def save(self, commit=True):
        previous = self.user.password
        # 先在事务外完成耗时的密码哈希，再短暂锁定账号，防止并发提交相互覆盖。
        user = super().save(commit=False)
        if commit:
            with transaction.atomic():
                current = User.objects.select_for_update().filter(pk=user.pk, is_active=True).first()
                if not current or current.password != previous or (
                    "old_password" not in self.fields
                    and (current.email != user.email or current.last_login != user.last_login)
                ):
                    raise PasswordStateChanged
                user.save(update_fields=["password"])
        return user

    def clean(self):
        data = super().clean()
        password = data.get("new_password2")
        if password:
            errors = password_strength_errors(password, username=self.user.username)
            if errors:
                self.add_error("new_password2", errors)
        return data


class PasswordUpdateForm(PasswordStrengthMixin, PasswordChangeForm):
    """已设置本地密码的账号必须验证当前密码。"""


class PasswordSetForm(PasswordStrengthMixin, SetPasswordForm):
    """通过重置链接或 Google 身份确认后设置密码。"""

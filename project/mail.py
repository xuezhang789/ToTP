"""站内邮件共用的可用性检查和投递结果处理。"""
import logging

from django.conf import settings
from django.core.mail import send_mail
from django.views.decorators.debug import sensitive_variables

logger = logging.getLogger(__name__)


def mail_available():
    if settings.EMAIL_BACKEND != "django.core.mail.backends.smtp.EmailBackend":
        return True
    return bool(settings.EMAIL_HOST) and bool(settings.EMAIL_HOST_USER) == bool(settings.EMAIL_HOST_PASSWORD)


@sensitive_variables()
def send_message(subject, body, recipient, *, sender=None, html=None, connection=None):
    """仅在后端接受邮件时返回成功，不记录收件人、邮件正文和 SMTP 原始响应。"""
    try:
        if send_mail(subject, body, sender, [recipient], html_message=html, connection=connection) == 1:
            return True
        logger.warning("邮件未被发送服务接受")
    except (OSError, ValueError, RuntimeError) as exc:
        logger.warning("邮件投递失败 (%s)", type(exc).__name__)
    return False

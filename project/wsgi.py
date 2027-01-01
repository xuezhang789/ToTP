import os
import sys

from django.conf import settings
from django.core.wsgi import get_wsgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "project.settings")
application = get_wsgi_application()

# 多线程 WSGI 可缩短模板渲染期间其他线程的等待。此设置影响整个解释器，
# 仅在显式配置时于入口执行一次，不在请求中切换，也不影响普通管理命令。
if settings.WSGI_SWITCH_MS:
    sys.setswitchinterval(settings.WSGI_SWITCH_MS / 1000)

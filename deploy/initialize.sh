#!/usr/bin/env bash
# 仅在宝塔安装依赖后、启动服务前执行。已有站点请先停写和备份。
set -eu
cd "$(dirname "$0")/.."
python_bin=${1:-$(command -v python || true)}
if (( $# > 1 )); then
    echo '仅需传入项目 Python 路径，运行用户固定为宝塔已有的 www。' >&2
    exit 1
fi
if [[ "$python_bin" != /* || ! -x "$python_bin" ]]; then
    echo '请提供宝塔项目虚拟环境中 Python 的绝对路径。' >&2
    exit 1
fi
if ! www_uid=$(id -u www 2>/dev/null) || [[ "$www_uid" == 0 ]]; then
    echo '未找到可用的 www 用户，请检查宝塔环境。' >&2
    exit 1
fi
if (( EUID == 0 )); then
    exec runuser -u www -- bash deploy/initialize.sh "$python_bin"
fi
if [[ "$EUID" != "$www_uid" ]]; then
    echo '请在宝塔中将项目运行用户设为 www。' >&2
    exit 1
fi

export PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1
"$python_bin" -m pip check
"$python_bin" - <<'PY'
import os
from pathlib import Path

import django
from django.conf import settings
from django.core.management import call_command

os.environ["DJANGO_SETTINGS_MODULE"] = "project.settings"
django.setup()
if settings.DJANGO_ENV != "production" or settings.DEBUG:
    raise SystemExit("请先核对 .env 和宝塔环境变量，必须启用 production 并关闭调试。")
if not settings.USE_MANIFEST_STATIC:
    raise SystemExit("请启用 DJANGO_STATIC_MANIFEST 后再初始化。")
if settings.SECURE_PROXY_SSL_HEADER != ("HTTP_X_FORWARDED_PROTO", "https") or not settings.TRUST_X_FORWARDED_FOR:
    raise SystemExit("请核对生产反向代理配置，确保只有本机 Nginx 能访问应用端口。")

root = Path.cwd()
db = root / "shared/db/db.sqlite3"
static = root / "public/static"
if settings.DATABASES["default"]["NAME"] != db or settings.STATIC_ROOT != static:
    raise SystemExit("数据库或静态目录与宝塔部署目录不符，请核对原库位置和生产配置。")
for directory in (db.parent, static):
    if not directory.is_dir() or not os.access(directory, os.W_OK | os.X_OK):
        raise SystemExit(f"请检查运行用户对目录的写入权限：{directory}")

call_command("check", deploy=True, fail_level="WARNING")
os.umask(0o077)
call_command("migrate", interactive=False)
os.umask(0o022)
call_command("collectstatic", interactive=False)
if not (static / "staticfiles.json").is_file():
    raise SystemExit("未生成静态资源清单，请核对 DJANGO_STATIC_MANIFEST。")
print("密码重置域名", settings.PASSWORD_RESET_DOMAIN)
print("数据库迁移和静态资源收集完成。")
PY

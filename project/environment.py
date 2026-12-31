"""按部署环境读取配置，不修改进程环境，也不搜索项目目录之外的文件。"""

from collections import ChainMap
from collections.abc import Mapping
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured
from dotenv import dotenv_values


def _read_file(path: Path) -> dict[str, str]:
    # 保留密钥中的 $ 和 ${...}。没有等号的项不覆盖下层默认值。
    values = dotenv_values(path, encoding="utf-8-sig", interpolate=False)
    return {key: value for key, value in values.items() if value is not None}


def read_environment(base_dir: Path, environ: Mapping[str, str]) -> tuple[str, Mapping[str, str]]:
    common = _read_file(base_dir / ".env")
    mode = environ.get("DJANGO_ENV", common.get("DJANGO_ENV", "development")).strip().lower()
    if mode not in {"development", "production"}:
        raise ImproperlyConfigured("DJANGO_ENV 只能设置为 development 或 production")

    # 兼容仅通过系统变量 DJANGO_DEBUG=0 启动的旧部署，避免读入开发密钥或 HTTP 配置。
    if "DJANGO_ENV" not in environ and environ.get("DJANGO_DEBUG", "").strip().lower() in {
        "0",
        "false",
        "no",
        "n",
        "off",
    }:
        mode = "production"

    profile = _read_file(base_dir / f".env.{mode}")
    return mode, ChainMap(environ, profile, common)

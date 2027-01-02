"""将 PWA 上报请求归为粗粒度设备类别。只返回固定标签，不用于登录或权限判断。"""

from .models import PWADevice

Kind = PWADevice.Kind
MODES = frozenset(PWADevice.DisplayMode.values)


def _platform(agent, platform, mobile, ipad):
    # iPad 的桌面模式与 Mac 使用相同的 UA。只有对应的 UA 才接受前端的 iPad 提示。
    if "ipad" in agent or (ipad and "macintosh" in agent):
        return "iPadOS", Kind.TABLET
    if "windows phone" in agent:
        return "Windows Phone", Kind.PHONE
    if "iphone" in agent:
        return "iPhone (iOS)", Kind.PHONE
    if "ipod" in agent or platform == "ios":
        return "iOS", None
    harmony = "harmonyos" in agent or platform == "harmonyos"
    if harmony or "android" in agent or platform == "android":
        name = "HarmonyOS" if harmony else "Android"
        # 仅凭没有 Mobile 不能把所有精简 UA 都归为平板。
        if "tablet" in agent:
            return name, Kind.TABLET
        if "mobile" in agent or mobile == "?1":
            return name, Kind.PHONE
        if mobile == "?0" or "chrome/" in agent or "firefox/" in agent:
            return name, Kind.TABLET
        return name, None
    if "cros " in agent or platform in ("chrome os", "chromeos"):
        return "ChromeOS", Kind.DESKTOP
    if "windows" in agent or platform == "windows":
        return "Windows", Kind.DESKTOP
    if "macintosh" in agent or platform == "macos":
        return "macOS", Kind.DESKTOP
    if "linux" in agent or platform == "linux":
        return "Linux", Kind.DESKTOP
    return "", None


def _browser(agent, brands):
    # 同一个请求常同时出现多个内核与兼容标记，优先使用具体的浏览器品牌。
    if '"microsoft edge"' in brands or any(t in agent for t in ("edg/", "edgios/", "edga/", "edge/")):
        return "Edge"
    if '"samsung internet"' in brands or "samsungbrowser/" in agent:
        return "Samsung Internet"
    if '"opera"' in brands or "opr/" in agent or "opios/" in agent:
        return "Opera"
    if '"brave"' in brands:
        return "Brave"
    if "huaweibrowser/" in agent:
        return "华为浏览器"
    if "firefox/" in agent or "fxios/" in agent:
        return "Firefox"
    if '"google chrome"' in brands or "crios/" in agent or "chrome/" in agent:
        return "Chrome"
    if '"chromium"' in brands or "chromium/" in agent:
        return "Chromium"
    if "safari/" in agent:
        return "Safari"
    # 加入主屏幕后，部分 Apple 设备只暴露 WebKit 内核。
    if "applewebkit/" in agent:
        return "WebKit"
    return ""


def runtime_changes(row, meta):
    """只用本次请求已有的信息和两个枚举提示。缺失的字段不覆盖已有结果。"""
    mode = meta.get("HTTP_X_PWA_MODE")
    if mode not in MODES:
        mode = None
    if row and row.display_mode and not mode:
        # 旧窗口不带模式，迟到时不能把已经识别出的 iPad 改回 Mac。
        return {}
    agent = meta.get("HTTP_USER_AGENT", "")[:768].lower()
    platform, kind = _platform(
        agent, meta.get("HTTP_SEC_CH_UA_PLATFORM", "")[:32].strip('"').lower(),
        meta.get("HTTP_SEC_CH_UA_MOBILE"), meta.get("HTTP_X_PWA_DEVICE") == "ipad",
    )
    browser = _browser(agent, meta.get("HTTP_SEC_CH_UA", "")[:512].lower())
    details = {"display_mode": mode}
    # 缩减的请求头可能只剩单项信息。已有名称时，只接受完整的系统和浏览器组合。
    if not row or not row.runtime_name or (platform and browser):
        details["runtime_name"] = " · ".join(filter(None, (platform, browser)))
        details["device_kind"] = kind
    elif platform and not row.device_kind and row.runtime_name.split(" · ", 1)[0] == platform:
        details["device_kind"] = kind
    return {
        key: value for key, value in details.items()
        if value and (not row or getattr(row, key) != value)
    }

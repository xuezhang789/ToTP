"""个人智能视图。只保存白名单筛选条件，不保存匹配账号或授权快照。"""
import re
from datetime import timedelta
from urllib.parse import urlencode

from django.contrib import messages
from django.contrib.auth import get_user_model
from django.contrib.auth.decorators import login_required
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from .models import EntryPreference, Group, SavedView, TeamAsset, TeamMembership
from .preferences import SORTS, back_to_list

SMART_FIELDS = ("tag", "service", "recent", "mark")


def _services(text):
    return list(dict.fromkeys(word.strip() for word in re.split(r"[,，、]", text) if word.strip()))


def smart_fields(params):
    fields = {key: params.get(key, "").strip() for key in SMART_FIELDS}
    if (fields["recent"] not in {"", "7", "30", "90"} or fields["mark"] not in {"", "pinned", "either"}
            or len(fields["tag"]) > 64 or len(fields["service"]) > 128
            or (fields["service"] and not 1 <= len(_services(fields["service"])) <= 10)):
        raise ValueError("筛选条件无效，服务名称最多 10 个。")
    return {k: v for k, v in fields.items() if v}


def apply_smart_filters(entries, params, user, personal):
    if params.get("recent"):
        entries = entries.filter(created_at__gte=timezone.now() - timedelta(days=int(params["recent"])))
    if params.get("mark"):
        match = Q(pinned=True)
        if params["mark"] == "either":
            match |= Q(favorite=True)
        entries = entries.filter(pk__in=EntryPreference.objects.filter(match, user=user).values("entry_id"))
    # 借用的个人账号只向团队显示名称，不能通过服务和标签推断隐藏字段。
    if params.get("tag") or params.get("service"):
        if not personal:
            entries = entries.filter(team__isnull=False)
        if params.get("tag"):
            entries = entries.filter(tags__icontains=params["tag"])
        if params.get("service"):
            explicit, inferred = Q(), Q()
            for name in _services(params["service"]):
                explicit |= Q(service__iexact=name)
                # 按服务名称筛选必须匹配完整名称，避免 Git 命中 GitHub 后误批量操作。
                inferred |= Q(name__iexact=name)
                for separator in (" ", "·", ":", "：", "　"):
                    inferred |= Q(name__istartswith=name + separator)
            entries = entries.filter(explicit | (Q(service="") & inferred))
    return entries


def _number(value):
    if not value.isascii() or not value.isdecimal() or len(value) > 19 or int(value) >= 2**63:
        raise ValueError("分类已失效。")
    return int(value)


def validated(user, params):
    space = params.get("space", "personal")
    result = {"space": space, **smart_fields(params)}
    if space == "personal":
        key, choices = "group", Group.objects.filter(user=user)
    elif space.startswith("team:"):
        team_id = _number(space[5:])
        if not TeamMembership.objects.filter(team_id=team_id, team__dissolved_at=None, user=user).exists():
            raise ValueError("该团队已不可用，请更换视图。")
        key, choices = "asset", TeamAsset.objects.visible_to(user).filter(team_id=team_id)
    elif space == "teams":
        key, choices = "", None
    else:
        raise ValueError("空间无效。")
    if key and params.get(key):
        category = _number(params[key])
        if category and not choices.filter(pk=category).exists():
            raise ValueError("该分类已不可用，请重新设置筛选条件。")
        result[key] = str(category)
    if params.get("favorites") == "1":
        result["favorites"] = "1"
    if params.get("sort") in SORTS:
        result["sort"] = params["sort"]
    keyword = params.get("q", "").strip()
    if len(keyword) > 80:
        raise ValueError("搜索词最多 80 个字符。")
    if keyword:
        result["q"] = keyword
    return result


def _go(filters):
    return redirect(reverse("totp:list") + "?" + urlencode(filters))


def launch(request):
    default = SavedView.objects.filter(user=request.user, is_default=True).first()
    if default:
        try:
            return _go(validated(request.user, default.filters))
        except ValueError:
            messages.info(request, "默认视图已不可用，请在「智能视图」中重新设置。")
            return _go({"space": "personal"})


@login_required
@never_cache
@require_http_methods(["GET", "POST"])
def manage(request):
    items = SavedView.objects.filter(user=request.user)
    try:
        if request.method == "GET":
            view = get_object_or_404(items, pk=_number(request.GET.get("id", "")))
            return _go(validated(request.user, view.filters))
        data = request.POST
        action = data.get("action")
        if action == "filter":
            return _go(validated(request.user, data))
        with transaction.atomic():
            get_user_model().objects.select_for_update().only("pk").get(pk=request.user.pk)
            if action == "save":
                name = data.get("name", "").strip()
                if not name or len(name) > 32 or "\x00" in name:
                    raise ValueError("请填写视图名称，最多 32 个字符。")
                filters = validated(request.user, data)
                if items.count() >= 30:
                    raise ValueError("最多保存 30 个视图，请先删除不再使用的视图。")
                view = items.create(user=request.user, name=name, filters=filters)
                if data.get("default") == "1":
                    items.filter(is_default=True).update(is_default=False)
                    view.is_default = True
                    view.save(update_fields=["is_default"])
                messages.success(request, f"已保存视图「{name}」。")
                return _go(filters)
            view = get_object_or_404(items, pk=_number(data.get("id", "")))
            if action == "delete":
                view.delete()
                messages.success(request, "已删除视图，账号保留。")
            elif action in ("default", "unset"):
                if action == "default":
                    validated(request.user, view.filters)
                    items.filter(is_default=True).update(is_default=False)
                view.is_default = action == "default"
                view.save(update_fields=["is_default"])
                messages.success(request, "已更新启动视图。")
            else:
                raise Http404
    except ValueError as exc:
        messages.warning(request, str(exc))
    except IntegrityError:
        messages.warning(request, "该视图名称已使用，请换一个名称。")
    return back_to_list(request, keep_position=True) if request.method == "POST" else redirect("totp:list")

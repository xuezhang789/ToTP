import sqlite3

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import OperationalError, transaction
from django.db.models import F, FilteredRelation, Q, Value
from django.db.models.functions import Coalesce, Lower
from django.http import HttpResponse, HttpResponseBadRequest
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.views.decorators.http import require_POST

from .models import EntryPreference, SortPreference, TOTPEntry

SORTS = {
    "new": (),
    "name": (Lower("name"),),
    "custom": (F("personal_rank").asc(nulls_last=True),),
}


def personal_order(request, entries):
    mode = request.GET.get("sort")
    if mode not in SORTS:
        saved = SortPreference.objects.filter(user=request.user).values_list("mode", flat=True).first()
        mode = saved if saved in SORTS else "new"
    favorites = request.GET.get("favorites") == "1"
    entries = with_preferences(entries, request.user, favorites)
    return entries.order_by(F("is_pinned").desc(nulls_last=True), *SORTS[mode], "-created_at", "-pk"), mode, favorites


def with_preferences(entries, user, favorites):
    # 只连接当前用户的偏好，避免把团队成员的收藏状态带入计数或分页。
    entries = entries.annotate(
        pref=FilteredRelation("preferences", condition=Q(preferences__user=user)),
    ).annotate(
        is_favorite=F("pref__favorite"), is_pinned=Coalesce(F("pref__pinned"), Value(False)), personal_rank=F("pref__rank"),
    )
    if favorites:
        # 从本人的收藏集合取候选，避免为未收藏的条目逐一探测偏好。
        selected = EntryPreference.objects.filter(user=user, favorite=True).values("entry_id")
        entries = entries.filter(pk__in=selected)
    return entries


def back_to_list(request, *, keep_position=False):
    params = request.GET.copy()
    allowed = {"space", "favorites", "q", "asset", "group"}
    if keep_position:
        allowed.update(("sort", "page"))
    for key in list(params):
        if key not in allowed:
            del params[key]
    return redirect(reverse("totp:list") + ("?" + params.urlencode() if params else ""))


def _save_preference(user, pk, previous, values):
    # 最常用的个人操作只按主键、本人和未删除状态核对。团队及共享条目仍走完整授权。
    personal = TOTPEntry.objects.filter(pk=pk, user=user, team__isnull=True).select_for_update()
    prefs = EntryPreference.objects.filter(user=user, entry_id=pk)
    for attempt in range(2):
        started = False
        try:
            with transaction.atomic():
                started = True
                if not personal.exists():
                    visible = TOTPEntry.objects.for_user(user, by_id=True).select_for_update().only("pk")
                    get_object_or_404(visible, pk=pk)
                if previous is not None:
                    old = prefs.first()
                    current = f"{int(old.favorite)}:{int(old.pinned)}:{old.rank or ''}" if old else "0:0:"
                    if previous != current:
                        return False
                if any(values.values()):
                    EntryPreference.objects.bulk_create(
                        [EntryPreference(user=user, entry_id=pk, **values)],
                        update_conflicts=True, unique_fields=["user", "entry"], update_fields=list(values),
                    )
                else:
                    prefs.delete()
                return True
        except OperationalError as exc:
            # 只重试尚未进入的 SQLite 写事务。已经执行过操作或其他错误绝不重放。
            if started or getattr(exc.__cause__, "sqlite_errorcode", None) != sqlite3.SQLITE_BUSY:
                raise
            if attempt:
                return None


@login_required
@require_POST
def preference(request, pk):
    rank = request.POST.get("rank", "").strip()
    if rank and (not rank.isascii() or not rank.isdigit() or len(rank) > 5 or not int(rank)):
        return HttpResponseBadRequest("排序序号应在 1 到 99999 之间。")
    values = {
        "favorite": request.POST.get("favorite") == "1",
        "pinned": request.POST.get("pinned") == "1",
        "rank": int(rank) if rank else None,
    }
    saved = _save_preference(request.user, pk, request.POST.get("previous"), values)
    if saved is None:
        return HttpResponse("当前保存请求较多，请稍后重试。", status=503, headers={"Retry-After": "2"})
    if saved:
        messages.success(request, "个人偏好已保存。")
    else:
        messages.warning(request, "偏好已在其他页面更新。请核对收藏、置顶和排序后再保存。")
    return back_to_list(request, keep_position=True)


@login_required
@require_POST
def sort_preference(request):
    mode = request.POST.get("sort")
    if mode not in SORTS:
        return HttpResponseBadRequest("不支持的排序方式")
    SortPreference.objects.update_or_create(user=request.user, defaults={"mode": mode})
    return back_to_list(request)

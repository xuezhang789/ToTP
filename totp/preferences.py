from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.db.models import F, FilteredRelation, Q, Value
from django.db.models.functions import Coalesce, Lower
from django.http import HttpResponseBadRequest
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


@login_required
@require_POST
@transaction.atomic
def preference(request, pk):
    entry = get_object_or_404(TOTPEntry.objects.for_user(request.user, by_id=True).select_for_update(), pk=pk)
    rank = request.POST.get("rank", "").strip()
    if rank and (not rank.isascii() or not rank.isdigit() or len(rank) > 5 or not int(rank)):
        return HttpResponseBadRequest("排序序号应在 1 到 99999 之间。")
    # 个人偏好不改变条目版本。只比对打开偏好弹窗时属于本人的三个值。
    if "previous" in request.POST:
        old = entry.preferences.filter(user=request.user).first()
        current = f"{int(old.favorite)}:{int(old.pinned)}:{old.rank or ''}" if old else "0:0:"
        if request.POST["previous"] != current:
            messages.warning(request, "偏好已在其他页面更新。请核对收藏、置顶和排序后再保存。")
            return back_to_list(request, keep_position=True)
    values = {
        "favorite": request.POST.get("favorite") == "1",
        "pinned": request.POST.get("pinned") == "1",
        "rank": int(rank) if rank else None,
    }
    if any(values.values()):
        EntryPreference.objects.update_or_create(user=request.user, entry=entry, defaults=values)
    else:
        EntryPreference.objects.filter(user=request.user, entry=entry).delete()
    messages.success(request, "个人偏好已保存。")
    return back_to_list(request, keep_position=True)


@login_required
@require_POST
def sort_preference(request):
    mode = request.POST.get("sort")
    if mode not in SORTS:
        return HttpResponseBadRequest("不支持的排序方式")
    SortPreference.objects.update_or_create(user=request.user, defaults={"mode": mode})
    return back_to_list(request)

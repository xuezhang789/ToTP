import sqlite3

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import OperationalError, connection, transaction
from django.db.models import F, FilteredRelation, Q, Value
from django.db.models.functions import Coalesce, Lower
from django.http import Http404, HttpResponse, HttpResponseBadRequest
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
    allowed = {"space", "favorites", "q", "asset", "group", "recent", "tag", "service", "mark"}
    if keep_position:
        allowed.update(("sort", "page"))
    for key in list(params):
        if key not in allowed:
            del params[key]
    return redirect(reverse("totp:list") + ("?" + params.urlencode() if params else ""))


def _check_visible(user, pk):
    visible = TOTPEntry.objects.for_user(user, by_id=True).select_for_update().only("pk")
    get_object_or_404(visible, pk=pk)


def _matches_previous(previous, row):
    return previous == (f"{int(row[0])}:{int(row[1])}:{row[2] or ''}" if row else "0:0:")


def _write_personal_wal(user, pk, previous, values):
    """在一条原子语句里检查归属、比较旧值并写入个人偏好。"""
    with connection.cursor() as cursor:
        # 日志模式只在停服并关闭连接后切换。仅复用当前物理连接上确认过的 WAL，
        # Django 重连后必须重新探测。回滚日志下仍用 IMMEDIATE 排队。
        db = cursor.db
        if getattr(db, "_totp_wal_connection", None) is not db.connection:
            cursor.execute("PRAGMA main.journal_mode")
            if cursor.fetchone()[0] != "wal":
                return False
            db._totp_wal_connection = db.connection
        if not any(values.values()):
            cursor.execute(
                """DELETE FROM totp_entrypreference
                   WHERE user_id=%s AND entry_id=%s
                     AND entry_id IN (SELECT id FROM totp_totpentry
                                      WHERE id=%s AND user_id=%s AND team_id IS NULL AND NOT is_deleted)
                     AND (%s IS NULL OR favorite || ':' || pinned || ':' || COALESCE(NULLIF(rank, 0), '') = %s)""",
                (user.pk, pk, pk, user.pk, previous, previous),
            )
            return cursor.rowcount == 1
        # 已有偏好沿用原主键，避免每次更新都推进 sqlite_sequence。新行的 p.id 为 NULL。
        cursor.execute(
            """INSERT INTO totp_entrypreference (id, user_id, entry_id, favorite, pinned, rank)
               SELECT p.id, e.user_id, e.id, %s, %s, %s
               FROM totp_totpentry e
               LEFT JOIN totp_entrypreference p ON p.user_id=e.user_id AND p.entry_id=e.id
               WHERE e.user_id=%s AND e.id=%s AND e.team_id IS NULL AND NOT e.is_deleted
                 AND (%s IS NULL OR COALESCE(p.favorite, 0) || ':' || COALESCE(p.pinned, 0)
                      || ':' || COALESCE(NULLIF(p.rank, 0), '') = %s)
               ON CONFLICT (user_id, entry_id) DO UPDATE SET
                   favorite=excluded.favorite, pinned=excluded.pinned, rank=excluded.rank""",
            (values["favorite"], values["pinned"], values["rank"], user.pk, pk, previous, previous),
        )
        return cursor.rowcount == 1


def _sqlite_save_preference(user, pk, previous, values):
    """在同一个 IMMEDIATE 事务内完成检查和写入，缩短单写者持锁时间。"""
    key = (user.pk, pk)
    with connection.cursor() as cursor:
        # 等价于个人空间的活动条目查询。团队和共享条目必须走完整的授权查询。
        cursor.execute(
            "SELECT 1 FROM totp_totpentry WHERE user_id=%s AND id=%s AND team_id IS NULL AND NOT is_deleted",
            key,
        )
        if cursor.fetchone() is None:
            _check_visible(user, pk)
        if previous is not None:
            cursor.execute(
                "SELECT favorite, pinned, rank FROM totp_entrypreference WHERE user_id=%s AND entry_id=%s",
                key,
            )
            if not _matches_previous(previous, cursor.fetchone()):
                return False
        if any(values.values()):
            cursor.execute(
                """INSERT INTO totp_entrypreference (user_id, entry_id, favorite, pinned, rank)
                   VALUES (%s, %s, %s, %s, %s)
                   ON CONFLICT (user_id, entry_id) DO UPDATE SET
                       favorite=excluded.favorite, pinned=excluded.pinned, rank=excluded.rank""",
                (*key, values["favorite"], values["pinned"], values["rank"]),
            )
        else:
            cursor.execute("DELETE FROM totp_entrypreference WHERE user_id=%s AND entry_id=%s", key)
    return True


def _save_preference(user, pk, previous, values):
    if pk > 2**63 - 1:
        raise Http404
    if connection.vendor == "sqlite" and connection.get_autocommit():
        try:
            if _write_personal_wal(user, pk, previous, values):
                return True
        except OperationalError as exc:
            # 已尝试写入时不重放请求。
            if getattr(exc.__cause__, "sqlite_errorcode", None) == sqlite3.SQLITE_BUSY:
                return None
            raise
    # 未命中（共享条目、旧值不匹配等）时，重新检查完整的当前状态。
    for attempt in range(2):
        started = False
        try:
            with transaction.atomic():
                started = True
                if connection.vendor == "sqlite":
                    return _sqlite_save_preference(user, pk, previous, values)
                _check_visible(user, pk)
                prefs = EntryPreference.objects.filter(user=user, entry_id=pk)
                if previous is not None:
                    if not _matches_previous(previous, prefs.values_list("favorite", "pinned", "rank").first()):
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

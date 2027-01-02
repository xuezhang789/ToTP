"""复用 SQLite 列表和验证码查询的结构，每次在数据库中核对实际权限。"""

import json
from functools import lru_cache
from typing import NamedTuple

from django.db import connection
from django.db.models import Aggregate, BigIntegerField, Count, Func, JSONField, OuterRef, Subquery
from django.db.models.expressions import RawSQL
from django.db.models.functions import Coalesce

from .models import Group, TeamAsset, TOTPEntry
from .utils import TOKEN_FIELDS

# 列表每页十条。大批量请求仍交给 ORM 迭代，避免缓存任意长度的 IN 语句。
_PAGE_SIZE = 10


class _Slot(NamedTuple):
    index: int


def _param(index):
    # 明确标记动态参数，不猜测 ORM 生成的参数顺序，也不替换权限条件中的常量。
    return RawSQL("%s", (_Slot(index),), output_field=BigIntegerField())


def _bind(plan, *values):
    sql, params = plan
    return sql, tuple(values[p.index] if isinstance(p, _Slot) else p for p in params)


def _groups_with_counts(user):
    # 在同一条 SQL 内按分组走覆盖索引计数，避免全量关联后再分组排序。
    counts = (
        TOTPEntry.objects.filter(user=user, group_id=OuterRef("pk"))
        .values("group_id")
        .annotate(n=Count("*"))
        .values("n")
    )
    return (
        Group.objects.filter(user=user)
        .only("pk", "name")
        .annotate(entry_count=Coalesce(Subquery(counts), 0))
        .order_by("name")
    )


@lru_cache(maxsize=1)
def _group_sql():
    return _groups_with_counts(_param(0)).query.sql_with_params()


def group_choices(user):
    if connection.vendor != "sqlite":
        return _groups_with_counts(user)
    # 外层分组与内层计数均绑定本次请求的用户。每次执行新查询，保留空分组。
    return Group.objects.raw(*_bind(_group_sql(), user.pk))


@lru_cache(maxsize=1)
def _asset_sql():
    # JSONField 已要求 SQLite 具备 JSON 支持。按团队聚合，每次最多返回一行。
    row = Func("pk", "name", "access", "updated_at", function="JSON_ARRAY", output_field=JSONField())
    assets = TeamAsset.objects.visible_to(_param(0)).filter(team_id=_param(1)).order_by()
    return (
        assets.values("team_id")
        .annotate(items=Aggregate(row, function="JSON_GROUP_ARRAY"))
        .values("items").query.sql_with_params()
    )


def asset_rows(user, team_id):
    if connection.vendor != "sqlite":
        assets = TeamAsset.objects.visible_to(user).filter(team_id=team_id).order_by("name")
        return assets.values_list("pk", "name", "access", "updated_at")
    with connection.cursor() as cursor:
        cursor.execute(*_bind(_asset_sql(), user.pk, team_id))
        result = cursor.fetchone()
    return sorted(json.loads(result[0]), key=lambda item: item[1]) if result else []


def _scope(space, viewer, team_id, by_id):
    if space == "teams":
        return TOTPEntry.objects.team_codes(viewer, by_id=by_id)
    if space == "team":
        return TOTPEntry.objects.in_team(team_id, viewer=viewer, by_id=by_id)
    if space == "personal":
        return TOTPEntry.objects.filter(user=viewer, team__isnull=True)
    if space == "":
        return TOTPEntry.objects.for_user(viewer, by_id=by_id)
    raise ValueError("未知验证码空间")


@lru_cache(maxsize=64)
def _entry_sql(space, count, tokens):
    # 只让公共 Manager 编译固定形状的 SELECT，不传入任何用户或条目数据。
    entries = _scope(space, _param(0), _param(1), by_id=bool(count))
    if count:
        entries = entries.filter(pk__in=[_param(i + 2) for i in range(count)])
    if tokens:
        # 保留按主键读取的顺序，避免从个人时间索引遍历整个账号。
        return entries.order_by("pk").values_list("pk", "secret_encrypted", *TOKEN_FIELDS).query.sql_with_params()
    return entries.order_by().values("pk").query.sql_with_params()


def token_rows(user, space, team_id, ids):
    """当前页一次读取至多十条。未指定 ID 和较大的请求仍沿用分批迭代。"""
    if ids is not None and not ids:
        return ()
    if connection.vendor == "sqlite" and ids is not None and len(ids) <= _PAGE_SIZE:
        plan = _entry_sql(space, len(ids), True)
        with connection.cursor() as cursor:
            cursor.execute(*_bind(plan, user.pk, team_id, *ids))
            return cursor.fetchall()
    entries = _scope(space, user, team_id, by_id=ids is not None)
    if ids is not None:
        entries = entries.filter(pk__in=ids).order_by("pk")
    return entries.values_list("pk", "secret_encrypted", *TOKEN_FIELDS).iterator(chunk_size=200)


def team_entries(user, team_id=None, ids=None):
    """团队列表和当前页刷新共用同一组授权规则，结果仍随每条 SQL 实时更新。"""
    # 跨团队的全量候选已在 Manager 内用 UNION 合并，再套 IN 会物化第二份大集合。
    if team_id is None and ids is None:
        return TOTPEntry.objects.team_codes(user)
    if ids is not None and not ids:
        return TOTPEntry.objects.none()
    space = "team" if team_id is not None else "teams"
    if connection.vendor != "sqlite" or (ids is not None and len(ids) > _PAGE_SIZE):
        entries = _scope(space, user, team_id, by_id=ids is not None)
        return entries if ids is None else entries.filter(pk__in=ids)
    plan = _entry_sql(space, len(ids) if ids is not None else 0, False)
    sql, bound = _bind(plan, user.pk, team_id, *(ids or ()))
    return TOTPEntry.objects.filter(pk__in=RawSQL(sql, bound, output_field=BigIntegerField()))

from datetime import datetime
from typing import NamedTuple

from django.core.paginator import Page, Paginator
from django.db import connection
from django.db.models import Count, Exists, OuterRef, Q, Window

from .details import DETAIL_FIELDS
from .entry_reads import asset_rows, group_choices, team_entries
from .models import EntryPreference, Group, OneTimeLink, Team, TOTPEntry
from .preferences import SORTS
from .saved_views import apply_smart_filters


class _AssetOption(NamedTuple):
    pk: int
    name: str
    access: str
    stamp: str | datetime

    @property
    def updated_at(self):
        # 只有整页的筛选器需要 ISO 时间，局部刷新比较数据库中的原始时间即可。
        if isinstance(self.stamp, datetime):
            return self.stamp
        return datetime.fromisoformat(self.stamp).replace(tzinfo=connection.timezone)


def list_asset_choices(team, user):
    """每次按当前成员权限取筛选项，减少大量资产逐行跨越 SQLite 驱动的开销。"""
    return [_AssetOption(*row) for row in asset_rows(user, team.pk)]


def creator_links(user):
    """仅本人创建且仍有权限查看关联账号的链接，包括回收站中的历史记录。"""
    # 先由创建人索引定位链接，再按关联账号的主键核对权限。
    # 独立的 IN 子查询会为每次统计和分页扫描全站账号。
    entries = TOTPEntry.all_objects.for_user(user).filter(pk=OuterRef("entry_id"))
    return OneTimeLink.objects.filter(Exists(entries), created_by=user)


def team_page(queryset, number, *, per_page, load_details=None):
    """窗口查询合并筛选和统计。宽表可单独按当前页 ID 加载详情。"""
    # 仅用于每个对象恰好一行的查询。窗口计数在 DISTINCT 去重前执行。
    paginator = Paginator(queryset, per_page)
    try:
        page = int(number)
    except (TypeError, ValueError):
        page = 1
    start = (page - 1) * paginator.per_page
    if start < 0 or start >= 2**63:
        return paginator.get_page(number)
    window = queryset.annotate(result_count=Window(Count("*")))
    if load_details is not None:
        window = window.values_list("pk", "result_count", named=True)
    rows = list(window[start:start + per_page])
    if not rows and page != 1:
        # 删除或筛选后原页已超出范围，没有可读取总数的行，按原规则回到末页。
        return paginator.get_page(number)
    paginator.count = rows[0].result_count if rows else 0
    if rows and load_details is not None:
        # 仅装载已命中的条目，第二次读取仍需通过当前的权限范围。
        by_id = {item.pk: item for item in load_details([row.pk for row in rows])}
        rows = [by_id[row.pk] for row in rows if row.pk in by_id]
    return Page(rows, page, paginator)


def personal_page(entries, ordered, number, *, user, favorites, candidate_order, grouped, per_page):
    """按原筛选统计。按时间或名称排序时，先取当前页所需的候选编号。"""
    paginator = Paginator(ordered, per_page)
    if grouped and not favorites:
        # 已指定唯一分组（含未分组），按该键聚合让 SQLite 利用分组索引，
        # 避免沿时间索引逐条读取用户的全部账号。仍需检查个人空间、归属和软删除。
        counts = (
            entries.order_by().values("group_id")
            .annotate(n=Count("*")).values_list("n", flat=True)
        )
        paginator.count = next(iter(counts), 0)
    elif not favorites:
        paginator.count = entries.count()
    page = paginator.get_page(number)
    if candidate_order not in ("new", "name") or favorites or paginator.count <= per_page:
        return page
    end = page.number * per_page
    pinned = EntryPreference.objects.filter(user=user, pinned=True).values("entry_id")
    candidates_by_order = entries.order_by(*SORTS[candidate_order], "-created_at", "-pk")
    if end > 500:
        # 从列表末尾反向计数时，未置顶条目在最前面。按相同排序整体反转，
        # 即可反向扫描时间或名称索引、跳过置顶项，再按当前页的几个 ID 取详情。
        # 若页面跨入置顶区，保留原始分页查询来处理任意数量的置顶。
        skip = max(0, paginator.count - end)
        take = paginator.count - (end - per_page) - skip
        tail = candidates_by_order.exclude(pk__in=pinned).reverse()
        rows = list(ordered.filter(pk__in=tail.values("pk")[skip:skip + take]))
        if len(rows) == take:
            page.object_list = rows
    elif end <= 500 and end * 2 < paginator.count:
        # 第 N 位之后的非置顶项不可能因前面的条目被置顶而前移。按创建时间、主键
        # 或名称取前 N 个候选，并入全部置顶 ID，外层仍按原账号、可见性和偏好过滤排序。
        # SQLite 的 UNION 分支不能直接带 LIMIT，用嵌套的 IN 保留索引截取。
        leading = candidates_by_order.values("pk")[:end]
        candidates = pinned.union(TOTPEntry.objects.filter(pk__in=leading).values("pk"), all=True)
        page.object_list = ordered.filter(pk__in=candidates)[end - per_page:end]
    return page


def entries_queryset_for_list(
    *, user, space: str, selected_team: Team | None, can_manage: bool, q: str, group_id: str, asset_id: str = "",
    ids=None, smart=None,
):
    groups = []
    # 无管理面板时仍可按标签检索，但列表无需读取标签、网址与备注。
    details = (*DETAIL_FIELDS, "algorithm", "digits", "period") if can_manage else ("service", "account")
    if space == "teams":
        entry_qs = team_entries(user, ids=ids).select_related("team").only(
            *details, "name", "updated_at", "asset_id", "team__name",
        )
    elif selected_team is not None:
        entry_qs = (
            team_entries(user, selected_team.pk, ids)
            .select_related("team", "asset", "user")
            .only(*details, "name", "updated_at", "team__name", "asset__name", "user__username")
        )
        if asset_id == "0":
            entry_qs = entry_qs.filter(team=selected_team, asset__isnull=True)
        elif asset_id:
            entry_qs = entry_qs.filter(asset_id=asset_id)
    else:
        groups = group_choices(user)
        entry_qs = TOTPEntry.objects.filter(user=user, team__isnull=True).select_related("group").only(
            *details, "name", "updated_at", "team_id", "group__name",
        )
        if group_id == "0":
            entry_qs = entry_qs.filter(group__isnull=True)
        elif group_id:
            entry_qs = entry_qs.filter(group_id=group_id)

    if q:
        match = Q(name__icontains=q)
        # 共享给团队的个人条目只显示原名称，不能用搜索推断其详情。
        detail_match = Q(service__icontains=q) | Q(account__icontains=q) | Q(tags__icontains=q)
        match |= detail_match if space == "personal" else Q(team__isnull=False) & detail_match
        if space == "personal":
            # 仅搜索本人分组一次，避免对每个候选账号重复关联和匹配分组名。
            matching_groups = Group.objects.filter(user=user, name__icontains=q).values("pk")
            match |= Q(group_id__in=matching_groups)
        else:
            match |= Q(asset__name__icontains=q)
            if space == "teams":
                shared = TOTPEntry.shared_teams.through.objects.filter(
                    team__in=Team.objects.filter(memberships__user=user, dissolved_at=None, name__icontains=q)
                )
                match |= Q(team__name__icontains=q) | Q(team__isnull=True, pk__in=shared.values("totpentry_id"))
        entry_qs = entry_qs.filter(match)

    if smart:
        entry_qs = apply_smart_filters(entry_qs, smart, user, space == "personal")
    entry_qs = entry_qs.order_by("-created_at", "-pk")
    return entry_qs, groups

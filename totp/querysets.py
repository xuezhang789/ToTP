from django.core.paginator import Page, Paginator
from django.db.models import Count, Exists, FilteredRelation, OuterRef, Q, Window

from .details import DETAIL_FIELDS
from .models import EntryPreference, Group, OneTimeLink, Team, TOTPEntry


def creator_links(user):
    """仅本人创建且仍有权限查看关联账号的链接，包括回收站中的历史记录。"""
    # 先由创建人索引定位链接，再按关联账号的主键核对权限。
    # 独立的 IN 子查询会为每次统计和分页扫描全站账号。
    entries = TOTPEntry.all_objects.for_user(user).filter(pk=OuterRef("entry_id"))
    return OneTimeLink.objects.filter(Exists(entries), created_by=user)


def team_page(queryset, number, *, per_page):
    """用同一次查询获取团队列表及总数，避免翻页和后台同步重复执行筛选。"""
    # 仅用于每个对象恰好一行的查询。窗口计数在 DISTINCT 去重前执行。
    paginator = Paginator(queryset, per_page)
    try:
        page = int(number)
    except (TypeError, ValueError):
        page = 1
    start = (page - 1) * paginator.per_page
    if start < 0 or start >= 2**63:
        return paginator.get_page(number)
    rows = list(queryset.annotate(result_count=Window(Count("*")))[start:start + per_page])
    if not rows and page != 1:
        # 删除或筛选后原页已超出范围，没有可读取总数的行，按原规则回到末页。
        return paginator.get_page(number)
    paginator.count = rows[0].result_count if rows else 0
    return Page(rows, page, paginator)


def personal_page(entries, ordered, number, *, user, favorites, newest, per_page):
    """个人列表按原筛选统计。默认排序的前几页只需对最新条目和置顶项排序。"""
    paginator = Paginator(ordered, per_page)
    if not favorites:
        paginator.count = entries.count()
    page = paginator.get_page(number)
    end = page.number * per_page
    if newest and not favorites and end * 2 < paginator.count:
        # 第 N 位之后的非置顶项不可能因前面的条目被置顶而前移。按创建时间、主键
        # 取前 N 个候选，并入全部置顶 ID，外层仍按原账号、可见性和偏好过滤排序。
        # SQLite 的 UNION 分支不能直接带 LIMIT，用嵌套的 IN 保留索引截取。
        recent = entries.values("pk")[:end]
        pinned = EntryPreference.objects.filter(user=user, pinned=True).values("entry_id")
        candidates = pinned.union(TOTPEntry.objects.filter(pk__in=recent).values("pk"), all=True)
        page.object_list = ordered.filter(pk__in=candidates)[end - per_page:end]
    return page


def entries_queryset_for_list(
    *, user, space: str, selected_team: Team | None, can_manage: bool, q: str, group_id: str, asset_id: str = "",
):
    groups = []
    # 无管理面板时仍可按标签检索，但列表无需读取标签、网址与备注。
    details = DETAIL_FIELDS if can_manage else ("service", "account")
    if space == "teams":
        entry_qs = TOTPEntry.objects.team_codes(user).select_related("team").only(
            *details, "name", "updated_at", "asset_id", "team__name",
        )
    elif selected_team is not None:
        entry_qs = (
            TOTPEntry.objects.in_team(selected_team, viewer=user)
            .select_related("team", "asset", "user")
            .only(*details, "name", "updated_at", "team__name", "asset__name", "user__username")
        )
        if asset_id == "0":
            entry_qs = entry_qs.filter(team=selected_team, asset__isnull=True)
        elif asset_id:
            entry_qs = entry_qs.filter(asset_id=asset_id)
    else:
        groups = (
            Group.objects.filter(user=user)
            .only("pk", "name")
            .annotate(live_entries=FilteredRelation(
                "entries", condition=Q(entries__user=user, entries__is_deleted=False),
            ))
            .annotate(entry_count=Count("live_entries"))
            .order_by("name")
        )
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
            match |= Q(group__name__icontains=q)
        else:
            match |= Q(asset__name__icontains=q)
            if space == "teams":
                shared = TOTPEntry.shared_teams.through.objects.filter(
                    team__in=Team.objects.filter(memberships__user=user, dissolved_at=None, name__icontains=q)
                )
                match |= Q(team__name__icontains=q) | Q(team__isnull=True, pk__in=shared.values("totpentry_id"))
        entry_qs = entry_qs.filter(match)

    entry_qs = entry_qs.order_by("-created_at", "-pk")
    return entry_qs, groups

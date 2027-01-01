from django.db.models import Count, Q

from .details import DETAIL_FIELDS
from .models import Group, Team, TOTPEntry


def entries_queryset_for_list(
    *, user, space: str, selected_team: Team | None, q: str, group_id: str, asset_id: str = "",
):
    groups = []
    if space == "teams":
        entry_qs = TOTPEntry.objects.team_codes(user).select_related("team").only(
            *DETAIL_FIELDS, "name", "updated_at", "asset_id", "team__name",
        )
    elif selected_team is not None:
        entry_qs = (
            TOTPEntry.objects.in_team(selected_team, viewer=user)
            .select_related("team", "asset", "user")
            .only(*DETAIL_FIELDS, "name", "updated_at", "team__name", "asset__name", "user__username")
        )
        if asset_id == "0":
            entry_qs = entry_qs.filter(team=selected_team, asset__isnull=True)
        elif asset_id:
            entry_qs = entry_qs.filter(asset_id=asset_id)
    else:
        groups = (
            Group.objects.filter(user=user)
            .only("pk", "name")
            .annotate(entry_count=Count("entries", filter=Q(entries__user=user, entries__is_deleted=False)))
            .order_by("name")
        )
        entry_qs = TOTPEntry.objects.filter(user=user, team__isnull=True).select_related("group").only(
            *DETAIL_FIELDS, "name", "updated_at", "team_id", "group__name",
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

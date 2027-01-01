from django import template
from django.urls import reverse

register = template.Library()


@register.simple_tag(takes_context=True)
def trash_url(context):
    """跨页面只携带空间与可管理的团队，回收站自身则保留已选筛选和页码。"""
    current = context.get("current")
    if current == "trash":
        return context["request"].get_full_path()

    membership = context.get("membership") or context.get("selected_membership")
    if membership and membership.can_manage_entries:
        return reverse("totp:trash", query={"space": "team", "team": membership.team_id})
    if membership or current == "teams" or context.get("all_teams") or context.get("filters", {}).get("space") == "team":
        return reverse("totp:trash", query={"space": "team"})
    return reverse("totp:trash")

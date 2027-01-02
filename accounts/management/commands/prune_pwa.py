"""仅清理版本统计。小批量删除，避免长期占用 SQLite 写锁。"""

from django.core.management.base import BaseCommand
from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from accounts.models import PWADevice, PWAEvent
from accounts.pwa_reports import DEVICE_TTL, EVENT_TTL


def _delete_batches(rows, size):
    total = 0
    while ids := list(rows.order_by("pk").values_list("pk", flat=True)[:size]):
        # 删除前保留原筛选条件，避免清掉恰好重新活跃的设备。
        with transaction.atomic():
            _, counts = rows.filter(pk__in=ids).delete()
        total += counts.get(rows.model._meta.label, 0)
    return total


class Command(BaseCommand):
    help = "清理过期会话及超过 90 天未上报的 PWA 统计，清理 30 天前的升级记录"

    def handle(self, *args, **options):
        now = timezone.now()
        devices = PWADevice.objects.filter(
            Q(last_seen_at__lt=now - DEVICE_TTL) | Q(device__session__expire_date__lte=now)
        )
        expired = _delete_batches(devices, 50)
        events = _delete_batches(PWAEvent.objects.filter(created_at__lt=now - EVENT_TTL), 500)
        self.stdout.write(f"已清理 {expired} 条设备统计及其关联记录，另清理 {events} 条过期升级记录。")

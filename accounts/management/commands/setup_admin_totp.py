import sys
from getpass import getpass

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError

from accounts.admin_totp import (
    bind_device,
    device_for,
    generate_secret,
    matching_step,
    session_state,
    setup_qr,
)


class Command(BaseCommand):
    help = "为一名管理员绑定独立验证器。丢失设备时使用 --replace 换绑。"

    def add_arguments(self, parser):
        parser.add_argument("username")
        parser.add_argument("--replace", action="store_true", help="验证新设备后替换原有绑定")

    def handle(self, *args, **options):
        staff = get_user_model().objects.filter(is_active=True, is_staff=True)
        user = staff.filter(username=options["username"]).first()
        if not user or not user.has_usable_password():
            raise CommandError("请指定已启用且有可用密码的管理员用户名。")
        previous = session_state(device_for(user))
        if previous and not options["replace"]:
            raise CommandError("已绑定验证器。确认需要换绑时请使用 --replace。")
        if not sys.stdin.isatty() or not sys.stdout.isatty() or not self.stdout.isatty():
            raise CommandError("请在私密交互终端运行，禁止将二维码或密钥重定向到日志。")

        secret = generate_secret()
        qr = setup_qr(user, secret)
        self.stdout.write("请使用独立验证器扫码，勿截图或保存到本站工作区。")
        qr.print_ascii(out=sys.stdout, tty=True)
        self.stdout.write(f"手动输入密钥（基于时间，6 位，30 秒）：{secret}")
        step = matching_step(secret, getpass("请输入验证器的 6 位动态码（不回显）：").strip())
        if step is None:
            raise CommandError("动态码不匹配，未更改任何绑定。请同步时间并重新运行。")

        if not bind_device(user, previous, secret, step):
            raise CommandError("管理员信息或绑定已变更，请重新核对。")
        self.stdout.write(self.style.SUCCESS("绑定成功。登录时请使用下一枚动态码。此命令不会更改 ADMIN_TOTP_ENABLED。"))

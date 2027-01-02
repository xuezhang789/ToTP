import hashlib
import json
import os
import re
from unittest import SkipTest, skipUnless
from unittest.mock import patch

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.staticfiles.testing import StaticLiveServerTestCase
from django.core import mail
from django.core.cache import cache
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone

from accounts.models import AuthAudit, CaptchaState, GoogleIdentity
from accounts.tests.captcha_helpers import PuzzleFixture
from totp.backup import encrypt_backup
from totp.models import (
    EntryPreference,
    Group,
    OneTimeLink,
    Team,
    TeamAsset,
    TeamAudit,
    TeamInvitation,
    TeamMembership,
    TOTPEntry,
)
from totp.utils import encrypt_str, totp_code_base32

try:
    from playwright.sync_api import Error as PlaywrightError
    from playwright.sync_api import sync_playwright
except ImportError:  # pragma: no cover - exercised in environments without Playwright installed
    PlaywrightError = Exception
    sync_playwright = None


os.environ.setdefault("DJANGO_ALLOW_ASYNC_UNSAFE", "true")


BOOTSTRAP_STUB_JS = """
(() => {
  if (window.bootstrap) {
    return;
  }

  // 测试环境屏蔽 CDN 样式，补齐移动端导航和菜单的默认折叠状态。
  document.addEventListener('DOMContentLoaded', () => {
    const style = document.createElement('style');
    style.textContent = `@media (max-width: 991px) {
      .navbar-collapse.collapse:not(.show), .dropdown-menu:not(.show) { display: none; }
    }`;
    document.head.appendChild(style);
  });

  class BaseComponent {
    constructor(element, options = {}) {
      this._element = element;
      this._options = options;
    }

    static getOrCreateInstance(element, options = {}) {
      if (!this._instances) {
        this._instances = new WeakMap();
      }
      let instance = this._instances.get(element);
      if (!instance) {
        instance = new this(element, options);
        this._instances.set(element, instance);
      }
      return instance;
    }

    static getInstance(element) {
      return this._instances ? this._instances.get(element) || null : null;
    }
  }

  function emit(element, name, relatedTarget = null) {
    if (!element) {
      return;
    }
    const event = new CustomEvent(name, { bubbles: true, cancelable: true });
    Object.defineProperty(event, 'relatedTarget', { value: relatedTarget, configurable: true });
    return element.dispatchEvent(event);
  }

  class Modal extends BaseComponent {
    show() {
      if (!emit(this._element, 'show.bs.modal')) return;
      this._element.classList.add('show');
      this._element.style.display = 'block';
      this._element.removeAttribute('aria-hidden');
      emit(this._element, 'shown.bs.modal');
    }

    hide() {
      if (!emit(this._element, 'hide.bs.modal')) return;
      this._element.classList.remove('show');
      this._element.style.display = 'none';
      this._element.setAttribute('aria-hidden', 'true');
      window.setTimeout(() => emit(this._element, 'hidden.bs.modal'), 0);
    }
  }

  class Offcanvas extends BaseComponent {
    show() {
      this._element.classList.add('show');
      emit(this._element, 'shown.bs.offcanvas');
    }

    hide() {
      this._element.classList.remove('show');
      emit(this._element, 'hidden.bs.offcanvas');
    }
  }

  class Collapse extends BaseComponent {
    show() {
      this._element.classList.add('show');
      emit(this._element, 'shown.bs.collapse');
    }

    hide() {
      this._element.classList.remove('show');
      emit(this._element, 'hidden.bs.collapse');
    }
  }

  class Tab extends BaseComponent {
    show() {
      const trigger = this._element;
      const tablist = trigger.closest('[role="tablist"]');
      const previous = tablist ? tablist.querySelector('[data-bs-toggle="tab"].active') : null;

      if (tablist) {
        tablist.querySelectorAll('[data-bs-toggle="tab"]').forEach((item) => {
          item.classList.remove('active');
          item.setAttribute('aria-selected', 'false');
        });
      }

      const selector = trigger.getAttribute('data-bs-target') || trigger.getAttribute('href');
      const pane = selector ? document.querySelector(selector) : null;
      const container = pane ? pane.parentElement : null;
      if (container) {
        container.querySelectorAll('.tab-pane').forEach((item) => {
          item.classList.remove('show', 'active');
        });
      }

      trigger.classList.add('active');
      trigger.setAttribute('aria-selected', 'true');
      if (pane) {
        pane.classList.add('show', 'active');
      }
      emit(trigger, 'shown.bs.tab', previous);
    }
  }

  class Toast extends BaseComponent {
    show() {
      this._element.classList.add('show');
      emit(this._element, 'shown.bs.toast');
      const delay = Number(this._options.delay || 0);
      window.setTimeout(() => this.hide(), delay);
    }

    hide() {
      this._element.classList.remove('show');
      emit(this._element, 'hidden.bs.toast');
    }
  }

  window.bootstrap = { Modal, Offcanvas, Collapse, Tab, Toast };

  document.addEventListener('click', (event) => {
    const target = event.target instanceof Element ? event.target : null;
    if (!target) {
      return;
    }

    const dismiss = target.closest('[data-bs-dismiss]');
    if (dismiss) {
      const kind = dismiss.getAttribute('data-bs-dismiss');
      const root = dismiss.closest(kind === 'toast' ? '.toast' : kind === 'offcanvas' ? '.offcanvas' : '.modal');
      if (!root) {
        return;
      }
      event.preventDefault();
      const component = kind === 'offcanvas'
        ? Offcanvas.getOrCreateInstance(root)
        : kind === 'toast'
          ? Toast.getOrCreateInstance(root)
          : Modal.getOrCreateInstance(root);
      component.hide();
      return;
    }

    const toggle = target.closest('[data-bs-toggle]');
    if (!toggle) {
      return;
    }

    const kind = toggle.getAttribute('data-bs-toggle');
    const selector = toggle.getAttribute('data-bs-target') || toggle.getAttribute('href');
    if (!selector) {
      return;
    }
    const element = document.querySelector(selector);
    if (!element) {
      return;
    }

    event.preventDefault();
    if (kind === 'modal') {
      Modal.getOrCreateInstance(element).show();
    } else if (kind === 'offcanvas') {
      Offcanvas.getOrCreateInstance(element).show();
    } else if (kind === 'collapse') {
      const collapse = Collapse.getOrCreateInstance(element);
      if (element.classList.contains('show')) collapse.hide();
      else collapse.show();
    } else if (kind === 'tab') {
      Tab.getOrCreateInstance(toggle).show();
    }
  });
})();
"""


CLIPBOARD_STUB_JS = """
(() => {
  window.__copiedText = '';
  window.__copiedTexts = [];
  Object.defineProperty(navigator, 'clipboard', {
    configurable: true,
    value: {
      writeText(text) {
        const value = String(text ?? '');
        window.__copiedText = value;
        window.__copiedTexts.push(value);
        return Promise.resolve();
      },
    },
  });
})();
"""


class BrowserLiveServerTestCase(StaticLiveServerTestCase):
    host = "127.0.0.1"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        if sync_playwright is None:
            raise SkipTest("Playwright is not installed.")
        try:
            cls._playwright = sync_playwright().start()
            cls._browser = cls._playwright.chromium.launch(
                headless=True,
                executable_path=settings.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH,
            )
        except PlaywrightError as exc:  # pragma: no cover - depends on browser install state
            raise SkipTest(f"Playwright browser is unavailable: {exc}") from exc
        cls.user_model = get_user_model()

    @classmethod
    def tearDownClass(cls):
        browser = getattr(cls, "_browser", None)
        playwright = getattr(cls, "_playwright", None)
        if browser is not None:
            browser.close()
        if playwright is not None:
            playwright.stop()
        super().tearDownClass()

    def setUp(self):
        self.puzzle = PuzzleFixture()
        self.enterContext(patch("accounts.captcha._puzzle", self.puzzle))
        self.context = self._new_context()
        self.page = self.context.new_page()
        self.page.set_default_timeout(10000)
        self.page.set_default_navigation_timeout(10000)

    def tearDown(self):
        self.context.close()

    def _new_context(self, **options):
        context = self._browser.new_context(base_url=self.live_server_url, **options)
        context.add_init_script(BOOTSTRAP_STUB_JS)
        context.add_init_script(CLIPBOARD_STUB_JS)
        context.route(re.compile(r"^https://accounts\.google\.com/.*$"), self._stub_external_resource)
        context.route(re.compile(r"^https://cdn\.jsdelivr\.net/.*$"), self._stub_external_resource)
        return context

    def _stub_external_resource(self, route):
        url = route.request.url
        content_type = "text/plain"
        body = ""
        if "accounts.google.com" in url or url.endswith(".js"):
            content_type = "application/javascript"
            body = "/* stubbed external script for browser tests */"
        elif url.endswith(".css"):
            content_type = "text/css"
        elif url.endswith(".woff2"):
            content_type = "font/woff2"
        route.fulfill(status=200, body=body, content_type=content_type)

    def _absolute_url(self, path: str) -> str:
        return f"{self.live_server_url}{path}"

    def _slide(self, page):
        page.wait_for_selector('#slideCheck[data-state="ready"]')
        piece = page.locator("#slidePiece").bounding_box()
        image = page.locator("#slideImage")
        scale = image.bounding_box()["width"] / image.evaluate("el => el.naturalWidth")
        x, y = piece["x"] + piece["width"] / 2, piece["y"] + piece["height"] / 2
        page.mouse.move(x, y)
        page.mouse.down()
        page.mouse.move(x + self.puzzle.position * scale, y, steps=5)
        page.mouse.up()

    def _login_via_form(self, page, username: str, password: str):
        page.goto(self._absolute_url(reverse("accounts:login")), wait_until="domcontentloaded")
        page.fill("#loginUsername", username)
        page.fill("#loginPassword", password)
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.locator("form button[type='submit']").click()
            self._slide(page)
        self.assertNotIn(reverse("accounts:login"), page.url)


class BrowserRegressionTests(BrowserLiveServerTestCase):
    def _open_entries(self):
        user = self.user_model.objects.create_user(username="browser_demo", password="StrongPass123!")
        entry = TOTPEntry.objects.create(
            user=user, name="Mail", secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP")
        )
        self._login_via_form(self.page, user.username, "StrongPass123!")
        self.page.goto(self._absolute_url(reverse("totp:list")), wait_until="domcontentloaded")
        self.page.wait_for_selector(".copy-btn:enabled")
        return entry

    def test_guest_dashboard_rotates_only_demo_codes(self):
        page = self.page
        page.clock.install(time="2026-01-01T12:00:00Z")
        page.clock.pause_at("2026-01-01T12:00:28Z")
        requests = []
        page.on("request", lambda req: requests.append(req.url))
        page.goto(self._absolute_url(reverse("dashboard")))
        self.assertIn("验证码示例", page.inner_text(".welcome-demo"))
        code = page.inner_text(".welcome-demo strong")
        self.assertRegex(code, r"^\d{3} \d{3}$")
        self.assertEqual(page.inner_text(".token-life"), "2")
        page.clock.fast_forward(2000)
        self.assertEqual(page.inner_text(".token-life"), "30")
        self.assertNotEqual(page.inner_text(".welcome-demo strong"), code)
        self.assertEqual(page.locator(".copy-btn").count(), 0)
        self.assertFalse(any(reverse("totp:api_tokens") in url for url in requests))

    def test_home_can_copy_and_add_duplicate_stays_in_modal(self):
        self._open_entries()
        page = self.page
        page.goto(self._absolute_url(reverse("dashboard")))
        page.wait_for_selector(".copy-btn:enabled")
        page.locator(".copy-btn").click()
        page.wait_for_function("window.__copiedTexts.length === 1")
        self.assertRegex(page.evaluate("window.__copiedText"), r"^[0-9]{6}$")
        page.evaluate("bootstrap.Modal.getOrCreateInstance(document.getElementById('addModal')).show()")
        page.fill("#secretInput", "otpauth://totp/Mail?secret=JBSWY3DPEHPK3PXP")
        self.assertEqual(page.input_value("#addEntryName"), "Mail")
        page.click('[aria-controls="secretInput"]')
        self.assertEqual(page.get_attribute("#secretInput", "type"), "text")
        page.click("#addEntrySubmitBtn")
        page.wait_for_selector("#addEntryAlert:not(.d-none)")
        self.assertIn("同名", page.inner_text("#addEntryAlert"))
        self.assertEqual(page.get_attribute("#secretInput", "type"), "password")
        self.assertTrue(page.input_value("#secretInput"))
        page.fill("#addEntryName", "Second")
        page.evaluate("window.originalRow = document.querySelector('tr[data-id]')")
        page.click("#addEntrySubmitBtn")
        page.locator(".entry-name").filter(has_text="Second").wait_for()
        self.assertEqual(page.locator(".entry-name").count(), 2)
        self.assertTrue(page.evaluate("window.originalRow?.isConnected"))
        self.assertEqual(page.input_value("#secretInput"), "")
        page.evaluate("bootstrap.Modal.getOrCreateInstance(document.querySelector('#activityModal')).show()")
        page.locator(".home-event").filter(has_text="Second").wait_for()

    def test_workspace_clears_secrets_on_page_exit_not_tab_switch(self):
        self._open_entries()
        page = self.page
        page.evaluate("""() => {
            for (const id of ['secretInput', 'importManualText', 'exportPassword', 'shareLinkUrl']) {
                document.getElementById(id).value = 'temporary';
            }
            document.dispatchEvent(new Event('visibilitychange'));
        }""")
        self.assertEqual(page.input_value("#secretInput"), "temporary")
        page.evaluate("window.dispatchEvent(new PageTransitionEvent('pagehide', {persisted: true}))")
        for field in ("secretInput", "importManualText", "exportPassword", "shareLinkUrl"):
            self.assertEqual(page.input_value("#" + field), "")
        self.assertTrue(page.is_disabled(".copy-btn"))
        self.assertEqual(page.get_attribute(".copy-btn", "data-code"), "")

    def test_keyboard_copy_then_manage_without_empty_group_selector(self):
        self._open_entries()
        page = self.page
        page.focus(".copy-btn")
        page.keyboard.press("Tab")
        # 靠近换码时刻时，“下一组”也是可操作的按钮，顺序位于复制和管理之间。
        if page.is_visible(".wait-code:focus"):
            page.keyboard.press("Tab")
        self.assertTrue(page.is_visible(".token-toggle:focus"))
        page.keyboard.press("Enter")
        self.assertEqual(page.get_attribute(".token-toggle", "aria-expanded"), "true")
        self.assertFalse(page.is_visible(".group-select"))
        for action in ("重命名", "分享链接", "删除"):
            self.assertIn(action, page.inner_text(".token-manage"))
        page.keyboard.press("Tab")
        self.assertTrue(page.is_visible(".rename-btn:focus"))
        page.keyboard.press("Escape")
        self.assertTrue(page.is_visible(".token-toggle:focus"))
        self.assertFalse(page.is_visible(".token-manage"))

    def test_entry_name_separators_and_service_icons(self):
        entry = self._open_entries()
        cases = [
            ("GitHub", " ", "工作邮箱", "github"),
            ("gItHuB", "   ", "Work Mail", "github"),
            ("Google", "　", "个人邮箱", "google"),
            ("My Service", " · ", "Work Mail", None),
            ("GitHub", ":", "Work Mail", "github"),
            ("Google", "：", "个人邮箱", "google"),
        ]
        for service, separator, account, icon in cases:
            TOTPEntry.objects.create(
                user=entry.user, name=service + separator + account, secret_encrypted=entry.secret_encrypted,
            )
        self.page.reload()
        for service, separator, account, icon in cases:
            name = service + separator + account
            with self.subTest(name=name):
                label = self.page.locator(f'.entry-name[title="{name}"]')
                self.assertEqual(label.text_content(), name)
                self.assertEqual(label.inner_text(), f"{service}\n{account}")
                badge = self.page.locator(".token-identity").filter(has=label).locator(".token-initial")
                if icon:
                    self.assertIn(f"bi-{icon}", badge.get_attribute("class").split())
                else:
                    self.assertEqual(badge.text_content(), service[0])

    def test_local_service_icons_and_aliases(self):
        entry = self._open_entries()
        page = self.page
        # 通过搜索分批显示，避免每页 10 条的限制。
        groups = {
            "工作邮箱": {
                "ChatGPT": "openai", "OpenAI": "openai", "Claude": "claude",
                "Cloudflare": "cloudflare", "AWS": "amazonwebservices",
                "Amazon Web Services": "amazonwebservices", "阿里云": "alibabacloud",
                "Alibaba Cloud": "alibabacloud", "腾讯云": "tencentcloud",
                "Tencent Cloud": "tencentcloud",
            },
            "个人邮箱": {
                "微信": "wechat", "WeChat": "wechat", "QQ": "tencentqq",
                "币安": "binance", "Binance": "binance", "OKX": "okx", "欧易": "okx",
            },
        }
        for account, providers in groups.items():
            for service in providers:
                TOTPEntry.objects.create(
                    user=entry.user, name=f"{service} {account}", secret_encrypted=entry.secret_encrypted,
                )
            page.goto(self._absolute_url(f"/?q={account}"))
            for service, symbol in providers.items():
                with self.subTest(service=service):
                    label = page.locator(f'.entry-name[title="{service} {account}"]')
                    self.assertEqual(label.inner_text(), f"{service}\n{account}")
                    icon = page.locator(".token-identity").filter(has=label).locator(".token-initial use")
                    self.assertTrue(icon.get_attribute("href").endswith(f"#{symbol}"))
                    self.assertGreater(icon.evaluate("el => el.getBBox().width"), 0)
        page.set_viewport_size({"width": 375, "height": 800})
        self.assertTrue(page.locator(".token-initial svg").first.is_visible())

    def test_mobile_manage_rename_and_search(self):
        self._open_entries()
        page = self.page
        page.set_viewport_size({"width": 375, "height": 800})
        page.click(".token-toggle")
        page.click(".rename-btn")
        page.fill("#renameNameInput", "New Mail")
        page.click("#renameSubmitBtn")
        page.wait_for_function("document.querySelector('.entry-name').textContent === 'New Mail'")
        page.click(".token-manage [data-delete-entry]")
        self.assertIn("New Mail", page.inner_text("#deleteMessage"))
        page.click("#deleteEntryModal .btn-close")
        page.wait_for_selector("#deleteEntryModal", state="hidden")
        page.evaluate("window.searchBox = document.querySelector('#q')")
        page.fill("#q", "Missing")
        page.click("#searchBtn")
        page.wait_for_selector("tr.no-data")
        self.assertIn("没有匹配的密钥", page.inner_text("main"))
        page.click("#clearBtn")
        self.assertEqual(page.text_content(".entry-name"), "New Mail")
        self.assertEqual(page.inner_text(".entry-name").split(), ["New", "Mail"])
        self.assertTrue(page.evaluate("window.searchBox === document.querySelector('#q')"))

    def test_clear_keyword_preserves_filter_and_copy_target(self):
        entry = self._open_entries()
        group = Group.objects.create(user=entry.user, name="Work")
        target = TOTPEntry.objects.create(
            user=entry.user, group=group, name="Work mail", secret_encrypted=entry.secret_encrypted,
        )
        page = self.page
        page.goto(self._absolute_url(reverse("dashboard")) + f"?space=personal&group={group.pk}")
        page.fill("#q", "Missing")
        page.press("#q", "Enter")
        page.wait_for_selector("tr.no-data")
        self.assertEqual(page.get_attribute("#clearBtn", "aria-label"), "清除搜索")
        page.click("#clearBtn")
        page.wait_for_selector(".copy-btn:enabled")
        self.assertEqual(page.input_value("#group"), str(group.pk))
        self.assertEqual(page.locator("tr[data-id]").count(), 1)
        self.assertEqual(page.get_attribute("tr[data-id]", "data-id"), str(target.pk))
        self.assertEqual(page.get_attribute("#clearBtn", "aria-label"), "清除筛选")
        page.click(".copy-btn")
        self.assertEqual(page.evaluate("window.__copiedText"), page.get_attribute(".copy-btn", "data-code"))
        with page.expect_navigation():
            page.click("#clearBtn")
        self.assertEqual(page.locator("tr[data-id]").count(), 2)

    def test_personal_code_group_shortcut_navigation_and_reset(self):
        entry = self._open_entries()
        group = Group.objects.create(user=entry.user, name="Work")
        EntryPreference.objects.create(user=entry.user, entry=entry, favorite=True)
        TOTPEntry.objects.create(user=entry.user, name="Notes", secret_encrypted=entry.secret_encrypted)
        page = self.page
        page.set_viewport_size({"width": 1280, "height": 800})
        page.goto(reverse("totp:list") + "?space=personal")
        row = page.locator(f'tr[data-id="{entry.pk}"]')
        row.locator(".token-toggle").click()
        row.locator(".group-select").select_option(str(group.pk))
        shortcut = row.locator(f'[data-filter-group="{group.pk}"]')
        with page.expect_navigation():
            shortcut.click()
        self.assertEqual(page.input_value("#group"), str(group.pk))
        self.assertEqual(shortcut.get_attribute("aria-pressed"), "true")
        self.assertEqual(page.locator("tr[data-id]").count(), 1)
        with page.expect_navigation():
            shortcut.click()
        self.assertEqual(page.input_value("#group"), "")
        self.assertEqual(page.locator("tr[data-id]").count(), 2)

        with page.expect_navigation():
            shortcut.click()
        page.fill("#q", "Mai")
        with page.expect_navigation():
            page.click("#favoritesFilter")
        self.assertEqual(page.input_value("#q"), "Mai")
        self.assertEqual(page.input_value("#group"), str(group.pk))
        self.assertIn("favorites=1", page.url)
        selected_url = page.url
        page.click('.personal-code-nav a[aria-current="page"]')
        self.assertEqual(page.url, selected_url)
        self.assertTrue(page.locator(".token-heading h2:focus").is_visible())
        with page.expect_navigation():
            page.click("#resetPersonalFilters")
        self.assertEqual(page.input_value("#q"), "")
        self.assertEqual(page.input_value("#group"), "")
        self.assertNotIn("favorites=", page.url)
        self.assertEqual(page.locator("tr[data-id]").count(), 2)

    def test_personal_group_dialog_tracks_search_and_changes(self):
        self._open_entries()
        page = self.page
        page.set_viewport_size({"width": 320, "height": 640})
        page.fill("#q", "Mai")
        page.wait_for_url("**?*q=Mai*")
        groups = page.locator('.personal-nav [data-bs-target="#addGroupModal"]')
        groups.click()
        page.fill("#addGroupName", "Work")
        with page.expect_navigation():
            page.click('#addGroupModal button[type="submit"]')
        self.assertEqual(page.input_value("#q"), "Mai")
        self.assertIn("space=personal", page.url)
        self.assertEqual(page.inner_text("#personalGroupCount"), "1")
        self.assertTrue(page.is_visible("#group"))

        with page.expect_navigation():
            page.click("#resetPersonalFilters")
        groups.click()
        page.fill(".group-name-input", "Office")
        page.press(".group-name-input", "Enter")
        page.wait_for_function("document.querySelector('#group').options[2].text === 'Office'")
        self.assertEqual(page.locator("#entryGroupSelect option").last.inner_text(), "Office")
        page.click(".group-delete-btn")
        page.wait_for_selector("#addGroupModal #appConfirmCancelBtn:focus")
        self.assertEqual(page.locator(".modal.show").count(), 1)
        page.click("#appConfirmCancelBtn")
        self.assertTrue(page.is_visible("#addGroupModal.show .group-delete-btn:focus"))
        self.assertEqual(page.input_value(".group-name-input"), "Office")
        page.click(".group-delete-btn")
        page.click("#appConfirmOkBtn")
        page.wait_for_selector("#groupManageEmpty:not(.d-none)")
        self.assertEqual(page.inner_text("#personalGroupCount"), "0")
        self.assertFalse(page.is_visible("#group"))

    def test_group_directory_loads_on_demand_and_filters_saved_names(self):
        entry = self._open_entries()
        groups = Group.objects.bulk_create([
            Group(user=entry.user, name=f"Office {i}") for i in range(8)
        ])
        page = self.page
        page.set_viewport_size({"width": 360, "height": 720})
        page.reload()
        self.assertEqual(page.locator("#groupManageList .group-edit-row").count(), 0)
        page.click(".token-toggle")
        page.select_option(".group-select", str(groups[3].pk))
        page.wait_for_selector(".group-select.is-valid")
        opener = page.locator('.personal-nav [data-bs-target="#addGroupModal"]')
        opener.click()
        page.fill("#groupManageSearch", "office 3")
        self.assertEqual(page.locator(".group-edit-row:visible").count(), 1)
        self.assertIn("1 条", page.inner_text(".group-edit-row:visible .group-count"))
        page.fill(".group-edit-row:visible input", "Changed")
        page.fill("#groupManageSearch", "Not found")
        self.assertTrue(page.is_visible("#groupManageEmpty"))
        page.click("#addGroupModal .btn-close")
        page.wait_for_selector("#addGroupModal", state="hidden")
        opener.click()
        page.wait_for_selector("#addGroupModal.show")
        self.assertEqual(page.input_value("#groupManageSearch"), "")
        self.assertEqual(page.locator(".group-edit-row:visible").count(), 8)
        self.assertEqual(page.input_value(f"#groupName-{groups[3].pk}"), "Office 3")

    def test_mobile_filtered_pagination_and_category_change(self):
        entry = self._open_entries()
        group = Group.objects.create(user=entry.user, name="Work")
        TOTPEntry.objects.bulk_create([
            TOTPEntry(user=entry.user, group=group, name=f"Mail {i}", secret_encrypted=entry.secret_encrypted)
            for i in range(32)
        ])
        page = self.page
        page.set_viewport_size({"width": 320, "height": 760})
        page.goto(self._absolute_url(reverse("totp:list")) + f"?q=Mail&group={group.pk}")
        page.evaluate("window.searchBox = document.querySelector('#q')")
        page.select_option("#entryPage", "4")
        page.wait_for_selector('#tbody[data-page="4/4"] .copy-btn:enabled')
        self.assertTrue(page.evaluate("window.searchBox === document.querySelector('#q')"))
        self.assertIn("page=4", page.url)
        self.assertIn("page=4", page.evaluate("new URL(document.querySelector('#exportPlainBtn').href).searchParams.get('return')"))
        self.assertEqual(page.input_value("#q"), "Mail")
        self.assertEqual(page.input_value("#group"), str(group.pk))
        self.assertEqual(page.locator(".entry-name").count(), 2)
        page.locator(".token-toggle").first.click()
        with page.expect_response(lambda r: r.request.headers.get("x-requested-with") == "entry-search"):
            page.locator(".group-select").first.select_option("")
        page.locator(".token-heading").filter(has_text="找到 31 条").wait_for()
        self.assertTrue(page.evaluate("window.searchBox === document.querySelector('#q')"))
        self.assertEqual(page.input_value("#entryPage"), "4")
        self.assertIn("找到 31 条", page.inner_text(".token-heading"))
        self.assertEqual(page.text_content(".token-title"), "动态验证码")
        self.assertEqual(page.locator(".entry-name").count(), 1)
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.select_option("#group", "0")
        self.assertEqual(page.locator(".entry-name").count(), 2)
        page.go_back()
        self.assertEqual(page.input_value("#group"), str(group.pk))
        # 最后一条移出筛选结果后，地址栏也应退回有效页。
        page.wait_for_selector('#tbody[data-page="4/4"]')
        page.click(".token-toggle")
        page.select_option(".group-select", "")
        page.wait_for_selector('#tbody[data-page="3/3"] .copy-btn:enabled')
        self.assertIn("page=3", page.url)
        self.assertEqual(page.input_value("#group"), str(group.pk))

    def test_page_navigation_recovers_from_failure_and_slow_history(self):
        entry = self._open_entries()
        TOTPEntry.objects.bulk_create([
            TOTPEntry(user=entry.user, name=f"Mail {i}", secret_encrypted=entry.secret_encrypted)
            for i in range(10)
        ])
        page = self.page
        page.goto(self._absolute_url("/?space=personal&q=Mail"))
        page.wait_for_selector(".copy-btn:enabled")
        page.route("**/*page=2", lambda route: route.fulfill(status=503, body=""), times=1)
        with page.expect_response(lambda response: response.status == 503):
            page.click('a[aria-label="下一页"]')
        page.wait_for_selector(".token-panel[aria-busy]", state="detached")
        self.assertNotIn("page=2", page.url)
        self.assertEqual(page.locator(".copy-btn:enabled").count(), 10)
        page.click('a[aria-label="下一页"]')
        page.wait_for_selector('#tbody[data-page="2/2"] .copy-btn:enabled')
        self.assertEqual(page.locator("tr[data-id]").count(), 1)
        page.evaluate("""() => {
            const original = window.fetch;
            window.fetch = (url, opts) => {
                if (opts?.headers?.['X-Requested-With'] !== 'entry-search') return original(url, opts);
                window.fetch = original;
                window.backSignal = opts.signal;
                return new Promise(resolve => { window.resumeBack = () => resolve(original(url, opts)); });
            };
        }""")
        page.go_back()
        page.wait_for_function("!!window.resumeBack")
        page.go_forward()
        page.wait_for_function("window.backSignal.aborted")
        page.evaluate("window.resumeBack()")
        self.assertEqual(page.get_attribute("tr[data-id]", "data-id"), str(entry.pk))
        page.click(".copy-btn")
        self.assertEqual(page.evaluate("window.__copiedText"), page.get_attribute(".copy-btn", "data-code"))
        page.go_back()
        page.wait_for_selector('#tbody[data-page="1/2"] .copy-btn:enabled')
        self.assertEqual(page.input_value("#q"), "Mail")

    def test_delete_and_revoke_require_confirmation_after_reauth(self):
        entry = self._open_entries()
        page = self.page
        page.click(".token-toggle")
        page.click(".share-link-btn")
        page.click("#shareLinkSubmitBtn")
        page.wait_for_selector("#shareLinkInvalidateBtn:not(.d-none)")
        self.assertTrue(page.locator("#shareLinkOptions").is_hidden())
        link = OneTimeLink.objects.get(entry=entry)
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.click("#shareLinkInvalidateBtn")
        page.fill("#reauthPassword", "StrongPass123!")
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.click(".auth-submit-btn")
        page.wait_for_selector("#appConfirmModal.show")
        link.refresh_from_db()
        self.assertIsNone(link.revoked_at)
        with page.expect_response(self._absolute_url(reverse("totp:one_time_invalidate", args=[link.pk]))):
            page.click("#appConfirmOkBtn")
        link.refresh_from_db()
        self.assertIsNotNone(link.revoked_at)
        self.assertNotIn("revoke=", page.url)

        self.context.clear_cookies()
        self._login_via_form(page, entry.user.username, "StrongPass123!")
        page.goto(self._absolute_url(reverse("totp:list")) + "?q=Mail")
        page.click(".token-toggle")
        page.click(".token-manage button[data-delete-entry]")
        page.wait_for_selector("#deleteEntryModal.show")
        page.fill("#deletePassword", "wrong")
        toggle = page.locator('[aria-controls="deletePassword"]')
        self.assertEqual(toggle.get_attribute("aria-label"), "显示密码")
        toggle.click()
        self.assertEqual(page.get_attribute("#deletePassword", "type"), "text")
        self.assertEqual(toggle.get_attribute("aria-label"), "隐藏密码")
        page.click("#deleteSubmit")
        page.get_by_text("密码错误，请重新输入。").wait_for()
        self.assertEqual(page.input_value("#deletePassword"), "")
        self.assertEqual(page.get_attribute("#deletePassword", "type"), "password")
        self.assertEqual(toggle.get_attribute("aria-pressed"), "false")
        self.assertTrue(page.evaluate("document.activeElement.id === 'deletePassword'"))
        self.assertTrue(TOTPEntry.objects.filter(pk=entry.pk).exists())
        page.fill("#deletePassword", "StrongPass123!")
        page.evaluate("window.searchBox = document.querySelector('#q')")
        page.click("#deleteSubmit")
        page.wait_for_selector("tr.no-data")
        self.assertTrue(page.evaluate("window.searchBox === document.querySelector('#q')"))
        self.assertFalse(TOTPEntry.objects.filter(pk=entry.pk).exists())
        self.assertEqual(page.input_value("#q"), "Mail")

    def test_trash_permanent_delete_verifies_only_requested_row(self):
        entry = self._open_entries()
        other = TOTPEntry.all_objects.create(
            user=entry.user, name="Keep", secret_encrypted=entry.secret_encrypted, is_deleted=True,
            deleted_at=timezone.now(),
        )
        entry.is_deleted = True
        entry.deleted_at = timezone.now()
        entry.save()
        page = self.page
        page.set_viewport_size({"width": 360, "height": 780})
        page.goto(reverse("totp:trash"))
        page.check(f'.trash-checkbox[value="{other.pk}"]')
        page.click(f'.delete-single-btn[data-entry-id="{entry.pk}"]')
        self.assertIn(entry.name, page.inner_text("#deleteMessage"))
        self.assertIn("未分组 · 删除于", page.inner_text("#deleteHint"))
        page.fill("#deletePassword", "not-submitted")
        page.click('[aria-controls="deletePassword"]')
        self.assertEqual(page.get_attribute("#deletePassword", "type"), "text")
        page.click("#deleteEntryModal .btn-close")
        page.wait_for_function("document.getElementById('deletePassword').value === ''")
        self.assertTrue(page.is_checked(f'.trash-checkbox[value="{other.pk}"]'))
        page.click(f'.delete-single-btn[data-entry-id="{entry.pk}"]')
        self.assertEqual(page.get_attribute("#deletePassword", "type"), "password")
        page.fill("#deletePassword", "StrongPass123!")
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.click("#deleteSubmit")
        self.assertFalse(TOTPEntry.all_objects.filter(pk=entry.pk).exists())
        self.assertTrue(TOTPEntry.all_objects.filter(pk=other.pk).exists())

    def test_team_sync_keeps_valid_selection_and_closes_stale_deletion(self):
        manager = self._open_entries().user
        owner = self.user_model.objects.create_user(username="team_owner", password="StrongPass123!")
        team = Team.objects.create(owner=owner, name="Ops")
        TeamMembership.objects.create(team=team, user=owner, role="owner")
        member = TeamMembership.objects.create(team=team, user=manager, role="admin")
        first, other = [
            TOTPEntry.objects.create(user=owner, team=team, name=name, secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"))
            for name in ("Mail", "Code")
        ]
        self.client.force_login(owner)
        page = self.page
        page.set_viewport_size({"width": 390, "height": 780})
        page.goto(f"/?space=team:{team.pk}")
        page.click(f'tr[data-id="{first.pk}"] .token-toggle')
        page.click(f'tr[data-id="{first.pk}"] [data-delete-entry]')
        page.fill("#deletePassword", "not-submitted")
        page.click('[aria-controls="deletePassword"]')
        self.client.post(reverse("totp:delete", args=[first.pk]), {"password": "StrongPass123!"})
        page.evaluate("window.dispatchEvent(new Event('online'))")
        page.wait_for_selector(f'tr[data-id="{first.pk}"]', state="detached")
        self.assertFalse(page.is_visible("#deleteEntryModal"))
        self.assertEqual(page.input_value("#deletePassword"), "")
        self.assertEqual(page.get_attribute("#deletePassword", "type"), "password")

        page.goto(reverse("totp:trash") + f"?space=team&team={team.pk}")
        selected = f'.trash-checkbox[value="{first.pk}"]'
        page.check(selected)
        # 回收站自带会话及权限核对，恢复联网不应同时再发一次空闲检查。
        idle_probes = []
        page.on("request", lambda req: idle_probes.append(req.url) if req.url.endswith(reverse("accounts:touch")) else None)
        self.client.post(reverse("totp:delete", args=[other.pk]), {"password": "StrongPass123!"})
        # replaceState 也会触发导航事件，须等待刷新后的文档加载完毕。
        with page.expect_event("load"):
            page.evaluate("window.dispatchEvent(new Event('online'))")
        self.assertFalse(idle_probes)
        self.assertTrue(page.is_checked(selected))
        self.assertFalse(page.is_checked(f'.trash-checkbox[value="{other.pk}"]'))
        page.click(".trash-action-btn[value=delete]")
        page.wait_for_selector("#deleteEntryModal.show")
        page.click('[aria-controls="deletePassword"]')
        self.assertEqual(page.get_attribute("#deletePassword", "type"), "text")
        self.client.post(reverse("totp:team_member_role", args=[team.pk, member.pk]), {"role": "member"})
        with page.expect_event("load"):
            page.evaluate("window.dispatchEvent(new Event('online'))")
        self.assertEqual(page.get_attribute("#deleteEntryModal", "aria-hidden"), "true")
        self.assertEqual(page.locator(".trash-checkbox").count(), 0)
        self.assertEqual(TOTPEntry.all_objects.filter(team=team, is_deleted=True).count(), 2)

    def test_asset_sync_keeps_unaffected_checks_and_removes_controls_after_demotion(self):
        manager = self._open_entries().user
        owner = self.user_model.objects.create_user(username="asset_owner")
        team = Team.objects.create(owner=owner, name="Ops")
        team.memberships.create(user=owner, role="owner")
        manager_role = team.memberships.create(user=manager, role="admin")
        asset = TeamAsset.objects.create(team=team, name="Cloud")
        first, second = [
            TOTPEntry.objects.create(user=owner, team=team, name=name, secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"))
            for name in ("Mail", "Git")
        ]
        args = [team.pk, asset.pk]
        self.client.force_login(owner)
        page = self.page
        page.set_viewport_size({"width": 375, "height": 810})
        page.goto(reverse("totp:team_asset_detail", args=args))
        page.evaluate("window.originalBody = document.body")
        for entry in (first, second):
            page.check(f'#asset-assign input[value="{entry.pk}"]')
        page.focus(f'#asset-assign input[value="{second.pk}"]')
        self.client.post(reverse("totp:team_asset_assign_entries", args=args), {"entry_ids": [first.pk]})
        page.evaluate("window.dispatchEvent(new Event('online'))")
        page.wait_for_selector(f'#asset-remove input[value="{first.pk}"]')
        self.assertFalse(page.is_checked(f'#asset-remove input[value="{first.pk}"]'))
        self.assertTrue(page.is_checked(f'#asset-assign input[value="{second.pk}"]'))
        self.assertTrue(page.is_visible(f'#asset-assign input[value="{second.pk}"]:focus'))
        page.click('button[form="asset-assign"]')
        page.wait_for_selector(f'#asset-remove input[value="{second.pk}"]')
        self.assertTrue(page.evaluate("window.originalBody === document.body"))
        self.client.post(reverse("totp:team_member_role", args=[team.pk, manager_role.pk]), {"role": "member"})
        page.evaluate("window.dispatchEvent(new Event('online'))")
        page.wait_for_selector("[name=entry_ids]", state="detached")
        self.assertEqual(team.audits.filter(action="asset_changed").count(), 2)

    def test_trash_restore_submits_the_checked_action(self):
        entry = self._open_entries()
        entry.is_deleted = True
        entry.deleted_at = timezone.now()
        entry.save()
        page = self.page
        page.goto(self._absolute_url(reverse("accounts:reauth")))
        page.fill("#reauthPassword", "StrongPass123!")
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.click(".auth-submit-btn")
        page.goto(self._absolute_url(reverse("totp:trash")))
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.click(".restore-single-btn")
        self.assertTrue(TOTPEntry.objects.filter(pk=entry.pk).exists())

    def test_mobile_trash_filters_and_selection_survive_restore_confirmation(self):
        entry = self._open_entries()
        now = timezone.now()
        target, other, recent, unrelated = [
            TOTPEntry.all_objects.create(
                user=entry.user, name=name, secret_encrypted=entry.secret_encrypted,
                is_deleted=True, deleted_at=now - timezone.timedelta(days=age),
            )
            for name, age in (("GitHub 工作邮箱", 24), ("GitHub 个人邮箱", 26), ("GitHub 新账号", 2), ("GitLab", 25))
        ]
        page = self.page
        page.set_viewport_size({"width": 320, "height": 720})
        page.goto(reverse("totp:trash"))
        page.fill("#trashQuery", "GitHub")
        # 搜索未提交时，其他页面新增回收项不应让当前页面丢失草稿。
        TOTPEntry.all_objects.create(
            user=entry.user, name="Another", secret_encrypted=entry.secret_encrypted,
            is_deleted=True, deleted_at=timezone.now(),
        )
        page.evaluate("window.dispatchEvent(new Event('online'))")
        page.wait_for_selector("#trashUpdates")
        self.assertTrue(page.is_visible("#trashQuery:focus"))
        self.assertEqual(page.input_value("#trashQuery"), "GitHub")
        with page.expect_navigation():
            page.press("#trashQuery", "Enter")
        self.assertEqual(page.locator(".trash-checkbox").count(), 3)
        self.assertNotIn(unrelated.name, page.inner_text("#trashForm"))
        with page.expect_navigation():
            page.click("#trashExpiring")
        self.assertEqual(page.locator(".trash-checkbox").count(), 2)
        self.assertEqual(page.locator(f'.trash-checkbox[value="{recent.pk}"]').count(), 0)
        label = page.locator(f'.entry-name[title="{target.name}"]')
        self.assertEqual(label.text_content(), target.name)
        self.assertEqual(label.inner_text(), "GitHub\n工作邮箱")
        identity = page.locator(".token-identity").filter(has=label)
        self.assertEqual(identity.locator(".token-initial.bi-github").count(), 1)

        restore = page.locator(".trash-action-btn[value=restore]")
        self.assertTrue(restore.is_disabled())
        page.check("#trashSelectAll")
        page.click(".trash-action-btn[value=delete]")
        self.assertCountEqual(page.locator("#deleteSelection li span:first-child").all_text_contents(), [target.name, other.name])
        self.assertEqual(page.inner_text("#deleteSelection").count("未分组 · 删除于"), 2)
        page.click("#deleteEntryModal .btn-close")
        page.wait_for_selector("#deleteSelection li", state="detached")
        self.assertEqual(page.locator(".trash-checkbox:checked").count(), 2)
        page.uncheck(f'.trash-checkbox[value="{other.pk}"]')
        self.assertTrue(page.locator("#trashSelectAll").evaluate("el => el.indeterminate"))
        self.assertIn("1", page.inner_text("#trashCount"))
        with page.expect_navigation():
            restore.click()
        page.fill("#reauthPassword", "StrongPass123!")
        with page.expect_navigation():
            page.click(".auth-submit-btn")
        self.assertEqual(page.input_value("#trashQuery"), "GitHub")
        self.assertTrue(page.is_checked("#trashExpiring"))
        self.assertEqual(page.locator(".trash-checkbox:checked").input_value(), str(target.pk))
        self.assertTrue(page.is_visible('#trashForm [role="status"]'))
        self.assertFalse(TOTPEntry.objects.filter(pk=target.pk).exists())
        with page.expect_navigation():
            restore.click()
        self.assertTrue(TOTPEntry.objects.filter(pk=target.pk).exists())
        self.assertEqual(page.locator(".trash-checkbox").input_value(), str(other.pk))

    def test_refresh_masks_old_code_and_checks_before_copy(self):
        self._open_entries()
        page = self.page
        code = page.locator(".code-text").inner_text()
        self.assertRegex(code, r"^[0-9]{6}$")
        page.locator(".code-text").press("Enter")
        page.wait_for_function("window.__copiedTexts.length === 1")
        self.assertEqual(page.evaluate("window.__copiedText"), code)
        page.route("**/api/tokens/**", lambda route: route.fulfill(status=503, body=""))
        page.evaluate("""() => {
            const original = Date.now;
            Date.now = () => original() + 31000;
            document.querySelector('.copy-btn').click();
        }""")
        page.wait_for_selector('#refreshStatus[data-state="error"]')
        self.assertTrue(page.locator(".copy-btn").is_disabled())
        self.assertEqual(page.locator(".copy-btn .bi-check-lg").count(), 0)
        self.assertEqual(page.evaluate("window.__copiedTexts.length"), 1)
        self.assertEqual(page.locator(".code-text").inner_text(), "••••••")
        page.unroute("**/api/tokens/**")
        page.click("#refreshStatus")
        page.wait_for_selector(".copy-btn:enabled")
        page.evaluate("""() => {
            Object.defineProperty(document, 'hidden', {configurable: true, value: true});
            document.dispatchEvent(new Event('visibilitychange'));
        }""")
        self.assertEqual(page.locator(".code-text").get_attribute("data-code"), "")
        page.evaluate("delete document.hidden; document.dispatchEvent(new Event('visibilitychange'))")
        page.wait_for_selector(".copy-btn:enabled")

    def test_sync_retry_does_not_expose_codes_or_switch_spaces(self):
        entry = self._open_entries()
        page = self.page
        team = Team.objects.create(owner=entry.user, name="Other space")
        TeamMembership.objects.create(user=entry.user, team=team, role="owner")
        page.goto(self._absolute_url("/"))
        page.wait_for_selector(".copy-btn:enabled")
        other = self.context.new_page()
        other.goto(self._absolute_url(f"/?space=team:{team.pk}"))
        other.close()
        page.route("**/?space=personal", lambda route: route.fulfill(status=503, body=""))
        page.click("#manualRefreshBtn")
        page.wait_for_selector('#refreshStatus[data-state="error"]')
        self.assertEqual(page.get_attribute(".copy-btn", "data-code"), "")
        page.unroute("**/?space=personal")
        page.click("#refreshStatus")
        page.wait_for_selector(".copy-btn:enabled")
        self.assertEqual(page.input_value("#space"), "personal")
        self.assertEqual(page.inner_text(".entry-name"), entry.name)

    def test_two_sessions_sync_visible_rows_and_empty_team_without_manual_refresh(self):
        entry = self._open_entries()
        owner = self.user_model.objects.create_user(username="ops_owner")
        team = Team.objects.create(owner=owner, name="Ops")
        TeamMembership.objects.create(user=owner, team=team, role="owner")
        membership = TeamMembership.objects.create(user=entry.user, team=team, role="admin")
        other = self._new_context()
        self.addCleanup(other.close)
        phone = other.new_page()
        phone.set_viewport_size({"width": 390, "height": 780})
        phone.set_default_timeout(6000)
        self._login_via_form(phone, entry.user.username, "StrongPass123!")
        # 仅触发列表检查，不推进验证码时钟和网络超时计时器。
        phone.add_init_script("""
            const originalInterval = window.setInterval;
            window.setInterval = (callback, delay, ...args) => {
                if (delay === 15000 || delay === 10000) window.checkList = callback;
                return originalInterval(callback, delay, ...args);
            };
        """)
        phone.goto(self._absolute_url("/?space=personal"))
        phone.wait_for_selector(".copy-btn:enabled")

        def check_page():
            with phone.expect_response(lambda r: "x-list-revision" in r.request.headers) as response:
                phone.evaluate("window.checkList()")
            return response.value.status

        phone.evaluate("window.originalRow = document.querySelector('tr[data-id]')")
        self.assertEqual(check_page(), 204)
        self.assertTrue(phone.evaluate("window.originalRow === document.querySelector('tr[data-id]')"))
        self.page.click(".token-toggle")
        self.page.click(".rename-btn")
        self.page.fill("#renameNameInput", "New mail")
        self.page.click("#renameSubmitBtn")
        self.page.wait_for_selector('.entry-name:has-text("New mail")')
        self.assertEqual(check_page(), 200)
        phone.wait_for_selector('.entry-name:has-text("New mail")')
        phone.goto(self._absolute_url(f"/?space=team:{team.pk}&q=mail"))
        phone.wait_for_selector("tr.no-data")
        entry.shared_teams.add(team)
        self.assertEqual(check_page(), 200)
        phone.wait_for_selector(".copy-btn:enabled")
        self.assertFalse(phone.locator(".rename-btn").count())
        phone.evaluate("window.teamList = document.querySelector('#tbody')")
        entry.shared_teams.remove(team)
        phone.evaluate("window.teamList.dispatchEvent(new Event('refreshcodes'))")
        phone.wait_for_selector("tr.no-data")
        self.assertTrue(phone.evaluate("window.teamList?.isConnected"))
        # 搜索失败保留旧结果时，也不能中断权限检查。
        entry.shared_teams.add(team)
        self.assertEqual(check_page(), 200)
        phone.wait_for_selector(".copy-btn:enabled")
        phone.route("**/*q=missing*", lambda route: route.fulfill(status=503, body=""))
        with phone.expect_response(lambda response: response.status == 503):
            phone.fill("#q", "missing")
        phone.wait_for_selector(".token-panel[aria-busy]", state="detached")
        membership.delete()
        self.assertEqual(check_page(), 404)
        phone.wait_for_selector('tbody[data-space="personal"] .copy-btn:enabled')

    def test_open_team_share_dialog_closes_on_remote_revocation(self):
        entry = self._open_entries()
        team = Team.objects.create(owner=entry.user, name="Ops")
        team.memberships.create(user=entry.user, role="owner")
        entry.shared_teams.add(team)
        page = self.page
        page.goto(self._absolute_url("/?space=personal"))
        page.click(".token-toggle")
        page.click(".team-share-btn")
        page.fill("#reauthPassword", "StrongPass123!")
        page.click(".auth-submit-btn")
        page.wait_for_selector("#teamShareModal.show")
        self.assertEqual(page.input_value("#teamShareModal [name=version]"), entry.updated_at.isoformat())
        self.assertEqual(page.get_attribute("#teamShareModal [type=submit]", "value"), "revoke")
        entry.shared_teams.remove(team)
        page.evaluate("window.dispatchEvent(new Event('online'))")
        page.wait_for_selector("#teamShareModal.show", state="detached")
        page.wait_for_selector('.team-share-btn[data-shared=""]', state="attached")
        page.wait_for_selector(".copy-btn:enabled")

    def test_share_and_revoke_keep_search_and_unrelated_rows(self):
        entry = self._open_entries()
        team = Team.objects.create(owner=entry.user, name="Ops")
        team.memberships.create(user=entry.user, role="owner")
        other = TOTPEntry.objects.create(
            user=entry.user, name="Mail B", secret_encrypted=entry.secret_encrypted,
        )
        page = self.page
        page.goto(self._absolute_url("/?space=personal&q=Mail"))
        row = page.locator(f'tr[data-id="{entry.pk}"]')
        row.locator(".token-toggle").click()
        row.locator(".team-share-btn").click()
        page.fill("#reauthPassword", "StrongPass123!")
        page.click(".auth-submit-btn")
        page.wait_for_selector("#teamShareModal.show")
        page.locator(f'tr[data-id="{other.pk}"]').evaluate("row => window.otherRow = row")
        page.click("#teamShareModal [type=submit]")
        row.locator(".shared-count").wait_for()
        self.assertTrue(entry.shared_teams.filter(pk=team.pk).exists())
        row.locator(".token-toggle").click()
        row.locator(".team-share-btn").click()
        page.click("#teamShareModal [value=revoke]")
        row.locator(".shared-count").wait_for(state="detached")
        self.assertFalse(entry.shared_teams.exists())
        self.assertTrue(page.evaluate("window.otherRow?.isConnected"))
        self.assertEqual(page.input_value("#q"), "Mail")

    def test_single_update_reuses_visible_rows_and_valid_codes(self):
        first = self._open_entries()
        second = TOTPEntry.objects.create(
            user=first.user, name="Other mail", secret_encrypted=first.secret_encrypted,
        )
        page = self.page
        # 固定本轮剩余时间，避免恰好跨周期时正常的整批刷新干扰断言。
        page.route("**/api/tokens/**", lambda route: route.fulfill(json={
            "remaining_ms": 30000,
            "items": [{"id": entry.pk, "code": "123456"} for entry in (first, second)],
        }))
        page.reload()
        page.wait_for_selector(".copy-btn:enabled")
        page.evaluate("window.oldRow = document.querySelector('tr[data-id]')")
        first.name = "Changed"
        first.save()
        with page.expect_request("**/api/tokens/**") as codes:
            page.click("#manualRefreshBtn")
        self.assertEqual(codes.value.url.split("ids=")[1].split("&")[0], str(first.pk))
        page.locator(".entry-name").filter(has_text="Changed").wait_for()
        self.assertTrue(page.evaluate("window.oldRow === document.querySelector('tr[data-id]')"))
        self.assertEqual(page.locator("tr[data-id]").first.get_attribute("data-id"), str(second.pk))

    def test_resume_keeps_unchanged_rows_and_refreshes_codes(self):
        self._open_entries()
        page = self.page
        page.click(".token-toggle")
        page.evaluate("""() => {
            window.firstRow = document.querySelector('tr[data-id]');
            Object.defineProperty(document, 'hidden', {configurable: true, value: true});
            document.dispatchEvent(new Event('visibilitychange'));
        }""")
        self.assertTrue(page.locator(".copy-btn").is_disabled())
        with page.expect_response(lambda r: "x-list-revision" in r.request.headers) as reply:
            page.evaluate("delete document.hidden; document.dispatchEvent(new Event('visibilitychange'))")
        self.assertEqual(reply.value.status, 204)
        page.wait_for_selector(".copy-btn:enabled")
        self.assertTrue(page.evaluate("window.firstRow === document.querySelector('tr.is-open')"))

    def test_resume_completes_interrupted_search(self):
        self._open_entries()
        page = self.page
        page.evaluate("""() => {
            const q = document.querySelector('#q');
            q.value = 'missing';
            q.dispatchEvent(new Event('input'));
            Object.defineProperty(document, 'hidden', {configurable: true, value: true});
            document.dispatchEvent(new Event('visibilitychange'));
            delete document.hidden;
            document.dispatchEvent(new Event('visibilitychange'));
        }""")
        page.wait_for_selector("tr.no-data")
        self.assertIn("q=missing", page.url)

    def test_sync_after_resume_manual_refresh_and_reconnect(self):
        entry = self._open_entries()
        page = self.page
        page.evaluate("""() => {
            Object.defineProperty(document, 'hidden', {configurable: true, value: true});
            document.dispatchEvent(new Event('visibilitychange'));
        }""")
        entry.name = "Updated elsewhere"
        entry.save()
        page.evaluate("delete document.hidden; document.dispatchEvent(new Event('visibilitychange'))")
        page.wait_for_selector('.entry-name:has-text("Updated elsewhere")')
        page.wait_for_selector(".copy-btn:enabled")
        entry.is_deleted = True
        entry.save()
        page.click("#manualRefreshBtn")
        page.wait_for_selector("tr.no-data")
        self.assertEqual(page.locator('.copy-btn').count(), 0)
        entry.is_deleted = False
        entry.save()
        page.evaluate("window.dispatchEvent(new Event('online'))")
        page.wait_for_selector(".copy-btn:enabled")
        self.assertEqual(page.locator(".entry-name").inner_text(), "Updated\nelsewhere")
        self.assertEqual(page.locator(".entry-name").text_content(), entry.name)

    def test_backup_password_toggles_are_independent_and_reset_on_close(self):
        self._open_entries()
        page = self.page
        page.set_viewport_size({"width": 320, "height": 568})
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.evaluate("new bootstrap.Modal(document.getElementById('exportEncryptedModal')).show()")
        page.fill("#reauthPassword", "StrongPass123!")
        page.click(".auth-submit-btn")
        page.wait_for_selector("#exportEncryptedModal.show")
        first = page.locator("#exportPassword")
        second = page.locator("#exportPasswordAgain")
        first.fill("backup test")
        second.fill("backup test")
        page.click('[aria-controls="exportPassword"]')
        self.assertEqual(first.get_attribute("type"), "text")
        self.assertEqual(second.get_attribute("type"), "password")
        page.click('[aria-controls="exportPasswordAgain"]')
        self.assertEqual(second.get_attribute("type"), "text")
        self.assertTrue(second.evaluate("field => field.checkValidity()"))
        page.click("#exportEncryptedModal .btn-close")
        page.wait_for_function("document.getElementById('exportPassword').value === ''")
        for field in (first, second):
            self.assertEqual(field.get_attribute("type"), "password")
            self.assertEqual(field.input_value(), "")

    def test_reauth_precedes_file_choice_and_import_can_complete(self):
        self._open_entries()
        page = self.page
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.evaluate("new bootstrap.Modal(document.getElementById('importModal')).show()")
        page.fill("#reauthPassword", "StrongPass123!")
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.click(".auth-submit-btn")
        page.wait_for_selector("#importModal.show")
        page.click('label[for="importModeFile"]')
        self.assertTrue(page.is_checked("#importModeFile"))
        package = encrypt_backup(b"JBSWY3DPEHPK3PXP|Restored|Work", "test backup")
        page.set_input_files("#importFileInput", {
            "name": "backup.json", "mimeType": "application/json",
            "buffer": json.dumps(package).encode(),
        })
        page.fill("#backupPassword", "test backup")
        page.click('[aria-controls="backupPassword"]')
        self.assertEqual(page.get_attribute("#backupPassword", "type"), "text")
        page.click("#importPreviewBtn")
        page.wait_for_selector("#importPreviewBody tr")
        self.assertEqual(page.get_attribute("#backupPassword", "type"), "password")
        self.assertEqual(page.input_value("#backupPassword"), "")
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.click("#importApplyBtn")
        self.assertEqual(TOTPEntry.objects.get(name="Restored").group.name, "Work")

    @override_settings(EXTERNAL_TOOL_ENABLED=True)
    def test_quick_tool_removes_secret_from_history_without_dropping_options(self):
        page = self.page
        url = self._absolute_url(reverse("totp:external_totp_tool"))
        page.goto(url + "?secret=TEST&digits=8")
        self.assertEqual(page.url, url + "?digits=8")
        self.assertEqual(page.input_value('[name="digits"]'), "8")

    def test_tool_invalidates_result_when_input_changes(self):
        cache.clear()
        page = self.page
        page.goto(self._absolute_url(reverse("totp:external_totp_tool")))
        page.fill("#secret-input", "JBSWY3DPEHPK3PXP")
        page.click("#totp-form button[type=submit]")
        page.wait_for_selector("#copy-btn:enabled")
        self.assertRegex(page.text_content("#otp-code"), r"^[0-9]{6}$")
        page.click("#otp-code")
        self.assertEqual(page.evaluate("window.__copiedTexts"), [page.text_content("#otp-code")])
        page.fill("#secret-input", "another")
        self.assertTrue(page.locator("#copy-btn").is_disabled())
        self.assertEqual(page.locator("#otp-code").text_content(), "••••••")
        page.click("#totp-form button[type=reset]")
        self.assertEqual(page.input_value("#secret-input"), "")

    @override_settings(EXTERNAL_TOOL_ENABLED=True)
    def test_quick_tool_mobile_copy_and_reset(self):
        cache.clear()
        page = self.page
        page.set_viewport_size({"width": 320, "height": 568})
        page.goto(self._absolute_url(reverse("totp:external_totp_tool")))
        page.select_option("#digits-input", "8")
        page.select_option("#period-input", "120")
        field = page.locator("#secret-input")
        toggle = page.locator('[aria-controls="secret-input"]')
        field.fill("JBSWY3DPEHPK3PXP")
        self.assertEqual(field.get_attribute("type"), "password")
        self.assertEqual(toggle.get_attribute("aria-label"), "显示密钥")
        toggle.click()
        self.assertEqual(field.get_attribute("type"), "text")
        self.assertEqual(toggle.get_attribute("aria-label"), "隐藏密钥")
        self.assertEqual(toggle.get_attribute("aria-pressed"), "true")
        page.click("#refresh-btn")
        page.wait_for_selector("#copy-btn:enabled")
        self.assertEqual(field.get_attribute("type"), "password")
        self.assertEqual(toggle.get_attribute("aria-pressed"), "false")
        code = page.text_content("#otp-code")
        self.assertRegex(code, r"^\d{8}$")
        self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        page.click("#copy-btn")
        # 测试环境会拦截 CDN 字体，图标状态由元素的类名表示。
        page.wait_for_selector("#copy-btn .bi-check-lg", state="attached")
        self.assertEqual(page.evaluate("window.__copiedText"), code)
        toggle.click()
        page.click("#totp-form button[type=reset]")
        self.assertEqual(field.input_value(), "")
        self.assertEqual(field.get_attribute("type"), "password")
        self.assertTrue(page.is_disabled("#copy-btn"))
        self.assertEqual(page.locator("#copy-btn .bi-check-lg").count(), 0)
        self.assertEqual(page.text_content("#otp-code"), "••••••")
        self.assertEqual(page.input_value("#period-input"), "30")
        self.assertEqual(page.inner_text("#quickStatus"), "等待生成")

    @override_settings(EXTERNAL_TOOL_ENABLED=True)
    def test_quick_tool_retries_only_expired_result_and_rejects_wrong_options(self):
        page = self.page
        attempts = []

        def reply(route):
            attempts.append(route.request.method)
            route.fulfill(json={
                "ok": True, "code": "123456", "digits": 6, "period": 30,
                "remaining_ms": 0.01 if len(attempts) == 1 else 25000,
                "timestamp": int(timezone.now().timestamp()),
            })

        page.route("**" + reverse("totp:external_totp"), reply)
        page.goto(reverse("totp:external_totp_tool"))
        page.get_by_text("本站计算", exact=True).click()
        page.fill("#secret-input", "TESTINPUT")
        page.click("#refresh-btn")
        page.wait_for_selector("#copy-btn:enabled")
        self.assertEqual(attempts, ["POST", "POST"])
        self.assertEqual(page.inner_text("#quickStatus"), "自动刷新")
        page.select_option("#period-input", "60")
        self.assertTrue(page.is_disabled("#copy-btn"))
        page.click("#refresh-btn")
        page.wait_for_selector("#form-alert:not(.d-none)")
        self.assertEqual(len(attempts), 3)
        self.assertTrue(page.is_disabled("#copy-btn"))
        self.assertEqual(page.inner_text("#quickStatus"), "生成失败")
        self.assertEqual(page.text_content("#otp-code"), "••••••")

    def test_offline_file_generates_expected_code_and_clears_page(self):
        self._open_entries()
        page = self.page
        page.goto(self._absolute_url(reverse("accounts:reauth")))
        page.fill("#reauthPassword", "StrongPass123!")
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.click(".auth-submit-btn")
        html = self.context.request.get(self._absolute_url(reverse("totp:export_offline"))).text()
        page.route("**/offline-demo", lambda route: route.fulfill(
            status=200, content_type="text/html; charset=utf-8", body=html
        ))
        page.add_init_script("Date.now = () => 1234567890000")
        page.goto(self._absolute_url("/offline-demo"))
        page.wait_for_selector('[data-role="copy"]:enabled')
        expected, _ = totp_code_base32("JBSWY3DPEHPK3PXP", timestamp=1234567890)
        self.assertEqual(page.locator(".offline-code").text_content(), expected)
        self.assertEqual(page.locator("#entries-data").count(), 0)
        page.click("#destroyBtn")
        page.click("#app-confirm-ok")
        page.wait_for_selector(".offline-code", state="detached")
        self.assertTrue(page.locator("#destroyBtn").is_disabled())

    def test_link_expiry_hides_code_without_consuming_another_view(self):
        entry = self._open_entries()
        token = "browser-expiry"
        link = OneTimeLink.objects.create(
            entry=entry, created_by=entry.user, token_hash=hashlib.sha256(token.encode()).hexdigest(),
            expires_at=timezone.now() + timezone.timedelta(minutes=10), max_views=2,
        )
        page = self.page
        # 固定剩余时间，避免正好跨过时间窗口时把提前刷新当成已到期刷新。
        with patch("totp.views_sharing.totp_code_base32", return_value=("123456", 30)):
            page.goto(self._absolute_url(reverse("totp:one_time_view", args=[token])))
        page.click("#reloadLinkBtn")
        page.wait_for_selector("#appConfirmModal.show")
        self.assertIn("扣除 1 次", page.inner_text("#appConfirmMessage"))
        page.click("#appConfirmCancelBtn")
        page.wait_for_selector("#reloadLinkBtn:focus")
        self.assertEqual(page.locator("#oneTimeCode").text_content(), "123456")
        page.evaluate("""() => {
            navigator.clipboard.writeText = () => new Promise(resolve => window.finishCopy = resolve);
            document.getElementById('copyOneTimeCode').click();
            const original = Date.now;
            Date.now = () => original() + 31000;
            document.dispatchEvent(new Event('visibilitychange'));
        }""")
        self.assertEqual(page.locator("#oneTimeCode").inner_text(), "••••••")
        self.assertTrue(page.locator("#copyOneTimeCode").is_disabled())
        page.evaluate("window.finishCopy?.()")
        self.assertNotIn("已复制", page.inner_text("#copyOneTimeCode"))
        self.assertTrue(page.is_enabled("#reloadLinkBtn"))
        page.evaluate("""() => {
            const original = Date.now;
            Date.now = () => original() + 600000;
            document.dispatchEvent(new Event('visibilitychange'));
        }""")
        self.assertTrue(page.is_disabled("#reloadLinkBtn"))
        self.assertIn("分享链接已过期", page.inner_text("#oneTimeCountdown"))
        link.refresh_from_db()
        self.assertEqual(link.view_count, 1)

    @override_settings(
        EXTERNAL_TOOL_ENABLED=True,
        EXTERNAL_TOTP_RATE_LIMIT=3,
        EXTERNAL_TOTP_RATE_LIMIT_LONG=3,
        EXTERNAL_TOTP_RATE_WINDOW_SECONDS=60,
        EXTERNAL_TOTP_RATE_WINDOW_SECONDS_LONG=60,
    )
    def test_external_totp_browser_flow_blocks_abusive_requests(self):
        cache.clear()
        self.page.goto(
            self._absolute_url(reverse("totp:external_totp_tool")),
            wait_until="domcontentloaded",
        )
        statuses = self.page.evaluate(
            """
            async (url) => {
              const results = [];
              for (let i = 0; i < 4; i += 1) {
                const response = await fetch(url, {
                  method: 'POST',
                  headers: { 'Content-Type': 'application/json' },
                  body: JSON.stringify({ secret: 'JBSWY3DPEHPK3PXP' }),
                });
                results.push(response.status);
              }
              return results;
            }
            """,
            self._absolute_url(reverse("totp:external_totp")),
        )
        self.assertEqual(statuses[:3], [200, 200, 200])
        self.assertEqual(statuses[3], 429)

    def test_share_link_modal_browser_flow_displays_copyable_url(self):
        user = self.user_model.objects.create_user(
            username="browser_share_owner",
            password="StrongPass123!",
            email="browser-share-owner@example.com",
        )
        entry = TOTPEntry.objects.create(
            user=user,
            name="Browser Share Entry",
            secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )

        self._login_via_form(self.page, "browser_share_owner", "StrongPass123!")
        self.page.goto(self._absolute_url(reverse("totp:list")), wait_until="domcontentloaded")
        code_locator = self.page.locator(f"tr[data-id='{entry.id}'] .code-text")
        self.page.wait_for_function(
            "(entryId) => { const el = document.querySelector(`tr[data-id='${entryId}'] .code-text`); return !!el && el.textContent.trim() !== '••••••'; }",
            arg=entry.id,
        )
        original_code = code_locator.text_content().strip()
        self.assertRegex(original_code, r"^\d{6}$")

        self.page.locator(f"tr[data-id='{entry.id}'] .token-toggle").click()
        self.page.locator(f"button.share-link-btn[data-entry-id='{entry.id}']").click()
        self.page.locator("#shareLinkModal.show").wait_for()
        self.assertEqual(
            self.page.locator("#shareLinkEntryLabel").text_content().strip(),
            "Browser Share Entry",
        )

        self.page.select_option("#shareLinkDuration", "30")
        self.page.select_option("#shareLinkMaxViews", "4")
        self.page.fill("#shareLinkNote", "browser regression note")
        with self.page.expect_response(self._absolute_url(reverse("totp:one_time_create", args=[entry.pk]))):
            self.page.locator("#shareLinkSubmitBtn").click()

        self.page.locator("#shareLinkResult:not(.d-none)").wait_for()
        share_url = self.page.locator("#shareLinkUrl").input_value().strip()
        self.assertRegex(share_url, rf"^{re.escape(self.live_server_url)}/s/")
        self.assertEqual(
            self.page.evaluate("() => window.__copiedText"),
            share_url,
        )
        self.assertIn("分享链接已生成", self.page.locator("#shareLinkResult").text_content())
        self.page.wait_for_function(
            "(entryId) => { const el = document.querySelector(`tr[data-id='${entryId}'] .code-text`); return !!el && el.textContent.trim() !== '••••••'; }",
            arg=entry.id,
        )
        self.assertRegex(code_locator.text_content().strip(), r"^\d{6}$")

        self.page.locator("#shareLinkCopyBtn").click()
        self.page.wait_for_function(
            "() => document.querySelector('#shareLinkCopyBtn').textContent.includes('已复制')"
        )
        self.assertGreaterEqual(self.page.evaluate("() => window.__copiedTexts.length"), 2)

    def test_expired_share_link_browser_flow_shows_invalid_state(self):
        owner = self.user_model.objects.create_user(
            username="browser_expired_owner",
            password="StrongPass123!",
            email="browser-expired-owner@example.com",
        )
        entry = TOTPEntry.objects.create(
            user=owner,
            name="Expired Browser Entry",
            secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )
        token = "expired-browser-token"
        OneTimeLink.objects.create(
            entry=entry,
            created_by=owner,
            token_hash=hashlib.sha256(token.encode()).hexdigest(),
            expires_at=timezone.now() - timezone.timedelta(minutes=5),
            max_views=1,
        )

        response = self.page.goto(
            self._absolute_url(reverse("totp:one_time_view", args=[token])),
            wait_until="domcontentloaded",
        )

        self.assertIsNotNone(response)
        self.assertEqual(response.status, 410)
        body_text = self.page.locator("body").text_content()
        self.assertIn("链接已过期", body_text)
        self.assertNotIn("当前验证码", body_text)

    @override_settings(GOOGLE_CLIENT_ID="test-web.apps.googleusercontent.com")
    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_google_onetap_browser_flow_creates_session(self, verify_mock):
        verify_mock.return_value = {
            "email": "browser-google@example.com",
            "email_verified": True,
            "name": "Browser Google User",
            "sub": "browser-google-sub",
        }

        self._mock_google_sdk()
        target = reverse("accounts:profile") + "?from=login&tab=profile"
        self.page.goto(self._absolute_url(reverse("accounts:login", query={"next": target})))
        self.page.wait_for_function("window.prompted === true")
        self.assertEqual(self.page.evaluate("window.googleConfig.client_id"), "test-web.apps.googleusercontent.com")
        with self.page.expect_navigation(wait_until="domcontentloaded"):
            self.page.locator("#googleButton button").click()
            self._slide(self.page)
        self.assertEqual(self.page.url, self._absolute_url(target))
        self.assertEqual(self.page.locator("#id_email").input_value().strip(), "browser-google@example.com")
        verify_mock.assert_called_once()

        # 退出后只展示按钮，不自动弹出 One Tap。
        self.page.locator("#navbarLogoutButton").click()
        self.page.locator("#appConfirmOkBtn").click()
        self.page.locator("#googleButton button").wait_for()
        self.assertTrue(self.page.evaluate("window.autoSelectDisabled && !window.prompted"))

    def _mock_google_sdk(self, *, include_popup=False, page=None):
        browser = self.context if include_popup else (page or self.page)
        browser.route("https://accounts.google.com/gsi/client", lambda route: route.fulfill(
            content_type="application/javascript",
            body="""
                window.google = { accounts: { id: {
                    initialize(config) { window.googleConfig = config; },
                    renderButton(node, options) {
                        const button = document.createElement("button");
                        button.textContent = options.text;
                        button.onclick = () => window.googleConfig.callback({
                            credential: window.googleConfig.nonce || "fake-google-credential"
                        });
                        node.append(button);
                    },
                    prompt() { window.prompted = true; },
                    cancel() {},
                    disableAutoSelect() { window.autoSelectDisabled = true; }
                } } };
            """,
        ))

    @override_settings(GOOGLE_CLIENT_ID="test-web.apps.googleusercontent.com")
    def test_google_button_keeps_both_edges_after_resizing(self):
        page = self.page
        # 官方按钮在 iframe 内两侧各预留 10px，外层用负边距将可见部分对齐表单。
        page.route("https://accounts.google.com/gsi/client", lambda route: route.fulfill(
            content_type="application/javascript",
            body="""
                window.google = {accounts: {id: {
                    initialize() {}, prompt() {},
                    renderButton(node, {width}) {
                        const wrap = document.createElement('div');
                        wrap.style.width = width + 'px';
                        const frame = document.createElement('iframe');
                        frame.style.cssText = 'display:block; height:44px; margin:-2px -10px';
                        frame.style.width = (width + 20) + 'px';
                        wrap.append(frame);
                        node.append(wrap);
                    }
                }}};
            """,
        ))
        for name in ("login", "signup"):
            page.goto(reverse("accounts:" + name))
            for width, theme in ((1440, "light"), (320, "dark"), (390, "light")):
                with self.subTest(page=name, width=width, theme=theme):
                    page.emulate_media(color_scheme=theme)
                    page.set_viewport_size({"width": width, "height": 900})
                    page.wait_for_function("""() => {
                        const button = document.querySelector('#googleButton');
                        return button.firstElementChild?.offsetWidth === button.clientWidth;
                    }""")
                    button = page.locator("#googleButton").bounding_box()
                    iframe = page.locator("#googleButton iframe")
                    frame = iframe.bounding_box()
                    self.assertAlmostEqual(frame["x"] + 10, button["x"], delta=1)
                    self.assertAlmostEqual(frame["width"] - 20, button["width"], delta=1)
                    self.assertEqual(iframe.evaluate("el => getComputedStyle(el).colorScheme"), "light")

    @override_settings(GOOGLE_CLIENT_ID="test-web.apps.googleusercontent.com")
    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_google_team_batch_delete_requires_fresh_confirmation(self, verify_mock):
        self._mock_google_sdk(include_popup=True)
        claims = {"email": "team@example.org", "email_verified": True, "sub": "google-admin"}
        verify_mock.side_effect = lambda credential, *_: dict(claims, nonce=credential)
        page = self.page
        page.goto(reverse("accounts:login"))
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.click("#googleButton button")
            self._slide(page)
        user = self.user_model.objects.get(email=claims["email"])
        for name in ("Design", "Sales"):
            team = Team.objects.create(owner=user, name=name)
            TeamMembership.objects.create(team=team, user=user, role="owner")
            TOTPEntry.all_objects.create(
                user=user, team=team, name="Mail", secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
                is_deleted=True, deleted_at=timezone.now(),
            )
        page.goto(reverse("totp:trash") + "?space=team")
        page.check("#trashSelectAll")
        page.click(".trash-action-btn[value=delete]")
        self.assertCountEqual(page.locator("#deleteSelection .entry-space-badge").all_text_contents(), ["Design", "Sales"])
        self.assertEqual(page.locator("#deletePassword").count(), 0)
        self.assertEqual(page.locator("#deleteEntryModal [data-password-toggle]").count(), 0)
        with self.context.expect_page() as first:
            page.click("#deleteGoogle")
        first.value.wait_for_selector("#googleButton button")
        first.value.close()
        page.get_by_text("验证已取消", exact=False).wait_for()
        self.assertTrue(page.is_disabled("#deleteSubmit"))
        with self.context.expect_page() as retry:
            page.click("#deleteGoogle")
        retry.value.click("#googleButton button")
        page.wait_for_selector("#deleteSubmit:enabled")
        self.assertEqual(TOTPEntry.all_objects.filter(user=user).count(), 2)
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.click("#deleteSubmit")
        self.assertFalse(TOTPEntry.all_objects.filter(user=user).exists())

    @override_settings(GOOGLE_CLIENT_ID="test-web.apps.googleusercontent.com")
    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_mobile_password_account_links_google_and_can_sign_in_again(self, verify_mock):
        user = self.user_model.objects.create_user(
            username="link-user", email="link@example.org", password="StrongPass123!"
        )
        page = self.page
        page.set_viewport_size({"width": 360, "height": 740})
        self._mock_google_sdk()
        self._login_via_form(page, user.username, "StrongPass123!")
        page.goto(reverse("accounts:profile"))
        page.get_by_role("link", name="绑定 Google 账号").click()
        page.fill("#reauthPassword", "StrongPass123!")
        page.click(".auth-submit-btn")
        button = page.locator("#googleButton button")
        button.wait_for()
        self.assertFalse(page.evaluate("!!window.prompted"))
        self.assertLessEqual(page.evaluate("document.documentElement.scrollWidth"), 360)
        claims = {"sub": "linked-id", "email": user.email, "email_verified": True}
        verify_mock.side_effect = lambda credential, *_: dict(claims, nonce=credential)
        button.click()
        page.wait_for_url(self._absolute_url(reverse("accounts:profile", fragment="googleLogin")))
        self.assertEqual(page.locator("#googleLogin h3 span").inner_text(), "已绑定")
        self.assertEqual(GoogleIdentity.objects.get(user=user).sub, claims["sub"])
        self.assertNotIn(claims["sub"], page.content())
        page.click(".navbar-toggler")
        page.click("#navbarLogoutButton")
        page.click("#appConfirmOkBtn")
        button.wait_for()
        with page.expect_navigation(wait_until="domcontentloaded"):
            button.click()
            self._slide(page)
        self.assertEqual(page.url, self._absolute_url("/"))
        self.assertEqual(self.user_model.objects.count(), 1)
        self.assertFalse(AuthAudit.objects.get(action="login", method="google", user=user).metadata["created"])
        target = reverse("accounts:profile") + "#googleLogin"
        page.goto(reverse("accounts:reauth") + "?next=" + target.replace("#", "%23"))
        self.assertEqual(page.locator("#googleAuth").count(), 0)
        page.fill("#reauthPassword", "wrong")
        page.click(".auth-submit-btn")
        page.get_by_text("密码错误，请重新输入。").wait_for()
        self.assertFalse(AuthAudit.objects.filter(action="reauth", method="password", status="success").exists())
        page.fill("#reauthPassword", "StrongPass123!")
        page.click(".auth-submit-btn")
        page.wait_for_url(self._absolute_url(target))
        self.assertTrue(AuthAudit.objects.filter(user=user, action="reauth", method="password", status="success").exists())

    @override_settings(GOOGLE_CLIENT_ID="test-web.apps.googleusercontent.com")
    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_expired_google_link_restarts_with_fresh_password(self, verify):
        user = self.user_model.objects.create_user(username="link", email="link@example.org", password="StrongPass123!")
        self._mock_google_sdk()
        page = self.page
        self._login_via_form(page, user.username, "StrongPass123!")
        start = reverse("accounts:reauth") + "?link=google"
        page.goto(start)
        page.fill("#reauthPassword", "StrongPass123!")
        page.click(".auth-submit-btn")
        page.locator("#googleButton button").wait_for()
        CaptchaState.objects.update(expires_at=timezone.now())
        verify.side_effect = lambda nonce, *_: dict(email=user.email, sub="subject", email_verified=True, nonce=nonce)
        page.click("#googleButton button")
        page.get_by_role("button", name="重新验证").wait_for()
        self.assertFalse(page.locator("#googleButton").is_visible())
        page.click("#googleRetry")
        page.wait_for_url(self._absolute_url(start))
        self.assertEqual(page.input_value("#reauthPassword"), "")
        self.assertFalse(GoogleIdentity.objects.exists())

    @override_settings(GOOGLE_CLIENT_ID="test-web.apps.googleusercontent.com")
    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_google_replace_and_unlink(self, verify_mock):
        user = self.user_model.objects.create_user(
            username="binding-user", email="contact@example.org", password="StrongPass123!"
        )
        GoogleIdentity.objects.create(user=user, sub="original-id")
        self._mock_google_sdk()
        page = self.page
        page.set_viewport_size({"width": 1280, "height": 860})
        self._login_via_form(page, user.username, "StrongPass123!")
        page.goto(reverse("accounts:profile"))
        page.get_by_role("link", name="更换绑定").click()
        self.user_model.objects.create_user(username="taken", email="taken@example.org")
        page.fill("#newGoogleEmail", "taken@example.org")
        page.fill("#reauthPassword", "StrongPass123!")
        page.click(".auth-submit-btn")
        verify_mock.side_effect = lambda nonce, *_: {
            "email": "taken@example.org", "email_verified": True, "sub": "unavailable", "nonce": nonce,
        }
        page.click("#googleButton button")
        page.get_by_text("原绑定未变", exact=False).wait_for()
        self.assertFalse(page.locator("#googleButton").is_visible())
        self.assertEqual(GoogleIdentity.objects.get(user=user).sub, "original-id")
        page.get_by_role("link", name="修改新邮箱").click()
        self.assertEqual(page.input_value("#reauthPassword"), "")
        page.fill("#newGoogleEmail", "new@example.org")
        page.fill("#reauthPassword", "StrongPass123!")
        page.click(".auth-submit-btn")
        button = page.locator("#googleButton button")
        button.wait_for()
        claims = {"email": "wrong@example.org", "sub": "different-id", "email_verified": True}
        verify_mock.side_effect = lambda credential, *_: dict(claims, nonce=credential)
        button.click()
        page.get_by_text("请选择刚才填写的新 Google 邮箱。").wait_for()
        self.assertEqual(GoogleIdentity.objects.get(user=user).sub, "original-id")
        claims.update(email="new@example.org", sub="new-id")
        button.click()
        page.wait_for_url(self._absolute_url(reverse("accounts:profile")))
        self.assertEqual(GoogleIdentity.objects.get(user=user).sub, "new-id")
        page.set_viewport_size({"width": 360, "height": 740})
        page.get_by_role("link", name="解绑", exact=True).click()
        self.assertLessEqual(page.evaluate("document.documentElement.scrollWidth"), 360)
        page.fill("#reauthPassword", "incorrect")
        page.click(".auth-submit-btn")
        page.get_by_text("密码错误，请重新输入。").wait_for()
        self.assertEqual(GoogleIdentity.objects.get(user=user).sub, "new-id")
        page.fill("#reauthPassword", "StrongPass123!")
        page.click(".auth-submit-btn")
        page.wait_for_url(self._absolute_url(reverse("accounts:profile")))
        page.get_by_role("link", name="绑定 Google 账号").wait_for()
        self.assertFalse(GoogleIdentity.objects.exists())
        page.click(".navbar-toggler")
        page.click("#navbarLogoutButton")
        page.click("#appConfirmOkBtn")
        page.wait_for_url(self._absolute_url(reverse("accounts:login")) + "**")
        self._login_via_form(page, user.username, "StrongPass123!")

    @override_settings(GOOGLE_CLIENT_ID="test-web.apps.googleusercontent.com")
    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_google_replace_syncs_devices_and_switches_login(self, verify):
        user = self.user_model.objects.create_user(username="totp", email="old@example.org", password="TestPass123!")
        GoogleIdentity.objects.create(user=user, sub="old-id")
        team = Team.objects.create(owner=user, name="Shared")
        TeamMembership.objects.create(team=team, user=user, role="owner")
        entry = TOTPEntry.objects.create(user=user, name="Demo", secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"))
        profile = reverse("accounts:profile")
        desktop = self.page
        desktop.set_viewport_size({"width": 1440, "height": 900})
        mobile = self._new_context(viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True)
        observer = self._new_context()
        self.addCleanup(mobile.close)
        self.addCleanup(observer.close)
        phone, tablet = mobile.new_page(), observer.new_page()
        tablet.set_viewport_size({"width": 768, "height": 900})
        for page in (desktop, phone, tablet):
            page.set_default_timeout(7000)
            self._mock_google_sdk(page=page)

        def select_identity(name):
            verify.side_effect = lambda nonce, *_: {
                "email": name + "@example.org", "sub": name + "-id", "email_verified": True, "nonce": nonce,
            }

        def sign_in(page):
            page.click("#googleButton button")
            self._slide(page)
            page.wait_for_url(self._absolute_url(reverse("accounts:profile")))

        select_identity("old")
        for page in (desktop, phone):
            page.goto(reverse("accounts:login") + "?next=" + profile)
            sign_in(page)
        self._login_via_form(tablet, user.username, "TestPass123!")
        tablet.goto(profile)
        tablet.fill("#id_first_name", "未保存")
        version = tablet.get_attribute("#googleLogin", "data-binding-version")
        phone.get_by_role("link", name="更换绑定").tap()
        phone.fill("#newGoogleEmail", "new@example.org")
        phone.fill("#reauthPassword", "TestPass123!")
        phone.tap(".auth-submit-btn")
        phone.tap("#googleButton button")
        phone.get_by_text("这是当前绑定的账号", exact=False).wait_for()
        self.assertEqual(GoogleIdentity.objects.get(user=user).sub, "old-id")
        self.assertLessEqual(phone.evaluate("document.documentElement.scrollWidth"), 390)
        select_identity("new")
        phone.tap("#googleButton button")
        phone.wait_for_url(self._absolute_url(reverse("accounts:profile")))
        self.assertEqual(phone.input_value("#id_email"), user.email)
        self.assertEqual(GoogleIdentity.objects.get(user=user).sub, "new-id")

        # 从后台恢复时，旧 Google 会话必须退出，密码会话只刷新绑定状态。
        for page in (desktop, tablet):
            page.evaluate("window.dispatchEvent(new Event('online'))")
        desktop.wait_for_url(self._absolute_url(reverse("accounts:login")) + "**")
        self.assertEqual(desktop.locator("#profileUsername").count(), 0)
        tablet.wait_for_function("v => document.querySelector('#googleLogin').dataset.bindingVersion !== v", arg=version)
        tablet.get_by_role("alert").filter(has_text="其他页面或设备已更换 Google 绑定").wait_for()
        self.assertEqual(tablet.input_value("#id_first_name"), "未保存")
        select_identity("old")
        desktop.click("#googleButton button")
        self._slide(desktop)
        desktop.get_by_text("请选择当前绑定的 Google 账号", exact=False).wait_for()
        self.assertEqual(self.user_model.objects.count(), 1)
        select_identity("new")
        sign_in(desktop)
        self.assertEqual(desktop.input_value("#profileUsername"), user.username)
        self.assertEqual(desktop.input_value("#id_email"), user.email)
        self.assertEqual(GoogleIdentity.objects.get().user_id, user.pk)
        self.assertEqual(TOTPEntry.objects.get(pk=entry.pk).user_id, user.pk)
        self.assertTrue(TeamMembership.objects.filter(team=team, user=user, role="owner").exists())
        self.assertEqual(AuthAudit.objects.filter(method="google", action="login", user=user, status="success").count(), 3)

    @override_settings(GOOGLE_CLIENT_ID="test-web.apps.googleusercontent.com")
    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_google_unlink_syncs_open_devices_and_preserves_password_session(self, verify):
        user = self.user_model.objects.create_user(
            username="devices", password="StrongPass123!", email="devices@example.org"
        )
        GoogleIdentity.objects.create(user=user, sub="test-original")
        verify.return_value = {"sub": "test-original", "email": user.email, "email_verified": True}
        self._mock_google_sdk()
        profile = reverse("accounts:profile")
        desktop = self.page
        desktop.goto(reverse("accounts:login"))
        with desktop.expect_navigation(wait_until="domcontentloaded"):
            desktop.click("#googleButton button")
            self._slide(desktop)
        desktop.goto(profile)

        def password_device(width):
            context = self._new_context()
            self.addCleanup(context.close)
            page = context.new_page()
            page.set_viewport_size({"width": width, "height": 800})
            page.set_default_timeout(7000)
            self._login_via_form(page, user.username, "StrongPass123!")
            page.goto(profile)
            return page

        tablet = password_device(768)
        tablet.fill("#id_first_name", "未保存")
        phone = password_device(390)
        phone.get_by_role("link", name="解绑", exact=True).click()
        phone.fill("#reauthPassword", "StrongPass123!")
        phone.click(".auth-submit-btn")
        phone.get_by_role("link", name="绑定 Google 账号").wait_for()
        # 模拟设备恢复联网，立即执行正常的前台会话检查。
        for page in (desktop, tablet):
            page.evaluate("window.dispatchEvent(new Event('online'))")
        desktop.wait_for_url(self._absolute_url(reverse("accounts:login")) + "**")
        desktop.get_by_role("alert").filter(has_text="Google 绑定已变更，此设备已退出").wait_for()
        desktop.locator("#googleButton button").wait_for()
        self.assertTrue(desktop.evaluate("window.autoSelectDisabled && !window.prompted"))
        self.assertEqual(desktop.locator("#profileUsername").count(), 0)
        tablet.get_by_role("link", name="绑定 Google 账号").wait_for()
        self.assertEqual(tablet.input_value("#id_first_name"), "未保存")

    @override_settings(GOOGLE_CLIENT_ID="test-web.apps.googleusercontent.com")
    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_google_relink_clears_stale_list_and_requires_new_login(self, verify):
        user = self.user_model.objects.create_user(
            username="relinked", password="StrongPass123!", email="relinked@example.org"
        )
        original = GoogleIdentity.objects.create(user=user, sub="same-google")
        verify.return_value = {"sub": original.sub, "email": user.email, "email_verified": True}
        self._mock_google_sdk()
        page = self.page
        page.goto(reverse("accounts:login"))

        def google_login():
            with page.expect_navigation(wait_until="domcontentloaded"):
                page.click("#googleButton button")
                self._slide(page)
            page.locator("#tbody").wait_for(state="attached")

        google_login()
        # 另一端在本页下次同步前已解绑并重新绑定原账号。
        GoogleIdentity.objects.filter(user=user).delete()
        GoogleIdentity.objects.create(user=user, sub=original.sub)
        page.evaluate("window.dispatchEvent(new Event('online'))")
        page.wait_for_url(self._absolute_url(reverse("accounts:login")) + "**")
        self.assertEqual(page.locator("#tbody").count(), 0)
        page.get_by_role("alert").filter(has_text="Google 绑定已变更，此设备已退出").wait_for()
        page.locator("#googleButton button").wait_for()
        self.assertTrue(page.evaluate("window.autoSelectDisabled && !window.prompted"))
        google_login()
        self.assertEqual(self.user_model.objects.count(), 1)
        self.assertEqual(AuthAudit.objects.filter(user=user, method="google", action="login", status="success").count(), 2)

    @override_settings(GOOGLE_CLIENT_ID="test-web.apps.googleusercontent.com", CSRF_COOKIE_NAME="totp_test_csrf")
    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_google_signup_existing_password_account_guides_to_link_without_auto_binding(self, verify):
        self._mock_google_sdk()
        # 同一主机上另一个开发站点的默认 Cookie 不能覆盖本站拼图的令牌。
        self.context.add_cookies([{"name": "csrftoken", "value": "x" * 32, "url": self.live_server_url}])
        user = self.user_model.objects.create_user(
            username="existing", email="existing@example.org", password="StrongPass123!"
        )
        verify.return_value = {"email": user.email, "email_verified": True, "sub": "not-yet-linked"}
        page = self.page
        page.set_viewport_size({"width": 360, "height": 740})
        page.goto(reverse("accounts:signup"))
        page.click("#googleButton button")
        self._slide(page)
        page.get_by_role("link", name="用密码登录并前往绑定").click()
        page.get_by_role("link", name="返回普通登录").wait_for()
        self.assertEqual(page.locator("#googleAuth").count(), 0)
        self.assertFalse(page.evaluate("!!window.prompted"))
        self.assertNotIn(user.email, page.url)
        page.fill("#loginUsername", user.username)
        page.fill("#loginPassword", "StrongPass123!")
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.click(".auth-submit-btn")
            self._slide(page)
        page.get_by_role("link", name="绑定 Google 账号").wait_for()
        self.assertTrue(page.url.endswith(reverse("accounts:profile") + "#googleLogin"))
        self.assertFalse(GoogleIdentity.objects.exists())
        self.assertEqual(self.user_model.objects.count(), 1)

    @override_settings(GOOGLE_CLIENT_ID="test-web.apps.googleusercontent.com")
    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_google_signup_retry_and_reauth(self, verify_mock):
        self._mock_google_sdk()
        claims = {"email": "new@gmail.com", "email_verified": True, "sub": "google-user"}
        verify_mock.side_effect = [ValueError("expired"), claims]
        self.page.goto(self._absolute_url(reverse("accounts:signup")))
        button = self.page.locator("#googleButton button")
        button.click()
        self._slide(self.page)
        self.page.get_by_text("Google 凭证无效或已过期", exact=False).wait_for()
        with self.page.expect_navigation(wait_until="domcontentloaded"):
            button.click()
            self.assertEqual(self.page.locator("#googleStatus").inner_text(), "")
            self._slide(self.page)
        self.assertEqual(self.page.url, self._absolute_url("/"))
        self.page.goto(self._absolute_url(reverse("accounts:reauth", query={"next": reverse("totp:list")})))
        nonce = self.page.locator("#googleAuth").get_attribute("data-nonce")
        verify_mock.side_effect = [dict(claims, sub="other", nonce=nonce), dict(claims, nonce=nonce)]
        button.wait_for()
        self.assertFalse(self.page.evaluate("!!window.prompted"))
        button.click()
        self.page.get_by_text("账号不匹配", exact=False).wait_for()
        with self.page.expect_navigation(wait_until="domcontentloaded"):
            button.click()
        self.assertEqual(self.page.url, self._absolute_url(reverse("totp:list")))

    @override_settings(GOOGLE_CLIENT_ID="test-web.apps.googleusercontent.com")
    def test_google_unavailable_preserves_password_login(self):
        self.user_model.objects.create_user(username="fallback", password="StrongPass123!")
        self.page.route("https://accounts.google.com/gsi/client", lambda route: route.abort())
        self.page.goto(self._absolute_url(reverse("accounts:login")))
        self.page.locator("#googleRetry").wait_for()
        self.assertTrue(self.page.locator("#googlePasswordLogin").is_hidden())
        self.page.fill("#loginUsername", "fallback")
        self.page.fill("#loginPassword", "StrongPass123!")
        self.page.locator("#password-toggle").click()
        self.assertEqual(self.page.locator("#loginPassword").get_attribute("type"), "text")
        self._mock_google_sdk()
        self.page.locator("#googleRetry").click()
        self.page.locator("#googleButton button").wait_for()
        self.assertTrue(self.page.locator("#googleRetry").is_hidden())
        with self.page.expect_navigation(wait_until="domcontentloaded"):
            self.page.locator("form button[type='submit']").click()
            self._slide(self.page)
        self.assertEqual(self.page.url, self._absolute_url("/"))

    @override_settings(GOOGLE_CLIENT_ID="", EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
    def test_slide_tabs_share_first_session_and_recover_after_suspension(self):
        email = "tabs@example.org"
        self.user_model.objects.create_user(username="tabs", email=email, password="StrongPass123!")
        page = self.page
        page.clock.install()
        page.goto(reverse("accounts:password_reset"))
        page.fill("#id_email", email)
        # 模拟两个初次打开的标签页先后收到不同的 CSRF Cookie。
        self.context.clear_cookies()
        other = self.context.new_page()
        other.goto(reverse("accounts:login"))
        other.fill("#loginUsername", "tabs")
        other.fill("#loginPassword", "StrongPass123!")
        requests = []
        page.on("request", lambda r: requests.append(r.url) if r.method == "POST" else None)
        for tab in (page, other):
            tab.evaluate("""() => {
                const form = document.querySelector('form[data-captcha]');
                form.requestSubmit();
                form.requestSubmit();
            }""")
        ready = '#slideCheck[data-state="ready"]'
        for tab in (page, other):
            tab.wait_for_selector(ready)
        self.assertEqual(len(requests), 1)
        # 故意拖错，确认新题仍属当前会话，并未被另一标签页覆盖。
        page.press("#slideHandle", "ArrowRight")
        page.press("#slideHandle", "Enter")
        page.get_by_text("未对齐", exact=False).wait_for()
        page.wait_for_selector(ready)
        self._slide(page)
        page.wait_for_selector('#slideCheck[data-state="success"]')
        page.clock.fast_forward(46000)
        page.wait_for_selector(ready)
        self.assertFalse(mail.outbox)
        self.assertTrue(all(url.endswith(reverse("accounts:captcha")) for url in requests))
        self._slide(page)
        page.wait_for_url(self._absolute_url(reverse("accounts:password_reset_done")))
        self.assertEqual(len(mail.outbox), 1)

    @override_settings(GOOGLE_CLIENT_ID="")
    def test_access_keyboard_validation_and_captcha_cancel(self):
        page = self.page
        page.set_viewport_size({"width": 360, "height": 740})
        page.goto(self._absolute_url(reverse("accounts:signup", query={"next": reverse("accounts:profile")})))
        page.fill("#signup-username", "invalid name")
        page.press("#signup-username", "Enter")
        self.assertFalse(page.locator("#signup-username").evaluate("el => el.validity.valid"))
        self.assertFalse(page.is_visible("#slideCheck"))

        page.fill("#signup-username", "demo")
        page.press("#signup-username", "Enter")
        self.assertTrue(page.is_visible("#signup-email:focus"))
        page.keyboard.press("Enter")
        self.assertTrue(page.is_visible("#signup-password:focus"))
        page.click(".auth-panel-foot a")
        self.assertEqual(page.input_value('input[name="next"]'), reverse("accounts:profile"))
        page.fill("#loginUsername", "   ")
        page.fill("#loginPassword", "LocalStrong-123!")
        page.click("#password-toggle")
        page.click(".auth-submit-btn")
        self.assertFalse(page.is_visible("#slideCheck"))
        self.assertEqual(page.get_attribute("#loginPassword", "type"), "password")
        page.fill("#loginUsername", "demo")
        page.click("#password-toggle")
        self.assertEqual(page.get_attribute("#loginPassword", "type"), "text")
        page.press("#loginPassword", "Enter")
        page.wait_for_selector('#slideCheck[data-state="ready"]')
        self.assertEqual(page.get_attribute("#loginPassword", "type"), "password")
        page.keyboard.press("Escape")
        self.assertTrue(page.is_visible(".auth-submit-btn:focus"))
        self.assertEqual(page.input_value("#loginUsername"), "demo")

    @override_settings(GOOGLE_CLIENT_ID="")
    def test_slide_small_movement_refresh_and_interrupted_drag(self):
        page = self.page
        page.clock.install()
        page.goto(self._absolute_url(reverse("accounts:login")))
        page.fill("#loginUsername", "slide")
        page.fill("#loginPassword", "StrongPass123!")
        page.click(".auth-submit-btn")
        ready = '#slideCheck[data-state="ready"]'
        page.wait_for_selector(ready)
        handle = page.locator("#slideHandle")
        box = handle.bounding_box()
        x, y = box["x"] + 20, box["y"] + 20
        page.mouse.move(x, y)
        page.mouse.down()
        page.mouse.move(x + 2, y)
        page.mouse.up()
        self.assertTrue(page.is_visible(ready))
        self.assertEqual(handle.get_attribute("aria-valuenow"), "0")

        page.mouse.down()
        page.mouse.move(x + 92, y)
        self.assertAlmostEqual(handle.bounding_box()["x"], page.locator("#slidePiece").bounding_box()["x"], delta=1)
        page.keyboard.press("Escape")
        page.mouse.up()
        page.wait_for_selector("#slideCheck", state="hidden")
        self.assertEqual(handle.get_attribute("aria-valuenow"), "0")
        self.assertEqual(page.input_value("#loginUsername"), "slide")

        url = "**" + reverse("accounts:captcha")
        page.route(url, lambda route: route.fulfill(status=200, json={}), times=1)
        page.click(".auth-submit-btn")
        page.wait_for_selector("#slideRetry:visible")
        self.assertIn("拼图加载失败", page.inner_text("#slideStatus"))
        self.assertIsNone(page.get_attribute("#slideImage", "src"))
        page.route(url, lambda route: route.fulfill(
            status=429, headers={"Retry-After": "30"}, json={"error": "rate_limited"},
        ), times=1)
        page.click("#slideRetry")
        page.get_by_text("操作频繁", exact=False).wait_for()
        self.assertTrue(page.is_disabled("#slideRefresh"))
        page.click("#slideClose")
        page.click(".auth-submit-btn")
        self.assertIn("操作频繁", page.inner_text("#slideStatus"))
        self.assertTrue(page.is_disabled("#slideRefresh"))
        self.assertFalse(page.is_visible("#slideRetry"))
        page.clock.fast_forward(31000)
        page.click("#slideRetry")
        page.wait_for_selector(ready)
        self.assertFalse(page.is_visible("#slideRetry"))
        self.assertEqual(handle.get_attribute("aria-valuenow"), "0")

    @override_settings(GOOGLE_CLIENT_ID="", EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
    def test_slide_cancel_retry_and_touch_submission(self):
        cache.clear()
        email = "slide@example.org"
        self.user_model.objects.create_user(username="slide", email=email, password="StrongPass123!")
        context = self._browser.new_context(
            base_url=self.live_server_url, viewport={"width": 320, "height": 600}, is_mobile=True, has_touch=True,
        )
        self.addCleanup(context.close)
        context.route("https://cdn.jsdelivr.net/**", self._stub_external_resource)
        page = context.new_page()
        page.set_default_timeout(6000)
        page.goto(reverse("accounts:password_reset"))
        page.fill("#id_email", email)
        ready = '#slideCheck[data-state="ready"]'
        page.tap(".auth-submit-btn")
        page.wait_for_selector(ready)
        page.tap("#slideClose")
        self.assertEqual(page.input_value("#id_email"), email)
        page.route("**" + reverse("accounts:captcha"), lambda route: route.abort(), times=1)
        page.tap(".auth-submit-btn")
        page.wait_for_selector('#slideCheck[data-state="error"]')
        page.tap("#slideRetry")
        page.wait_for_selector(ready)
        page.press("#slideHandle", "ArrowRight")
        page.press("#slideHandle", "Enter")
        page.wait_for_selector('#slideCheck[data-state="error"]')
        page.wait_for_selector(ready)
        self.assertFalse(mail.outbox)
        self.assertTrue(page.evaluate("slideCheck.scrollWidth <= slideCheck.clientWidth"))
        box = page.locator("#slideHandle").bounding_box()
        track = page.locator(".slide-track").bounding_box()
        distance = page.evaluate("slideImage.naturalWidth - slidePiece.naturalWidth")
        delta = self.puzzle.position * (track["width"] - box["width"]) / distance
        x, y = box["x"] + 20, box["y"] + 20
        cdp = context.new_cdp_session(page)
        cdp.send("Input.dispatchTouchEvent", {"type": "touchStart", "touchPoints": [{"x": x, "y": y}]})
        cdp.send("Input.dispatchTouchEvent", {"type": "touchMove", "touchPoints": [{"x": x + 48, "y": y}]})
        cdp.send("Input.dispatchTouchEvent", {"type": "touchCancel", "touchPoints": []})
        page.wait_for_selector('#slideHandle[aria-valuenow="0"]')
        self.assertTrue(page.is_visible(ready))
        cdp.send("Input.dispatchTouchEvent", {"type": "touchStart", "touchPoints": [{"x": x, "y": y}]})
        cdp.send("Input.dispatchTouchEvent", {"type": "touchMove", "touchPoints": [{"x": x + delta, "y": y}]})
        with page.expect_navigation(wait_until="domcontentloaded"):
            cdp.send("Input.dispatchTouchEvent", {"type": "touchEnd", "touchPoints": []})
        self.assertTrue(page.url.endswith(reverse("accounts:password_reset_done")))
        self.assertEqual(len(mail.outbox), 1)

    @skipUnless(settings.ADMIN_PATH, "管理后台未挂载")
    @override_settings(ADMIN_LOGIN_FAILURE_LIMIT=1, ADMIN_LOGIN_WINDOW_SECONDS=60)
    def test_admin_login_shows_retry_time_before_another_puzzle(self):
        page = self.page
        page.goto(reverse("admin:login"))
        for _ in range(2):
            page.fill("#id_username", "login_countdown")
            page.fill("#id_password", "wrong")
            with page.expect_navigation(wait_until="domcontentloaded"):
                page.click("#login-form [type=submit]")
                self._slide(page)
        page.locator("[data-retry]").wait_for()
        self.assertTrue(page.is_disabled("#login-form [type=submit]"))
        page.evaluate("""() => {
            const now = Date.now();
            Date.now = () => now + 61000;
            document.dispatchEvent(new Event('visibilitychange'));
        }""")
        self.assertTrue(page.is_enabled("#login-form [type=submit]"))

    @skipUnless(settings.ADMIN_PATH, "管理后台未挂载")
    @override_settings(ADMIN_TOTP_ENABLED=False)
    def test_admin_binds_authenticator_from_mobile_settings(self):
        from accounts.models import AdminTOTP

        user = self.user_model.objects.create_superuser("setup_admin", password="Admin-test-123!")
        page = self.page
        page.set_viewport_size({"width": 360, "height": 780})
        page.goto(reverse("admin:login"))
        page.fill("#id_username", user.username)
        page.fill("#id_password", "Admin-test-123!")
        page.click("#login-form [type=submit]")
        self._slide(page)
        page.get_by_role("link", name="二次验证", exact=True).click()
        page.fill("#id_password", "Admin-test-123!")
        page.click('[value="begin"]')
        qr = page.locator("#admin-totp img")
        qr.wait_for()
        self.assertTrue(qr.evaluate("img => img.complete && img.naturalWidth > 200"))
        self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        self.assertFalse(page.is_checked('[name="enable"]'))
        page.evaluate("""() => {
            const now = Date.now();
            Date.now = () => now + 301000;
            document.dispatchEvent(new Event('visibilitychange'));
        }""")
        page.locator("[data-expired]").wait_for()
        self.assertFalse(qr.count())
        self.assertFalse(page.locator("#admin-totp code").count())
        page.get_by_role("link", name="重新绑定").click()
        page.fill("#id_password", "Admin-test-123!")
        page.click('[value="begin"]')
        qr.wait_for()
        secret = page.locator("#admin-totp code").text_content()
        page.fill("#id_code", totp_code_base32(secret)[0])
        page.click('[value="confirm"]')
        page.get_by_role("heading", name="已绑定验证器").wait_for()
        self.assertFalse(page.locator("#admin-totp img").count())
        self.assertFalse(AdminTOTP.objects.get(user=user).enabled)

    @skipUnless(settings.ADMIN_PATH, "管理后台未挂载")
    @override_settings(ADMIN_TOTP_ENABLED=True)
    def test_admin_second_factor_on_mobile(self):
        from accounts.admin_totp import seal_secret
        from accounts.models import AdminTOTP

        user = self.user_model.objects.create_superuser("otp_admin", password="Admin-test-123!")
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        AdminTOTP.objects.create(user=user, secret_encrypted=seal_secret(user.pk, secret), last_step=0)
        page = self.page
        page.set_viewport_size({"width": 360, "height": 740})
        page.goto(reverse("admin:login"))
        page.fill("#id_username", user.username)
        page.fill("#id_password", "Admin-test-123!")
        page.click("#login-form [type=submit]")
        self._slide(page)
        page.wait_for_url(self._absolute_url(reverse("admin:totp")))
        self.assertTrue(page.is_visible("#id_code"))
        self.assertFalse(page.locator("#slideCheck").count())
        self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
        other = self.context.new_page()
        other.goto(reverse("admin:login"))
        other.close()
        page.fill("#id_code", totp_code_base32(secret)[0])
        page.click("#totp-form input[type=submit]")
        page.wait_for_url(self._absolute_url(reverse("admin:index")))

    @skipUnless(settings.ADMIN_PATH, "管理后台未挂载")
    @override_settings(ADMIN_TOTP_ENABLED=False)
    def test_admin_password_and_encrypted_secret_toggles(self):
        user = self.user_model.objects.create_superuser("toggle_admin", password="Admin-test-123!")
        entry = TOTPEntry.objects.create(
            user=user, name="Mail", secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP")
        )
        page = self.page
        page.set_viewport_size({"width": 360, "height": 740})
        page.goto(reverse("admin:login"))
        toggle = page.locator('[aria-controls="id_password"]')
        toggle.press("Space")
        self.assertEqual(page.get_attribute("#id_password", "type"), "text")
        toggle.press("Enter")
        self.assertEqual(page.get_attribute("#id_password", "type"), "password")
        page.fill("#id_username", user.username)
        page.fill("#id_password", "Admin-test-123!")
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.click("#login-form [type=submit]")
            self._slide(page)
        self.assertTrue(page.url.endswith(reverse("admin:index")))
        page.goto(reverse("admin:auth_user_add"))
        page.click('[aria-controls="id_password1"]')
        self.assertEqual(page.get_attribute("#id_password2", "type"), "password")
        page.check('[name="usable_password"][value=false]')
        page.check('[name="usable_password"][value=true]')
        self.assertEqual(page.get_attribute("#id_password1", "type"), "password")
        page.goto(reverse("admin:totp_totpentry_change", args=[entry.pk]))
        field = page.locator("#id_secret_encrypted")
        self.assertEqual(field.evaluate("e => getComputedStyle(e).webkitTextSecurity"), "disc")
        page.click('[aria-controls="id_secret_encrypted"]')
        self.assertEqual(field.input_value(), entry.secret_encrypted)
        self.assertEqual(field.evaluate("e => getComputedStyle(e).webkitTextSecurity"), "none")

    @override_settings(GOOGLE_CLIENT_ID="")
    def test_profile_email_verification_and_new_password_feedback(self):
        user = self.user_model.objects.create_user("verify", email="old@example.org", password="LocalStrong-123!")
        page = self.page
        page.set_viewport_size({"width": 360, "height": 740})
        self._login_via_form(page, user.username, "LocalStrong-123!")
        page.goto(reverse("accounts:profile"))
        page.fill("#id_email", "not-an-email")
        page.get_by_text("保存修改", exact=True).click()
        self.assertTrue(page.is_visible("#id_email:focus"))
        self.assertTrue(page.is_visible("#id_email-feedback"))
        self.assertTrue(page.is_visible("#emailPassword-feedback"))
        page.fill("#id_email", user.email)
        self.assertEqual(page.locator("#emailPassword-feedback, #id_email-feedback").count(), 0)
        self.assertIn("id_email_helptext", page.get_attribute("#id_email", "aria-describedby"))
        page.fill("#id_email", "new@example.org")
        page.fill("#emailPassword", "incorrect")
        page.click('[aria-controls="emailPassword"]')
        self.assertEqual(page.get_attribute("#emailPassword", "type"), "text")
        page.fill("#id_email", user.email)
        self.assertFalse(page.is_visible("#emailPassword"))
        page.fill("#id_email", "new@example.org")
        self.assertEqual(page.input_value("#emailPassword"), "")
        self.assertEqual(page.get_attribute("#emailPassword", "type"), "password")
        page.fill("#emailPassword", "incorrect")
        with page.expect_navigation():
            page.get_by_text("保存修改", exact=True).click()
        self.assertTrue(page.is_visible("#emailPasswordError"))
        self.assertEqual(page.get_attribute("#emailPassword", "aria-invalid"), "true")
        self.assertIsNone(page.get_attribute("#id_email", "aria-invalid"))
        page.fill("#id_email", user.email)
        self.assertFalse(page.is_visible("#emailPasswordError"))

        page.fill("#id_old_password", "LocalStrong-123!")
        page.press("#id_old_password", "Enter")
        self.assertTrue(page.is_visible("#id_new_password1:focus"))
        page.fill("#id_new_password1", "NewStrong-123!")
        toggle = page.locator('[aria-controls="id_new_password1"]')
        self.assertEqual(toggle.get_attribute("aria-label"), "显示新密码")
        toggle.click()
        self.assertEqual(toggle.get_attribute("aria-label"), "隐藏新密码")
        self.assertEqual(page.get_attribute("#id_old_password", "type"), "password")
        self.assertEqual(page.get_attribute("#id_new_password2", "type"), "password")
        page.evaluate("window.dispatchEvent(new Event('pagehide'))")
        self.assertEqual(page.get_attribute("#id_new_password1", "type"), "password")
        self.assertEqual(page.input_value("#id_old_password"), "")
        self.assertEqual(page.input_value("#id_new_password1"), "")
        self.assertEqual(page.text_content("#password-strength-label"), "")
        page.fill("#id_old_password", "LocalStrong-123!")
        page.fill("#id_new_password1", "NewStrong-123!")
        page.press("#id_new_password1", "Enter")
        self.assertTrue(page.is_visible("#id_new_password2:focus"))
        page.fill("#id_new_password2", "NewStrong-456!")
        self.assertTrue(page.is_visible("#id_new_password2:invalid"))
        page.fill("#id_new_password1", "NewStrong-456!")
        self.assertTrue(page.is_visible("#id_new_password2:valid"))
        page.fill("#id_new_password1", "AnotherStrong-456!")
        self.assertIn("不一致", page.inner_text("#id_new_password2-feedback"))
        page.fill("#id_new_password2", "AnotherStrong-456!")
        self.assertEqual(page.locator("#id_new_password2-feedback").count(), 0)
        self.assertIsNone(page.get_attribute("#id_new_password2", "aria-invalid"))

    @override_settings(GOOGLE_CLIENT_ID="test-web.apps.googleusercontent.com", PASSWORD_RESET_DOMAIN="")
    @patch("accounts.views.id_token.verify_oauth2_token")
    def test_email_change_syncs_password_and_google_devices(self, verify):
        old, new = "old@example.org", "new@example.org"
        user = self.user_model.objects.create_user(username="totp", email=old, password="TestPass123!")
        identity = GoogleIdentity.objects.create(user=user, sub="linked-sub")
        verify.side_effect = lambda nonce, *_: {
            "email": old, "sub": identity.sub, "email_verified": True, "nonce": nonce,
        }
        desktop = self.page
        desktop.set_viewport_size({"width": 1440, "height": 900})
        mobile = self._new_context(viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True)
        recovery = self._new_context()
        self.addCleanup(mobile.close)
        self.addCleanup(recovery.close)
        phone, visitor = mobile.new_page(), recovery.new_page()
        for page in (desktop, phone, visitor):
            page.set_default_timeout(7000)
            self._mock_google_sdk(page=page)
        profile = reverse("accounts:profile")
        login = reverse("accounts:login")

        def change_email(page, address):
            page.fill("#id_email", address)
            page.fill("#emailPassword", "TestPass123!")
            with page.expect_navigation(wait_until="domcontentloaded"):
                page.get_by_text("保存修改", exact=True).click()
            self.assertEqual(page.input_value("#id_email"), address)
            self.assertFalse(page.is_visible("#emailPassword"))

        def sync(page, address):
            page.evaluate("window.dispatchEvent(new Event('online'))")
            page.wait_for_function("address => document.getElementById('id_email').value === address", arg=address)
            self.assertFalse(page.is_visible("#emailPassword"))
            self.assertIn("已绑定", page.inner_text("#googleLogin"))

        def recover(address):
            visitor.goto(reverse("accounts:password_reset"))
            visitor.fill("#id_email", address)
            visitor.click(".auth-submit-btn")
            self._slide(visitor)
            visitor.get_by_text("请查收邮件", exact=True).wait_for()

        desktop.goto(login + "?next=" + profile)
        desktop.click("#googleButton button")
        self._slide(desktop)
        desktop.wait_for_url(self._absolute_url(reverse("accounts:profile")))
        self._login_via_form(phone, old, "TestPass123!")
        phone.goto(profile)
        recover(old)
        previous = re.search(r"https?://\S+", mail.outbox[0].body).group()
        desktop.fill("#id_first_name", "未保存")
        change_email(phone, new)
        sync(desktop, new)
        self.assertEqual(desktop.input_value("#id_first_name"), "未保存")
        visitor.goto(previous)
        self.assertIn("重置链接已失效", visitor.locator("main").inner_text())
        recover(old)
        self.assertEqual(len(mail.outbox), 1)
        recover(new)
        self.assertEqual([message.to for message in mail.outbox], [[old], [new]])
        visitor.goto(re.search(r"https?://\S+", mail.outbox[1].body).group())
        self.assertTrue(visitor.is_visible("#id_new_password1"))
        visitor.goto(login)
        visitor.fill("#loginUsername", old)
        visitor.fill("#loginPassword", "TestPass123!")
        visitor.click(".auth-submit-btn")
        self._slide(visitor)
        visitor.get_by_role("alert").filter(has_text="账号或密码错误").wait_for()
        self._login_via_form(visitor, new.upper(), "TestPass123!")
        visitor.goto(profile)
        self.assertEqual(visitor.input_value("#profileUsername"), user.username)
        visitor.click("#navbarLogoutButton")
        visitor.click("#appConfirmOkBtn")
        visitor.wait_for_url(self._absolute_url(reverse("accounts:login")) + "**")
        visitor.goto(login + "?next=" + profile)
        visitor.click("#googleButton button")
        self._slide(visitor)
        visitor.wait_for_url(self._absolute_url(reverse("accounts:profile")))
        self.assertEqual(visitor.input_value("#id_email"), new)
        self.assertEqual(visitor.input_value("#profileUsername"), user.username)
        phone.fill("#id_email", "draft@example.org")
        phone.fill("#emailPassword", "TestPass123!")
        change_email(desktop, "updated@example.org")
        sync(phone, "updated@example.org")
        self.assertEqual(phone.input_value("#emailPassword"), "")
        self.assertLessEqual(phone.evaluate("document.documentElement.scrollWidth"), 390)
        recover("updated@example.org")
        self.assertEqual(mail.outbox[-1].to, ["updated@example.org"])
        visitor.goto(re.search(r"https?://\S+", mail.outbox[-1].body).group())
        visitor.fill("#id_new_password1", "RecoveredPass87!")
        visitor.fill("#id_new_password2", "RecoveredPass87!")
        visitor.click(".auth-submit-btn")
        visitor.wait_for_url(self._absolute_url(reverse("accounts:login", query={"reset": 1})))
        for page in (desktop, phone):
            page.evaluate("window.dispatchEvent(new Event('online'))")
            page.wait_for_url(self._absolute_url(reverse("accounts:login")) + "**")
        self._login_via_form(phone, "updated@example.org", "RecoveredPass87!")
        self.assertEqual(self.user_model.objects.count(), 1)
        self.assertEqual(GoogleIdentity.objects.get().sub, identity.sub)

    @override_settings(GOOGLE_CLIENT_ID="test-web.apps.googleusercontent.com")
    def test_email_removal_syncs_google_link_and_security_alert(self):
        user = self.user_model.objects.create_user(username="totp", email="demo@example.org", password="TestPass123!")
        profile = reverse("accounts:profile")
        mobile = self._new_context(viewport={"width": 360, "height": 740}, is_mobile=True, has_touch=True)
        self.addCleanup(mobile.close)
        phone = mobile.new_page()
        phone.set_default_timeout(7000)
        for page in (self.page, phone):
            self._login_via_form(page, user.username, "TestPass123!")
            page.goto(profile)
        link = phone.get_by_role("link", name="绑定 Google 账号")
        link.wait_for()
        confirmation = mobile.new_page()
        confirmation.goto(reverse("accounts:reauth") + "?link=google")
        confirmation.fill("#reauthPassword", "TestPass123!")
        for address in ("", "changed@example.org"):
            self.page.fill("#id_email", address)
            self.page.fill("#emailPassword", "TestPass123!")
            with self.page.expect_navigation(wait_until="domcontentloaded"):
                self.page.get_by_text("保存修改", exact=True).click()
            phone.evaluate("window.dispatchEvent(new Event('online'))")
            phone.wait_for_function("a => document.getElementById('id_email').value === a", arg=address)
            self.assertEqual(link.is_visible(), bool(address))
            self.assertEqual(phone.is_visible("#missingEmailAlert"), not address)
            if not address:
                confirmation.evaluate("window.dispatchEvent(new Event('online'))")
                confirmation.wait_for_url(self._absolute_url(reverse("accounts:profile")), timeout=7000)
                self.assertEqual(confirmation.locator("#reauthPassword").count(), 0)

    def test_mobile_password_change_with_google_desktop(self):
        self._check_password_devices(google_on_mobile=False)

    def test_desktop_password_change_with_google_mobile(self):
        self._check_password_devices(google_on_mobile=True)

    @override_settings(GOOGLE_CLIENT_ID="test-web.apps.googleusercontent.com", PASSWORD_RESET_DOMAIN="")
    @patch("accounts.views.id_token.verify_oauth2_token")
    def _check_password_devices(self, verify, *, google_on_mobile):
        user = self.user_model.objects.create_user(username="totp", email="demo@example.org", password="TestPass123!")
        identity = GoogleIdentity.objects.create(user=user, sub="test-sub")
        entry = TOTPEntry.objects.create(user=user, name="Demo", secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"))
        verify.side_effect = lambda nonce, *_: {
            "email": user.email, "sub": identity.sub, "email_verified": True, "nonce": nonce,
        }
        desktop = self.page
        desktop.set_viewport_size({"width": 1440, "height": 900})
        mobile = self._new_context(viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True)
        recovery = self._new_context()
        self.addCleanup(mobile.close)
        self.addCleanup(recovery.close)
        phone, inbox = mobile.new_page(), recovery.new_page()
        google_page, password_page = (phone, desktop) if google_on_mobile else (desktop, phone)
        for page in (desktop, phone, inbox):
            page.set_default_timeout(7000)
            self._mock_google_sdk(page=page)
        profile = reverse("accounts:profile")
        login = reverse("accounts:login")

        def google_login():
            google_page.click("#googleButton button")
            self._slide(google_page)
            google_page.wait_for_url(self._absolute_url(reverse("accounts:profile")))
            self.assertEqual(google_page.input_value("#profileUsername"), user.username)

        def check_signed_out(page):
            page.evaluate("window.dispatchEvent(new Event('online'))")
            page.wait_for_url(self._absolute_url(reverse("accounts:login")) + "**")
            self.assertIn("请重新登录", page.locator("main").inner_text())
            page.locator("#googleButton button").wait_for()
            self.assertEqual(page.get_attribute("#googleAuth", "data-logged-out"), "1")
            self.assertTrue(page.evaluate("window.autoSelectDisabled"))
            self.assertFalse(page.evaluate("Boolean(window.prompted)"))

        google_page.goto(login + "?next=" + profile)
        google_login()
        self._login_via_form(password_page, user.username, "TestPass123!")
        password_page.goto(profile)
        password_page.fill("#id_old_password", "TestPass123!")
        password_page.fill("#id_new_password1", "ChangePass456!")
        password_page.fill("#id_new_password2", "ChangePass456!")
        with password_page.expect_navigation(wait_until="domcontentloaded"):
            password_page.click("#password button[type=submit]")
        self.assertIn("密码已更新", password_page.locator("main").inner_text())
        self.assertLessEqual(phone.evaluate("document.documentElement.scrollWidth"), 390)
        check_signed_out(google_page)
        google_login()
        password_page.goto(reverse("dashboard"))
        password_page.locator(f'#tbody tr[data-id="{entry.pk}"]').wait_for()

        # 独立浏览器申请重置。发信和打开链接都不应提前终止另外两台设备的会话。
        inbox.goto(login)
        inbox.get_by_text("忘记密码？", exact=True).click()
        inbox.fill("#id_email", user.email)
        inbox.click(".auth-submit-btn")
        self._slide(inbox)
        inbox.get_by_text("请查收邮件", exact=True).wait_for()
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, [user.email])
        link = re.search(r"https?://\S+", mail.outbox[0].body).group()
        inbox.goto(link)
        for page in (password_page, google_page):
            self.assertEqual(page.request.get(profile, max_redirects=0).status, 200)
        inbox.fill("#id_new_password1", "RecoveredPass87!")
        inbox.fill("#id_new_password2", "RecoveredPass87!")
        inbox.click(".auth-submit-btn")
        inbox.wait_for_url(self._absolute_url(reverse("accounts:login", query={"reset": 1})))
        self.assertIn("密码已重置", inbox.locator("main").inner_text())
        self.assertFalse(inbox.get_attribute("#googleAuth", "data-prompt"))
        for page in (password_page, google_page):
            check_signed_out(page)
        inbox.goto(link)
        self.assertIn("重置链接已失效", inbox.locator("main").inner_text())
        password_page.fill("#loginUsername", user.username)
        password_page.fill("#loginPassword", "ChangePass456!")
        password_page.click(".auth-submit-btn")
        self._slide(password_page)
        password_page.get_by_role("alert").filter(has_text="账号或密码错误").wait_for()
        self._login_via_form(password_page, user.email, "RecoveredPass87!")
        password_page.locator(f'#tbody tr[data-id="{entry.pk}"]').wait_for()
        google_login()
        self.assertEqual(self.user_model.objects.count(), 1)
        self.assertEqual(GoogleIdentity.objects.get().user_id, user.pk)

    @override_settings(PASSWORD_RESET_DOMAIN="", GOOGLE_CLIENT_ID="")
    def test_register_update_recover_and_login(self):
        cache.clear()
        page = self.page
        page.set_viewport_size({"width": 390, "height": 844})
        page.goto(self._absolute_url(reverse("accounts:signup", query={"next": reverse("accounts:profile")})))
        page.fill("#signup-username", "browser_reset")
        page.fill("#signup-email", "first@example.org")
        page.click('[aria-controls="signup-password"]')
        page.click("#password-generate-btn")
        self.assertEqual(page.get_attribute("#signup-password", "type"), "password")
        self.assertEqual(len(page.input_value("#signup-password")), 18)
        page.fill("#signup-password", "LocalStrong-123!")
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.click(".auth-submit-btn")
            self._slide(page)
        self.assertIn(reverse("accounts:profile"), page.url)
        self.assertFalse(page.is_visible("#emailPassword"))
        page.fill("#id_email", "changed@example.org")
        self.assertTrue(page.is_visible("#emailPassword"))
        page.fill("#emailPassword", "LocalStrong-123!")
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.get_by_text("保存修改", exact=True).click()
        self.assertEqual(page.input_value("#id_email"), "changed@example.org")
        page.fill("#id_old_password", "LocalStrong-123!")
        page.fill("#id_new_password1", "TemporaryPass48!")
        page.fill("#id_new_password2", "TemporaryPass48!")
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.click("#password button[type=submit]")
        self.assertIn("密码已更新", page.locator("main").inner_text())
        page.click(".app-navbar-toggler")
        page.click("#navbarLogoutButton")
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.click("#appConfirmOkBtn")
        page.get_by_text("忘记密码？", exact=True).click()
        page.fill("#id_email", "changed@example.org")
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.click(".auth-submit-btn")
            self._slide(page)
        self.assertIn("请查收邮件", page.locator("main").inner_text())
        self.assertEqual(mail.outbox[-1].to, ["changed@example.org"])
        link = re.search(r"https?://\S+", mail.outbox[-1].body).group()
        page.goto(link)
        self.assertIn("set-password", page.url)
        page.fill("#id_new_password1", "weak")
        self.assertTrue(page.is_visible("#id_new_password1:invalid"))
        page.fill("#id_new_password1", "RecoveredPass87!")
        self.assertIn("设置密码", page.inner_text('.reset-progress [aria-current="step"]'))
        page.fill("#id_new_password2", "DifferentPass87!")
        self.assertTrue(page.is_visible("#id_new_password2:invalid"))
        page.press("#id_new_password2", "Tab")
        self.assertIn("不一致", page.inner_text("#id_new_password2-feedback"))
        page.fill("#id_new_password2", "RecoveredPass87!")
        self.assertFalse(page.is_visible("#id_new_password2-feedback"))
        with page.expect_navigation(wait_until="domcontentloaded") as navigation:
            page.click(".auth-submit-btn")
        self.assertEqual(navigation.value.status, 200)
        self.assertIn("密码已重置", page.locator("main").inner_text())
        self._login_via_form(page, "changed@example.org", "RecoveredPass87!")

    def test_logout_browser_flow_confirms_and_returns_to_login(self):
        self.user_model.objects.create_user(
            username="browser_logout_user",
            password="StrongPass123!",
            email="browser-logout@example.com",
        )

        self._login_via_form(self.page, "browser_logout_user", "StrongPass123!")
        self.page.locator("#navbarLogoutButton").click()
        self.page.locator("#appConfirmModal.show").wait_for()

        with self.page.expect_navigation(wait_until="domcontentloaded"):
            self.page.locator("#appConfirmOkBtn").click()

        self.assertIn(reverse("accounts:login"), self.page.url)
        self.assertIn("你已安全退出", self.page.locator("body").text_content())

    def test_prevented_and_download_links_do_not_trigger_nav_busy_feedback(self):
        self.page.goto(self._absolute_url(reverse("accounts:login")), wait_until="domcontentloaded")
        self.page.evaluate(
            """
            () => {
              const prevented = document.createElement('a');
              prevented.id = 'prevented-link';
              prevented.href = '/should-not-navigate/';
              prevented.textContent = 'prevented';
              prevented.addEventListener('click', (event) => event.preventDefault());
              document.body.appendChild(prevented);

              const skipped = document.createElement('a');
              skipped.id = 'download-link';
              skipped.href = '/download-like/';
              skipped.textContent = 'download';
              skipped.setAttribute('data-app-no-nav', '1');
              skipped.addEventListener('click', (event) => event.preventDefault());
              document.body.appendChild(skipped);
            }
            """
        )

        self.page.locator("#prevented-link").click()
        self.page.wait_for_timeout(50)
        self.assertFalse(self.page.evaluate("() => document.body.classList.contains('app-nav-busy')"))

        self.page.locator("#download-link").click()
        self.page.wait_for_timeout(50)
        self.assertFalse(self.page.evaluate("() => document.body.classList.contains('app-nav-busy')"))

    def test_same_page_dashboard_brand_link_does_not_trigger_nav_busy_feedback(self):
        self.user_model.objects.create_user(
            username="browser_same_page_user",
            password="StrongPass123!",
            email="browser-same-page@example.com",
        )

        self._login_via_form(self.page, "browser_same_page_user", "StrongPass123!")
        self.page.goto(self._absolute_url(reverse("dashboard")), wait_until="domcontentloaded")

        self.page.locator(".app-navbar-brand").click()
        self.page.wait_for_timeout(80)

        self.assertFalse(self.page.evaluate("() => document.body.classList.contains('app-nav-busy')"))
        self.assertEqual(
            self.page.evaluate("() => window.location.pathname + window.location.search"),
            reverse("dashboard"),
        )

    def test_confirmed_link_sets_nav_busy_feedback_before_navigation(self):
        self.page.goto(self._absolute_url(reverse("accounts:login")), wait_until="domcontentloaded")
        self.page.evaluate(
            """
            () => {
              sessionStorage.removeItem('sawNavBusy');
              const observer = new MutationObserver(() => {
                if (document.body.classList.contains('app-nav-busy')) {
                  sessionStorage.setItem('sawNavBusy', '1');
                }
              });
              observer.observe(document.body, { attributes: true, attributeFilter: ['class'] });

              const link = document.createElement('a');
              link.id = 'confirm-nav-link';
              link.href = '?confirmed=1';
              link.dataset.confirm = '确认前往登录页？';
              link.dataset.confirmTitle = '确认跳转';
              link.textContent = '确认跳转';
              document.body.appendChild(link);
            }
            """
        )

        self.page.locator("#confirm-nav-link").click()
        self.page.locator("#appConfirmModal.show").wait_for()

        with self.page.expect_navigation(wait_until="domcontentloaded"):
            self.page.locator("#appConfirmOkBtn").click()

        self.assertTrue(self.page.evaluate("() => sessionStorage.getItem('sawNavBusy') === '1'"))
        self.assertIn("confirmed=1", self.page.url)

    def test_member_removal_browser_flow_revokes_member_access(self):
        owner = self.user_model.objects.create_user(
            username="browser_owner",
            password="StrongPass123!",
            email="browser-owner@example.com",
        )
        member = self.user_model.objects.create_user(
            username="browser_member",
            password="StrongPass123!",
            email="browser-member@example.com",
        )
        team = Team.objects.create(owner=owner, name="Browser Team")
        TeamMembership.objects.create(team=team, user=owner, role=TeamMembership.Role.OWNER)
        member_membership = TeamMembership.objects.create(
            team=team,
            user=member,
            role=TeamMembership.Role.ADMIN,
        )
        asset = TeamAsset.objects.create(team=team, name="Browser Asset", description="")
        asset.owners.add(member)
        asset.watchers.add(member)
        entry = TOTPEntry.objects.create(
            user=owner,
            team=team,
            name="Browser Shared Entry",
            secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )
        OneTimeLink.objects.create(
            entry=entry,
            created_by=member,
            token_hash="c" * 64,
            expires_at=timezone.now() + timezone.timedelta(minutes=30),
            max_views=3,
        )

        member_context = self._new_context()
        member_page = member_context.new_page()
        member_page.set_default_timeout(10000)
        member_page.set_default_navigation_timeout(10000)

        try:
            self._login_via_form(self.page, "browser_owner", "StrongPass123!")
            self._login_via_form(member_page, "browser_member", "StrongPass123!")

            member_page.goto(
                self._absolute_url(reverse("totp:one_time_audit") + "?space=team"),
                wait_until="domcontentloaded",
            )
            self.assertIn("Browser Shared Entry", member_page.locator("body").text_content())

            self.page.goto(
                self._absolute_url(reverse("totp:team_home", args=[team.id])),
                wait_until="domcontentloaded",
            )
            member_row = self.page.locator(f'[data-member-id="{member_membership.id}"]')
            self.assertIn("browser_member", member_row.text_content())
            member_row.locator('[data-bs-toggle="dropdown"]').click()
            member_row.locator('button[data-confirm-title="移除成员"]').click()
            self.page.locator("#appConfirmModal.show").wait_for()
            with self.page.expect_navigation(wait_until="domcontentloaded"):
                self.page.locator("#appConfirmOkBtn").click()

            self.assertIn("已被移出团队", self.page.locator("body").text_content())

            member_page.goto(
                self._absolute_url(reverse("totp:one_time_audit") + "?space=team"),
                wait_until="domcontentloaded",
            )
            self.assertNotIn("Browser Shared Entry", member_page.locator("body").text_content())

            self.page.goto(
                self._absolute_url(reverse("totp:team_asset_detail", args=[team.id, asset.id])),
                wait_until="domcontentloaded",
            )
            self.assertNotIn("browser_member", self.page.locator("body").text_content())
        finally:
            member_context.close()

    def test_team_risk_panel_browser_flow_loads_and_opens_members(self):
        owner = self.user_model.objects.create_user(
            username="browser_risk_owner",
            password="StrongPass123!",
            email="browser-risk-owner@example.com",
        )
        invitee = self.user_model.objects.create_user(
            username="browser_risk_invitee",
            password="StrongPass123!",
            email="browser-risk-invitee@example.com",
        )
        target = self.user_model.objects.create_user(
            username="browser_risk_target",
            password="StrongPass123!",
            email="browser-risk-target@example.com",
        )
        team = Team.objects.create(owner=owner, name="Browser Risk Team")
        TeamMembership.objects.create(team=team, user=owner, role=TeamMembership.Role.OWNER)
        TeamMembership.objects.create(team=team, user=target, role=TeamMembership.Role.MEMBER)
        TeamInvitation.objects.create(
            team=team,
            inviter=owner,
            invitee=invitee,
            role=TeamMembership.Role.MEMBER,
        )
        entry = TOTPEntry.objects.create(
            user=owner,
            team=team,
            name="Browser Risk Entry",
            secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )
        TOTPEntry.objects.create(
            user=owner,
            team=team,
            name="Browser Unassigned Entry",
            secret_encrypted=encrypt_str("JBSWY3DPEHPK3PXP"),
        )
        OneTimeLink.objects.create(
            entry=entry,
            created_by=owner,
            token_hash="d" * 64,
            expires_at=timezone.now() + timezone.timedelta(minutes=30),
            max_views=3,
            last_viewed_at=timezone.now(),
        )
        TeamAudit.objects.create(team=team, actor=owner, action=TeamAudit.Action.LINKS_REVOKED_ALL)
        TeamAudit.objects.create(
            team=team,
            actor=owner,
            action=TeamAudit.Action.MEMBER_ROLE_CHANGED,
            target_user=target,
        )

        self._login_via_form(self.page, "browser_risk_owner", "StrongPass123!")
        self.page.goto(
            self._absolute_url(reverse("totp:team_home", args=[team.id])),
            wait_until="domcontentloaded",
        )

        panel_url = self._absolute_url(reverse("totp:team_actions_panel", args=[team.id]))
        self.page.route(panel_url, lambda route: route.fulfill(status=503), times=1)
        self.page.locator('[data-bs-target="#teamActionsOffcanvas"]').click()
        sidebar = self.page.locator("#teamSidebarPanel")
        sidebar.get_by_role("button", name="重新加载").click()
        sidebar.locator("a:focus").wait_for()
        self.assertIsNone(sidebar.get_attribute("aria-busy"))
        self.page.wait_for_function(
            "() => {"
            "  const panel = document.querySelector('#teamSidebarPanel');"
            "  return !!panel && panel.textContent.includes('高风险');"
            "}"
        )
        sidebar_text = sidebar.text_content()
        self.assertIn("高风险", sidebar_text)
        self.assertIn("分享链接", sidebar_text)
        self.assertIn("邀请", sidebar_text)
        self.assertIn("资产", sidebar_text)

        sidebar.locator('a[href$="#members"]').click()
        self.assertIn("browser_risk_target", self.page.locator("#members").text_content())

    def test_live_search_rebinds_copy_and_clears_without_navigation(self):
        self._open_entries()
        page = self.page
        page.goto(self._absolute_url(reverse("dashboard")))
        page.fill("#q", "Missing")
        page.wait_for_selector("tr.no-data")
        self.assertTrue(page.evaluate("document.activeElement.id === 'q'"))
        page.press("#q", "Escape")
        page.wait_for_selector(".copy-btn:enabled")
        page.click(".copy-btn")
        self.assertRegex(page.evaluate("window.__copiedText"), r"^[0-9]{6}$")
        self.assertEqual(page.input_value("#q"), "")

    def test_mixed_period_response_and_eight_digit_clipboard(self):
        entry = self._open_entries()
        other = TOTPEntry.objects.create(user=entry.user, name="Mail · second", secret_encrypted=entry.secret_encrypted)
        page = self.page
        page.route("**/api/tokens/**", lambda route: route.fulfill(json={
            "remaining_ms": 19000,
            "items": [
                {"id": entry.id, "period": 15, "remaining": 4, "code": "123456"},
                {"id": other.id, "period": 60, "remaining": 42, "code": "01234567"},
            ],
        }))
        page.goto(self._absolute_url(reverse("dashboard")))
        page.wait_for_selector(".is-long:enabled")
        self.assertEqual(page.locator(".is-long span > span").all_text_contents(), ["0123", "4567"])
        self.assertEqual(page.locator(".is-expiring").count(), 1)
        page.click(".is-long")
        self.assertEqual(page.evaluate("window.__copiedText"), "01234567")
        self.assertEqual(page.locator(".token-life").count(), 2)
        with page.expect_request("**/api/tokens/**") as refreshed:
            page.evaluate("""() => {
                const now = Date.now;
                Date.now = () => now() + 5000;
                document.querySelector('.is-long').click();
            }""")
        self.assertEqual(refreshed.value.url.split("ids=")[1].split("&")[0], str(entry.pk))
        self.assertEqual(page.locator(".is-long").get_attribute("data-code"), "01234567")

    def test_team_live_search_reuses_shared_entry_and_updates_revoke_return(self):
        entry = self._open_entries()
        team = Team.objects.create(owner=entry.user, name="Ops")
        team.memberships.create(user=entry.user, role="owner")
        entry.shared_teams.add(team)
        TOTPEntry.objects.create(
            user=entry.user, team=team, name="Other", secret_encrypted=entry.secret_encrypted,
        )
        page = self.page
        page.goto(self._absolute_url(reverse("dashboard")) + f"?space=team:{team.pk}")
        page.wait_for_selector(".copy-btn:enabled")
        page.evaluate("window.sharedRow = document.querySelector('tr:has(.shared-by)')")
        with page.expect_response(lambda r: r.request.headers.get("x-requested-with") == "entry-search"):
            page.fill("#q", "Mail")
        page.wait_for_selector(".token-panel[aria-busy]", state="detached")
        self.assertEqual(page.locator("tr[data-id]").count(), 1)
        self.assertTrue(page.evaluate("window.sharedRow === document.querySelector('tr[data-id]')"))
        self.assertIn("q=Mail", page.get_attribute(".token-manage form", "action"))
        page.click(".token-toggle")
        self.assertEqual(page.inner_text(".token-manage").strip(), "取消共享")

    def test_mobile_switch_scopes_and_filter_team_results(self):
        personal = self._open_entries()
        page = self.page
        page.set_viewport_size({"width": 360, "height": 800})
        for name, secret in (("Alpha", "JBSWY3DPEHPK3PXA"), ("Beta", "JBSWY3DPEHPK3PXB")):
            team = Team.objects.create(owner=personal.user, name=name)
            TeamMembership.objects.create(team=team, user=personal.user, role="owner")
            TOTPEntry.objects.create(
                team=team, user=personal.user, name="Mail", secret_encrypted=encrypt_str(secret),
            )
        page.goto(self._absolute_url(reverse("dashboard")))
        self.assertEqual(page.input_value("#space"), "personal")
        self.assertEqual(page.locator("tr[data-id]").count(), 1)
        self.assertEqual(page.locator(".token-source").count(), 0)
        button = page.locator(".copy-btn:enabled")
        button.click()
        self.assertEqual(page.evaluate("window.__copiedText"), button.get_attribute("data-code"))
        personal_tab, team_tab = page.locator(".space-picker a").all()
        self.assertEqual(personal_tab.bounding_box()["y"], team_tab.bounding_box()["y"])
        self.assertEqual(personal_tab.get_attribute("aria-current"), "page")
        page.fill("#q", "Mail")
        with page.expect_navigation():
            team_tab.click()
        self.assertEqual(page.input_value("#q"), "Mail")
        self.assertEqual(page.inner_text(".space-picker [aria-current]").strip(), "团队空间")
        self.assertEqual(page.locator("#space option").count(), 3)
        self.assertTrue(page.is_visible("#searchForm #space + .input-group #q"))
        self.assertTrue(page.is_visible("#searchForm #space"))
        self.assertEqual(page.locator(".token-source").count(), 2)
        self.assertEqual(page.locator("tr[data-id]").count(), 2)
        for label in ("Alpha", "Beta"):
            row = page.locator("tr[data-id]").filter(has=page.locator(".token-source").filter(has_text=label))
            button = row.locator(".copy-btn:enabled")
            button.click()
            self.assertEqual(page.evaluate("window.__copiedText"), button.get_attribute("data-code"))
        self.assertEqual(page.locator(".token-toggle").count(), 0)
        with page.expect_navigation():
            page.locator(".token-source").filter(has_text="Beta").click()
        self.assertEqual(page.input_value("#q"), "Mail")
        self.assertEqual(page.input_value("#space"), f"team:{team.pk}")
        self.assertEqual(page.locator(".token-toggle").count(), 1)
        with page.expect_navigation():
            page.select_option("#space", "teams")
        self.assertEqual(page.locator("tr[data-team-id]").count(), 2)
        with page.expect_navigation():
            page.locator(".space-picker a[href]").click()
        self.assertEqual(page.inner_text(".space-picker [aria-current]").strip(), "个人空间")
        self.assertEqual(page.get_attribute("tr[data-id]", "data-id"), str(personal.pk))

    def test_destination_switch_requires_team_and_invalidates_import_preview(self):
        entry = self._open_entries()
        page = self.page
        page.set_viewport_size({"width": 320, "height": 720})
        for name in ("Alpha", "Beta"):
            team = Team.objects.create(owner=entry.user, name=name)
            TeamMembership.objects.create(team=team, user=entry.user, role="owner")
        page.goto("/?space=personal")
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.evaluate("new bootstrap.Modal(document.getElementById('importModal')).show()")
        page.fill("#reauthPassword", "StrongPass123!")
        page.click(".auth-submit-btn")
        page.wait_for_selector("#importModal.show")
        personal, shared = page.locator("#importModal .space-picker label").all()
        self.assertEqual(personal.bounding_box()["y"], shared.bounding_box()["y"])
        field = page.locator("#importManualText")
        text = "JBSWY3DPEHPK3PXP|Imported\nGEZDGNBVGY3TQOJQ|Second"
        field.fill(text)
        toggle = page.locator('[aria-controls="importManualText"]')
        self.assertEqual(field.evaluate("el => getComputedStyle(el).webkitTextSecurity"), "disc")
        field.evaluate("el => el.setSelectionRange(2, 6)")
        toggle.click()
        self.assertTrue(field.evaluate("el => document.activeElement === el"))
        self.assertEqual(field.evaluate("el => [el.selectionStart, el.selectionEnd]"), [2, 6])
        self.assertEqual(field.evaluate("el => getComputedStyle(el).webkitTextSecurity"), "none")
        page.click('label[for="importModeFile"]')
        self.assertTrue(page.is_checked("#importModeFile"))
        page.click('label[for="importModeManual"]')
        self.assertTrue(page.is_checked("#importModeManual"))
        self.assertEqual(toggle.get_attribute("aria-pressed"), "false")
        self.assertEqual(field.input_value(), text)
        toggle.click()
        page.click("#importPreviewBtn")
        self.assertEqual(toggle.get_attribute("aria-pressed"), "false")
        page.wait_for_selector("#importApplyBtn:visible")
        shared.click()
        self.assertFalse(page.is_visible("#importApplyBtn"))
        self.assertTrue(page.is_disabled("#importApplyBtn"))
        self.assertFalse(page.is_visible("#importPreviewWrapper"))
        page.click("#importPreviewBtn")
        self.assertIn("请选择", page.inner_text("#importErrorAlert"))
        page.select_option("#importSpaceSelect", f"team:{team.pk}")
        page.wait_for_selector("#importAssetSelect:enabled")
        page.click("#importPreviewBtn")
        page.wait_for_selector("#importApplyBtn:visible")
        self.assertIn("Beta", page.inner_text("#importPreviewSummary"))
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.click("#importApplyBtn")
        self.assertEqual(TOTPEntry.objects.get(name="Imported").team_id, team.pk)

    def test_team_code_controls_keep_current_keyword_asset_and_team(self):
        personal = self._open_entries()
        team = Team.objects.create(owner=personal.user, name="Operations")
        team.memberships.create(user=personal.user, role="owner")
        asset = TeamAsset.objects.create(team=team, name="Server")
        entry = TOTPEntry.objects.create(
            team=team, user=personal.user, asset=asset, name="GitHub Mail", secret_encrypted=personal.secret_encrypted,
        )
        EntryPreference.objects.create(user=personal.user, entry=entry, favorite=True)
        page = self.page
        page.set_viewport_size({"width": 1280, "height": 800})
        page.goto(reverse("totp:list") + f"?space=team:{team.pk}")
        with page.expect_navigation():
            page.click(".token-category")
        self.assertEqual(page.input_value("#asset"), str(asset.pk))
        self.assertEqual(page.get_attribute("[data-filter-asset]", "aria-pressed"), "true")
        with page.expect_navigation():
            page.click(".token-category")
        self.assertEqual(page.input_value("#asset"), "")
        page.set_viewport_size({"width": 320, "height": 640})
        with page.expect_navigation():
            page.select_option("#asset", str(asset.pk))
        # 在同一事件循环切换收藏，覆盖搜索尚未发出请求的情况。
        with page.expect_navigation():
            page.evaluate("""() => {
                const q = document.getElementById('q');
                q.value = 'Git';
                q.dispatchEvent(new Event('input'));
                document.getElementById('favoritesFilter').click();
            }""")
        self.assertEqual(page.input_value("#q"), "Git")
        self.assertEqual(page.input_value("#asset"), str(asset.pk))
        self.assertIn("favorites=1", page.url)
        selected_url = page.url
        page.click('.team-code-nav a[aria-current="page"]')
        self.assertEqual(page.url, selected_url)
        self.assertTrue(page.evaluate("document.activeElement.matches('.token-heading h2')"))
        with page.expect_navigation():
            page.fill("#q", "Mail")
            page.select_option("#sortForm select", "name")
        self.assertEqual(page.input_value("#q"), "Mail")
        self.assertEqual(page.locator(".entry-name").count(), 1)
        with page.expect_navigation():
            page.click("#resetTeamFilters")
        self.assertEqual(page.input_value("#space"), f"team:{team.pk}")
        self.assertEqual(page.input_value("#q"), "")
        self.assertEqual(page.input_value("#asset"), "")
        self.assertNotIn("favorites=", page.url)
        self.assertEqual(page.input_value("#sortForm select"), "name")
        self.assertEqual(page.locator(".team-code-nav").count(), 1)

    def test_team_picker_assets_and_add_destination(self):
        personal = self._open_entries()
        page = self.page
        team = Team.objects.create(owner=personal.user, name="Operations")
        TeamMembership.objects.create(team=team, user=personal.user, role="owner")
        other = Team.objects.create(owner=personal.user, name="Read only")
        TeamMembership.objects.create(team=other, user=personal.user, role="member")
        asset = TeamAsset.objects.create(team=team, name="Server")
        TOTPEntry.objects.create(
            team=team, user=personal.user, asset=asset, name="Mail", secret_encrypted=personal.secret_encrypted,
        )
        page.goto(self._absolute_url(reverse("dashboard")))
        self.assertTrue(page.is_visible(".space-picker a.team-scope"))
        self.assertFalse(page.is_visible("#space"))
        page.evaluate("bootstrap.Modal.getOrCreateInstance(document.getElementById('addModal')).show()")
        picker = page.locator("#entryTeamSelect")
        destinations = page.locator("#importSpaceSelect")
        for select, value in ((picker, str(team.pk)), (destinations, f"team:{team.pk}")):
            self.assertTrue(select.is_disabled())
            self.assertFalse(select.is_visible())
            self.assertEqual(select.locator("option").count(), 1)
            self.assertEqual(select.locator("option").get_attribute("value"), value)
            self.assertIn("Operations", select.locator("option").text_content())
            self.assertIn("拥有者", select.locator("option").text_content())
        page.click("#addModal .team-scope")
        self.assertTrue(picker.is_visible())
        self.assertEqual(picker.input_value(), str(team.pk))
        page.wait_for_selector("#entryAssetSelect:enabled")
        self.assertTrue(page.is_disabled("#entryGroupSelect"))
        page.click("#addModal .space-picker label:first-child")
        self.assertTrue(picker.is_disabled())
        self.assertTrue(destinations.is_disabled())
        self.assertFalse(page.is_disabled("#entryGroupSelect"))
        page.click("#addModal .btn-close")
        with page.expect_navigation():
            page.click("#searchForm .team-scope")
        with page.expect_navigation():
            page.select_option("#space", f"team:{team.pk}")
        with page.expect_navigation():
            page.select_option("#asset", str(asset.pk))
        self.assertEqual(page.input_value("#asset"), str(asset.pk))
        self.assertTrue(destinations.is_enabled())
        self.assertTrue(picker.is_enabled())
        self.assertEqual(destinations.input_value(), f"team:{team.pk}")
        self.assertEqual(picker.input_value(), str(team.pk))
        self.assertEqual(page.locator("tr[data-id]").count(), 1)
        with page.expect_navigation():
            page.select_option("#space", f"team:{other.pk}")
        self.assertNotIn("asset=", page.url)
        self.assertFalse(page.is_visible("#addModal"))
        self.assertEqual(page.locator("tr[data-id]").count(), 0)

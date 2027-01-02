(() => {
  const { viewer, minutes, left, touch, logout, login } = document.currentScript.dataset;
  const csrf = document.querySelector('#navbarLogoutButton')?.form.elements.csrfmiddlewaretoken.value;
  const bus = 'BroadcastChannel' in window ? new BroadcastChannel('workspace-' + viewer) : null;
  const post = (url, check = false) => fetch(url, {
    method: 'POST', cache: 'no-store', redirect: 'manual', signal: window.appTimeoutSignal(10000),
    body: new URLSearchParams({ viewer, csrfmiddlewaretoken: csrf, check: check ? '1' : '0' }),
  });
  let timer, pending, locked = false, checking = false, activityWaiting = false, lastSent = 0;
  let timeout = Number(minutes) * 60000;
  let deadline = Date.now() + Number(left) * 1000;

  function clearPage() {
    locked = true;
    clearTimeout(timer);
    clearTimeout(pending);
    document.querySelector('#tbody')?.dispatchEvent(new Event('accesslost'));
    document.body.replaceChildren();
  }
  function showRetry(message, label, retry) {
    const panel = document.createElement('main');
    panel.className = 'container py-5';
    const status = document.createElement('p');
    status.setAttribute('role', 'alert');
    status.textContent = message;
    const button = document.createElement('button');
    button.className = 'btn btn-primary';
    button.textContent = label;
    button.addEventListener('click', retry, { once: true });
    panel.append(status, button);
    document.body.replaceChildren(panel);
    document.body.hidden = false;
    button.focus();
  }
  function signedOut() {
    clearPage();
    location.replace(login);
  }
  async function lock() {
    clearPage();
    try {
      const response = await post(logout);
      if (response.type === 'opaqueredirect') {
        bus?.postMessage('lock');
        return location.replace(login);
      }
    } catch { /* 未确认退出时不能跳回可能仍处于登录状态的首页。 */ }
    showRetry('已清空本页，暂时无法确认此设备已退出。请检查网络后重试。', '重新锁定', lock);
  }
  document.getElementById('lockNow')?.addEventListener('click', lock);
  document.addEventListener('sessionended', signedOut);
  function schedule() {
    clearTimeout(timer);
    if (locked) return;
    // 即使先前的状态核对尚未返回，也要在本地期限到达时先隐藏页面。
    if (timeout && Date.now() >= deadline) document.body.hidden = true;
    // 后台到期后另一标签可能已续期。恢复显示必须核对一次，不能只重设计时器。
    if (document.body.hidden) return sync(true);
    if (timeout) timer = setTimeout(schedule, deadline - Date.now());
  }
  if (bus) bus.onmessage = ({data}) => {
    if (data === 'lock') signedOut();
    else if (timeout && typeof data === 'number' && data > deadline) {
      deadline = data;
      schedule();
    }
  };
  schedule();
  // 静态页恢复前台时立即核对。已有账号、团队、回收站或列表同步的页面由原流程处理恢复，
  // 避免重复跳转丢失登录后的返回路径。定时只读核对可发现另一页新启用的空闲锁定。
  window.appPollVisible(() => {
    // 后台到期时核对会被推迟。遗漏可见性事件时，列表也必须先核对空闲锁。
    if (document.body.hidden || (timeout && Date.now() >= deadline)) return schedule();
    if (!document.querySelector('[data-account-sync], [data-tokens-url], #trashForm, script[data-home][data-role]')) sync(true);
  }, () => sync(true), 30000);
  document.addEventListener('visibilitychange', schedule);
  window.addEventListener('pageshow', event => { if (event.persisted) schedule(); });

  async function sync(check = false) {
    if (locked || document.hidden) return;
    if (checking) {
      // 慢速核对期间发生的真实操作合并为一次续期，核对本身不算活动。
      if (!check && !document.body.hidden) activityWaiting = true;
      return;
    }
    const sent = Date.now();
    const due = document.body.hidden || (timeout && sent >= deadline);
    if (due) {
      check = true;
      document.body.hidden = true;
    }
    if (check) checking = true;
    else lastSent = sent;
    try {
      const response = await post(touch, check);
      if (locked || (!check && checking)) return;
      if (response.type === 'opaqueredirect' || [401, 403].includes(response.status)) return signedOut();
      if (response.status !== 204) throw new Error('activity_unavailable');
      timeout = Number(response.headers.get('X-Idle-Timeout')) * 1000;
      deadline = sent + Number(response.headers.get('X-Idle-Left')) * 1000;
      document.querySelector('#tbody')?.dispatchEvent(new CustomEvent('privacychange', {
        detail: response.headers.get('X-Mask-Codes') === '1',
      }));
      if (check) {
        if (timeout && deadline <= Date.now()) return;
        const wasHidden = document.body.hidden;
        document.body.hidden = false;
        if (wasHidden) document.dispatchEvent(new Event('sessionverified'));
      } else if (timeout) bus?.postMessage(deadline);
    } catch {
      if (!locked && due) {
        clearPage();
        showRetry('暂时无法核对登录状态，已清空本页。请检查网络后重试。', '重新核对', () => location.replace(login));
      }
    } finally {
      if (check) {
        checking = false;
        if (activityWaiting) {
          activityWaiting = false;
          if (timeout && !document.body.hidden && Date.now() < deadline) sync();
        }
      }
      schedule();
    }
  }
  for (const event of ['pointerdown', 'keydown', 'wheel', 'touchstart']) {
    document.addEventListener(event, e => {
      if (e.isTrusted && timeout && !pending && !locked && !document.body.hidden) {
        pending = setTimeout(() => {
          pending = null;
          sync();
        }, Math.max(0, Math.min(lastSent + 10000, deadline - 1000) - Date.now()));
      }
    }, { passive: true });
  }
})();

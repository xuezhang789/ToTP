// 图片与摄像头画面只在本机识别，关闭弹窗即清空暂存的迁移链接。
window.TotpMigration = function (modal, onChange, setReading) {
  const panel = document.getElementById('migrationPanel');
  const files = document.getElementById('migrationFiles');
  const choose = document.getElementById('migrationChoose');
  const camera = document.getElementById('migrationCamera');
  const video = document.getElementById('migrationVideo');
  const status = document.getElementById('migrationStatus');
  const clear = document.getElementById('migrationClear');
  const group = document.getElementById('migrationGroup');
  const pages = new Set();
  let task = null;

  function report(message = '') {
    const count = pages.size ? '已读取 ' + pages.size + ' 张迁移码' : '尚未读取迁移码';
    status.textContent = message ? count + ' · ' + message : count;
    clear.disabled = !pages.size && !task;
  }

  function accept(value) {
    if (!value || !value.startsWith('otpauth-migration://offline?data=')) return false;
    if (!pages.has(value)) {
      if (pages.size >= 100) return false;
      pages.add(value);
      onChange();
      report('已自动去重，集齐后请预览');
    }
    return true;
  }

  function stop() {
    task = null;
    setReading(false);
    video.srcObject?.getTracks().forEach(track => track.stop());
    video.srcObject = null;
    video.hidden = true;
    camera.setAttribute('aria-pressed', 'false');
    camera.textContent = '连续扫码';
    choose.disabled = camera.disabled = false;
  }

  function reset() {
    stop();
    files.value = '';
    pages.clear();
    report();
    onChange();
  }

  async function readFiles(images) {
    if (!images.length || images.length > 100) return report('每次可选 1 至 100 张图片');
    stop();
    onChange();
    const current = task = {};
    setReading(true);
    choose.disabled = camera.disabled = true;
    report('正在识别…');
    let failed = 0;
    try {
      const reader = await window.TotpQrReader.load();
      for (const file of images) {
        if (task !== current) return;
        if (file.size > 8 * 1024 * 1024) { failed++; continue; }
        const image = new Image();
        const url = image.src = URL.createObjectURL(file);
        try {
          await image.decode();
          if (task !== current) return;
          if (image.naturalWidth * image.naturalHeight > 16000000 ||
              !accept(window.TotpQrReader.readImage(reader, image))) failed++;
        } catch {
          failed++;
        } finally {
          URL.revokeObjectURL(url);
        }
      }
      if (task === current) {
        stop();
        report(failed ? failed + ' 张无法识别，请提供每张 8 MB 以内的清晰迁移码图片' : '已自动去重，集齐后请预览');
      }
    } catch {
      if (task === current) {
        stop();
        report('识别组件加载失败，请重试或粘贴迁移链接');
      }
    }
  }

  camera.addEventListener('click', async () => {
    if (task) {
      stop();
      report();
      return;
    }
    onChange();
    const current = task = {};
    camera.setAttribute('aria-pressed', 'true');
    camera.textContent = '停止扫码';
    choose.disabled = true;
    report('正在打开相机…');
    try {
      const reader = await window.TotpQrReader.load();
      if (task !== current) return;
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: 'environment' }, width: { ideal: 960 } },
      });
      if (task !== current) {
        stream.getTracks().forEach(track => track.stop());
        return;
      }
      video.srcObject = stream;
      video.hidden = false;
      await video.play();
      if (task !== current) return;
      report('请依次对准每张迁移码');
      while (task === current) {
        const value = window.TotpQrReader.readImage(reader, video);
        if (value && !accept(value)) report('请扫描 Google 身份验证器导出的迁移码，最多 100 张');
        await new Promise(resolve => setTimeout(resolve, 500));
      }
    } catch {
      if (task === current) {
        stop();
        report('无法启动扫码，请检查相机权限或选择图片');
      }
    }
  });

  modal.addEventListener('paste', event => {
    if (panel.hidden || panel.closest('#importSource').hidden || !modal.classList.contains('show')) return;
    const images = Array.from(event.clipboardData?.files || []).filter(file => file.type.startsWith('image/'));
    if (images.length) {
      event.preventDefault();
      readFiles(images);
      return;
    }
    const text = event.clipboardData?.getData('text/plain')?.trim();
    if (!text?.startsWith('otpauth-migration://')) return;
    event.preventDefault();
    const links = text.split(/\s+/);
    if (links.length > 100) return report('每次最多读取 100 张迁移码');
    stop();
    onChange();
    const failed = links.filter(link => !accept(link)).length;
    report(failed ? failed + ' 条链接无法读取' : '已自动去重，集齐后请预览');
  });
  choose.addEventListener('click', () => files.click());
  files.addEventListener('change', () => {
    const images = Array.from(files.files);
    files.value = '';
    if (images.length) readFiles(images);
  });
  clear.addEventListener('click', reset);
  group.addEventListener('change', onChange);
  document.addEventListener('visibilitychange', () => {
    if (document.hidden && camera.getAttribute('aria-pressed') === 'true') {
      stop();
      report('已停止扫码');
    }
  });
  modal.addEventListener('hide.bs.modal', stop);
  return {
    reset, choose, group,
    show(enabled) {
      if (!enabled && !panel.hidden) reset();
      panel.hidden = !enabled;
    },
    destination(isTeam) {
      document.getElementById('migrationGroupField').hidden = isTeam || group.options.length < 2;
    },
    value() {
      if (task && camera.disabled) return '';
      stop();
      report();
      return Array.from(pages).join('\n');
    },
  };
};

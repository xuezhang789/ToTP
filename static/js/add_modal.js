(function () {
  const addForm = document.getElementById('addEntryForm');
  const addSubmitBtn = document.getElementById('addEntrySubmitBtn');
  const addAlert = document.getElementById('addEntryAlert');
  const teamSelect = document.getElementById('entryTeamSelect');
  const groupField = document.querySelector('[data-group-field]');
  const groupSelect = document.getElementById('entryGroupSelect');
  const assetField = document.querySelector('[data-asset-field]');
  const assetSelect = document.getElementById('entryAssetSelect');
  const assetUrlTemplateInput = document.getElementById('teamAssetOptionsUrl');
  const modal = document.getElementById('addModal');
  const modalBody = modal.querySelector('.modal-body');
  const qrInput = document.getElementById('qrFile');
  const pickFromGallery = document.getElementById('pickFromGallery');
  const secretField = document.getElementById('secretInput');
  const nameField = document.getElementById('addEntryName');

  function buildAssetUrl(teamId) {
    const template = assetUrlTemplateInput?.value || '';
    if (!template) {
      return '';
    }
    return template.replace('/0/', `/${teamId}/`);
  }

  function setAssetOptions(items) {
    if (!assetSelect) {
      return;
    }
    assetSelect.replaceChildren();
    const emptyOption = document.createElement('option');
    emptyOption.value = '';
    emptyOption.textContent = '未归属 · 全员可用';
    assetSelect.appendChild(emptyOption);
    (items || []).forEach((item) => {
      const opt = document.createElement('option');
      opt.value = String(item.id);
      opt.textContent = item.access_label ? item.name + ' · ' + item.access_label : item.name;
      opt.dataset.version = item.version || '';
      assetSelect.appendChild(opt);
    });
  }

  let assetRequest;
  function refreshTeamFields(requireSelection = false) {
    assetRequest?.abort();
    assetRequest = null;
    const isTeam = !teamSelect.disabled;
    const teamId = isTeam ? teamSelect.value : '';
    groupField.classList.toggle('d-none', isTeam || groupSelect.options.length < 2);
    groupSelect.disabled = isTeam;
    assetField.classList.toggle('d-none', !teamId);
    setAssetOptions([]);
    assetSelect.disabled = true;
    if (!teamId) return;
    assetSelect.options[0].textContent = '正在加载资产…';
    const url = buildAssetUrl(teamId);
    if (!url) {
      return;
    }
    const controller = new AbortController();
    assetRequest = controller;
    const timeout = setTimeout(() => controller.abort(), 10000);
    fetch(url, { headers: { 'X-Requested-With': 'fetch' }, signal: controller.signal })
      .then((resp) => resp.json())
      .then((data) => {
        if (controller !== assetRequest || !teamSelect.value) return;
        if (!data?.ok) throw new Error();
        setAssetOptions(data.assets || []);
        assetSelect.disabled = false;
        const config = window.TotpListConfig;
        if (config.defaultSpace === 'team:' + teamId && config.defaultAsset && config.defaultAsset !== '0') {
          assetSelect.value = config.defaultAsset;
        }
        if (requireSelection || assetSelect.selectedIndex < 0) {
          const placeholder = new Option('请重新选择资产', '', false, true);
          placeholder.disabled = true;
          assetSelect.prepend(placeholder);
          assetSelect.selectedIndex = 0;
          window.appInlineAlert(addAlert, 'warning', '资产或访问范围已变化，请重新选择资产并核对可见范围。');
          assetSelect.focus();
        }
      })
      .catch(() => {
        if (controller !== assetRequest || !teamSelect.value) return;
        assetSelect.options[0].textContent = '资产加载失败，点击保存重试';
      })
      .finally(() => {
        clearTimeout(timeout);
        if (controller === assetRequest) assetRequest = null;
      });
  }

  teamSelect.addEventListener('change', () => {
    addAlert.classList.add('d-none');
    refreshTeamFields();
  });
  modal.addEventListener('show.bs.modal', () => refreshTeamFields());
  modal.addEventListener('shown.bs.modal', () => { modalBody.scrollTop = 0; });
  let saving = false;
  modal.addEventListener('hide.bs.modal', event => {
    if (saving) event.preventDefault();
    else cancelScan();
  });
  addForm.addEventListener('submit', async event => {
    event.preventDefault();
    if (saving || addSubmitBtn.disabled) return;
    if (!teamSelect.disabled && !teamSelect.value) {
      window.appInlineAlert(addAlert, 'warning', '请选择要保存到的团队。');
      teamSelect.focus();
      return;
    }
    if (!teamSelect.disabled && assetSelect.disabled) {
      window.appInlineAlert(addAlert, 'warning', '资产尚未就绪，正在重新加载，请核对后再保存。');
      if (!assetRequest) refreshTeamFields();
      return;
    }
    if (!teamSelect.disabled && assetSelect.selectedOptions[0]?.disabled) {
      window.appInlineAlert(addAlert, 'warning', '请重新选择资产或“未归属”。');
      assetSelect.focus();
      return;
    }
    // 仅给提交数据补全名称。首次校验失败后允许用户继续修改服务名和账号。
    nameField.value = nameField.value.trim();
    const displayName = nameField.value || [addForm.elements.service.value.trim(), addForm.elements.account.value.trim()].filter(Boolean).join(' ');
    nameField.required = !displayName;
    if (Array.from(displayName).length > 64) {
      window.appInlineAlert(addAlert, 'warning', '请填写不超过 64 个字符的显示名称。');
      nameField.focus();
      return;
    }
    if (addForm.querySelector('.entry-details :invalid')) {
      addForm.querySelector('.entry-details').open = true;
      addForm.reportValidity();
      return;
    }
    if (!addForm.checkValidity()) {
      addForm.classList.add('was-validated');
      const invalid = window.appFocusFirstInvalid(addForm);
      const message = invalid === nameField ? '请输入名称。' : (secretField.validity.customError ? unsupported : '请选择二维码图片或粘贴密钥。');
      window.appInlineAlert(addAlert, 'warning', message);
      return;
    }
    saving = true;
    modalBody.inert = true;
    window.appSetButtonLoading(addSubmitBtn, true, { label: '保存中' });
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 15000);
    try {
      const headers = { 'X-Requested-With': 'fetch' };
      const params = new URLSearchParams(location.search);
      if (!['page', 'group', 'asset', 'q', 'favorites'].some(key => params.get(key))) {
        headers['X-List-Space'] = window.TotpListConfig.defaultSpace;
      }
      const body = new FormData(addForm);
      body.set('name', displayName);
      if (body.get('asset_id')) body.set('asset_version', assetSelect.selectedOptions[0].dataset.version);
      const response = await fetch(addForm.action, {
        method: 'POST', body, headers, signal: controller.signal,
      });
      if (response.redirected) {
        window.location.assign(response.url);
        return;
      }
      if (response.status === 404) {
        window.appInlineAlert(addAlert, 'danger', '团队不可用或权限已变更，请重新选择保存空间。');
        return;
      }
      const data = await response.json();
      modalBody.inert = false;
      if (!response.ok || !data.ok) {
        window.appInlineAlert(addAlert, 'danger', data.message || '保存失败，请检查权限。');
        if (data.field === 'asset_id') return refreshTeamFields(true);
        const field = addForm.elements.namedItem(data.field);
        if (field?.closest('details')) field.closest('details').open = true;
        field?.focus();
        return;
      }
      secretField.value = '';
      if (data.refresh) {
        saving = false;
        modal.dataset.listUpdated = data.message;
        bootstrap.Modal.getOrCreateInstance(modal).hide();
      } else {
        window.location.assign(data.redirect);
      }
    } catch {
      window.appInlineAlert(addAlert, 'danger', '未能确认保存结果，请检查网络并核对列表。');
    } finally {
      clearTimeout(timeout);
      saving = false;
      modalBody.inert = false;
      window.appSetButtonLoading(addSubmitBtn, false);
    }
  });

  const ZXING_SRC = 'https://cdn.jsdelivr.net/npm/@zxing/library@0.20.0/umd/index.min.js';
  const ZXING_INTEGRITY = 'sha384-DOP3OlIzNeWpufSZMxZihUYSqCAZFirsVmSAVg8ItvU9ac1FcQF6ZHjQ9CbCznNS';
  let readerPromise = null;

  function ensureCodeReader() {
    if (window.ZXing?.BrowserQRCodeReader) return Promise.resolve(window.ZXing);
    if (!readerPromise) {
      readerPromise = new Promise((resolve, reject) => {
        const script = document.createElement('script');
        script.id = 'zxing-script';
        script.src = ZXING_SRC;
        script.integrity = ZXING_INTEGRITY;
        script.crossOrigin = 'anonymous';
        const timeout = setTimeout(fail, 10000);
        function fail() {
          clearTimeout(timeout);
          script.onload = script.onerror = null;
          script.remove();
          readerPromise = null;
          reject(new Error('ZXing 加载失败'));
        }
        script.onload = () => {
          if (!window.ZXing?.BrowserQRCodeReader) return fail();
          clearTimeout(timeout);
          resolve(window.ZXing);
        };
        script.onerror = fail;
        document.head.appendChild(script);
      });
    }
    return readerPromise;
  }

  let activeScan;
  let autoName = '';
  let scanned = false;

  function fillLabel(text) {
    try {
      if (!/^otpauth:\/\/totp\//i.test(text)) return false;
      const url = new URL(text);
      const params = url.searchParams;
      if ([...params.keys()].some(key => key !== key.toLowerCase() && /^(secret|algorithm|digits|period|counter)$/i.test(key))) return false;
      if (!params.get('secret') || params.has('counter') ||
          ['secret', 'algorithm', 'digits', 'period'].some(key => params.getAll(key).length > 1) ||
          (params.get('algorithm') ?? 'SHA1').toUpperCase() !== 'SHA1' ||
          (params.get('digits') ?? '6') !== '6' || (params.get('period') ?? '30') !== '30') return false;
      const label = decodeURIComponent(url.pathname.slice(1)).trim() || params.get('issuer') || '';
      if (!nameField.value || nameField.value === autoName) {
        autoName = Array.from(label).slice(0, 64).join('');
        nameField.value = autoName;
      }
      return true;
    } catch {
      return false;
    }
  }

  const unsupported = '需要标准 TOTP 设置链接（SHA1、6 位、30 秒）。';
  function cancelScan() {
    if (!activeScan) return;
    if (activeScan.url) URL.revokeObjectURL(activeScan.url);
    activeScan = null;
    qrInput.disabled = addSubmitBtn.disabled = false;
    window.appSetButtonLoading(pickFromGallery, false);
  }

  secretField.addEventListener('input', () => {
    cancelScan();
    scanned = false;
    const text = secretField.value.trim();
    const isLink = /^otpauth:/i.test(text);
    const invalid = isLink && !fillLabel(text);
    if ((!isLink || invalid) && nameField.value === autoName) nameField.value = autoName = '';
    secretField.setCustomValidity(invalid ? unsupported : '');
    window.appInlineAlert(addAlert, 'danger', invalid ? unsupported : '');
  });

  async function decodeQrFile(file) {
    if (saving || !modal.classList.contains('show')) return;
    cancelScan();
    window.appInlineAlert(addAlert, 'danger', '');
    // 更换图片后不能误存上一张图片解出的密钥。
    if (scanned) {
      secretField.value = '';
      if (nameField.value === autoName) nameField.value = autoName = '';
      scanned = false;
    }
    if (file.size > 8 * 1024 * 1024) {
      window.appInlineAlert(addAlert, 'danger', '请选择 8 MB 以内的二维码图片。');
      return;
    }
    // 手动输入、粘贴新图片或关闭弹窗时，旧任务不再更新字段和按钮。
    const scan = {};
    activeScan = scan;
    qrInput.disabled = addSubmitBtn.disabled = true;
    window.appSetButtonLoading(pickFromGallery, true, { label: '识别中' });
    try {
      const ZXing = await ensureCodeReader();
      if (scan !== activeScan) return;
      const image = new Image();
      scan.url = image.src = URL.createObjectURL(file);
      await image.decode();
      if (scan !== activeScan) return;
      if (image.naturalWidth * image.naturalHeight > 16000000) {
        window.appInlineAlert(addAlert, 'danger', '图片分辨率过高，请裁剪至二维码区域。');
        return;
      }
      // 截图与相机照片的像素密度不同，先原尺寸读取，失败后换一个尺寸重试。
      const canvas = document.createElement('canvas');
      const ctx = canvas.getContext('2d', { willReadFrequently: true });
      const longest = Math.max(image.naturalWidth, image.naturalHeight);
      let result;
      for (const size of [Math.min(longest, 2048), 512, 384]) {
        canvas.width = Math.round(image.naturalWidth * size / longest);
        canvas.height = Math.round(image.naturalHeight * size / longest);
        ctx.drawImage(image, 0, 0, canvas.width, canvas.height);
        const pixels = new ZXing.HTMLCanvasElementLuminanceSource(canvas);
        const bitmap = new ZXing.BinaryBitmap(new ZXing.HybridBinarizer(pixels));
        try {
          result = new ZXing.QRCodeReader().decode(bitmap, new Map([[ZXing.DecodeHintType.TRY_HARDER, true]]));
          break;
        } catch {
          // 识别失败后尝试下一种尺寸。
        }
      }
      if (!result) {
        window.appInlineAlert(addAlert, 'danger', '未识别到二维码，请裁剪图片或粘贴设置链接。');
        return;
      }
      const text = (result?.getText?.() || result?.text || '').trim();
      if (!fillLabel(text)) {
        window.appInlineAlert(addAlert, 'danger', unsupported);
        return;
      }
      // 保留原始参数供服务端再次校验。
      window.appHideSensitiveFields(modal);
      secretField.value = text;
      scanned = true;
      secretField.setCustomValidity('');
      window.appInlineAlert(addAlert, 'success', '二维码已识别，请核对名称和保存空间。');
    } catch {
      if (scan === activeScan) {
        window.appInlineAlert(addAlert, 'danger', scan.url
          ? '未能识别二维码，请换一张清晰图片或粘贴设置链接。'
          : '二维码识别组件加载失败，请重试或直接粘贴密钥。');
      }
    } finally {
      if (scan === activeScan) cancelScan();
    }
  }

  pickFromGallery.addEventListener('click', () => qrInput.click());
  qrInput.addEventListener('change', () => {
    const file = qrInput.files?.[0];
    qrInput.value = '';
    if (file) decodeQrFile(file);
  });
  modal.addEventListener('paste', event => {
    const data = event.clipboardData;
    if (!data || data.types.includes('text/plain')) return;
    const image = Array.from(data.files).find(file => file.type.startsWith('image/'));
    if (!image) return;
    event.preventDefault();
    decodeQrFile(image);
  });

  function clearEntryForm() {
    cancelScan();
    autoName = '';
    scanned = false;
    addForm.reset();
    nameField.required = true;
    addForm.querySelector('.entry-details').open = false;
    secretField.setCustomValidity('');
    addForm.classList.remove('was-validated');
    window.appInlineAlert(addAlert, 'danger', '');
    assetRequest?.abort();
    assetRequest = null;
  }
  modal.addEventListener('hidden.bs.modal', clearEntryForm);
  window.addEventListener('pagehide', clearEntryForm);
})();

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
    emptyOption.textContent = '未归属';
    assetSelect.appendChild(emptyOption);
    (items || []).forEach((item) => {
      const opt = document.createElement('option');
      opt.value = String(item.id);
      opt.textContent = item.name;
      assetSelect.appendChild(opt);
    });
  }

  let assetRequest;
  function refreshTeamFields() {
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
        if (config.defaultSpace === 'team:' + teamId && config.defaultAsset) {
          assetSelect.value = config.defaultAsset;
          if (!assetSelect.value) assetSelect.selectedIndex = 0;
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
  const modal = document.getElementById('addModal');
  modal.addEventListener('show.bs.modal', refreshTeamFields);
  let saving = false;
  modal.addEventListener('hide.bs.modal', event => {
    if (saving) event.preventDefault();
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
    nameField.value = nameField.value.trim();
    if (!addForm.checkValidity()) {
      addForm.classList.add('was-validated');
      const invalid = window.appFocusFirstInvalid(addForm);
      const message = invalid === nameField ? '请输入名称。' : (secretField.validity.customError ? unsupported : '请选择二维码图片或粘贴密钥。');
      window.appInlineAlert(addAlert, 'warning', message);
      return;
    }
    saving = true;
    addForm.querySelector('.space-target').inert = true;
    window.appSetButtonLoading(addSubmitBtn, true, { label: '保存中' });
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 15000);
    try {
      const headers = { 'X-Requested-With': 'fetch' };
      const params = new URLSearchParams(location.search);
      if (!['page', 'group', 'asset', 'q'].some(key => params.get(key))) {
        headers['X-List-Space'] = window.TotpListConfig.defaultSpace;
      }
      const response = await fetch(addForm.action, {
        method: 'POST', body: new FormData(addForm), headers, signal: controller.signal,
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
      if (!response.ok || !data.ok) {
        window.appInlineAlert(addAlert, 'danger', data.message || '保存失败，请检查权限。');
        window.appFocusElement(addForm.elements.namedItem(data.field));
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
      addForm.querySelector('.space-target').inert = false;
      window.appSetButtonLoading(addSubmitBtn, false);
    }
  });

  const ZXING_SRC = 'https://cdn.jsdelivr.net/npm/@zxing/library@0.20.0/umd/index.min.js';
  const ZXING_INTEGRITY = 'sha384-DOP3OlIzNeWpufSZMxZihUYSqCAZFirsVmSAVg8ItvU9ac1FcQF6ZHjQ9CbCznNS';
  let readerPromise = null;

  function loadScriptOnce(src) {
    return new Promise((resolve, reject) => {
      if (window.ZXing?.BrowserQRCodeReader) {
        resolve(window.ZXing);
        return;
      }
      const existing = document.getElementById('zxing-script');
      if (existing) {
        existing.addEventListener('load', () => resolve(window.ZXing), { once: true });
        existing.addEventListener('error', () => reject(new Error('ZXing 加载失败')), { once: true });
        return;
      }
      const script = document.createElement('script');
      script.id = 'zxing-script';
      script.src = src;
      script.integrity = ZXING_INTEGRITY;
      script.crossOrigin = 'anonymous';
      script.async = true;
      script.onload = () => resolve(window.ZXing);
      script.onerror = () => reject(new Error('ZXing 加载失败'));
      document.head.appendChild(script);
    });
  }

  function ensureCodeReader() {
    if (readerPromise) {
      return readerPromise;
    }
    readerPromise = loadScriptOnce(ZXING_SRC).then((ZXing) => {
      if (!ZXing?.BrowserQRCodeReader) {
        throw new Error('未找到二维码识别器');
      }
      return ZXing;
    }).catch((error) => {
      readerPromise = null;
      document.getElementById('zxing-script')?.remove();
      throw error;
    });
    return readerPromise;
  }

  const secretField = document.getElementById('secretInput');
  const nameField = document.getElementById('addEntryName');
  let scanVersion = 0;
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
        autoName = label.slice(0, 64);
        nameField.value = autoName;
      }
      return true;
    } catch {
      return false;
    }
  }

  const unsupported = '需要标准 TOTP 设置链接（SHA1、6 位、30 秒）。';
  secretField.addEventListener('input', () => {
    scanVersion++;
    scanned = false;
    const text = secretField.value.trim();
    const invalid = /^otpauth:/i.test(text) && !fillLabel(text);
    if (!/^otpauth:/i.test(text) && nameField.value === autoName) nameField.value = autoName = '';
    secretField.setCustomValidity(invalid ? unsupported : '');
    window.appInlineAlert(addAlert, 'danger', invalid ? unsupported : '');
  });

  async function decodeQrFile(file, qrInput) {
    const addAlert = document.getElementById('addEntryAlert');
    const pickFromGallery = document.getElementById('pickFromGallery');
    function showError(message) {
      if (window.appNotify) {
        window.appNotify({ alertEl: addAlert, variant: 'danger', message });
        return;
      }
      if (!addAlert) return;
      addAlert.textContent = message;
      addAlert.classList.remove('d-none');
    }
    function clearError() {
      if (!addAlert) return;
      addAlert.textContent = '';
      addAlert.classList.add('d-none');
    }
    function setLoading(flag) {
      addSubmitBtn.disabled = flag;
      if (qrInput) {
        qrInput.disabled = flag;
      }
      if (pickFromGallery) {
        window.appSetButtonLoading(pickFromGallery, flag, { label: '识别中' });
      }
    }
    const version = ++scanVersion;
    let imageUrl;
    try {
      clearError();
      // 更换图片后不能误存上一张图片解出的密钥。
      if (scanned) {
        secretField.value = '';
        if (nameField.value === autoName) nameField.value = autoName = '';
        scanned = false;
      }
      if (file.size > 8 * 1024 * 1024) {
        showError('请选择 8 MB 以内的二维码图片');
        return;
      }
      setLoading(true);
      const ZXing = await ensureCodeReader();
      if (version !== scanVersion) return;
      imageUrl = URL.createObjectURL(file);
      const image = new Image();
      image.src = imageUrl;
      await image.decode();
      if (version !== scanVersion) return;
      if (image.naturalWidth * image.naturalHeight > 16000000) {
        showError('图片分辨率过高，请裁剪至二维码区域');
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
        showError('未识别到二维码，请裁剪图片或粘贴设置链接。');
        return;
      }
      const text = (result?.getText?.() || result?.text || '').trim();
      if (!fillLabel(text)) {
        showError(unsupported);
        return;
      }
      // 保留原始参数供服务端再次校验。
      window.appHideSensitiveFields(modal);
      secretField.value = text;
      scanned = true;
      secretField.setCustomValidity('');
      window.appInlineAlert(addAlert, 'success', '二维码已识别，请核对名称和保存空间。');
    } catch {
      if (version === scanVersion) showError('未能识别二维码，请换一张清晰图片或粘贴设置链接。');
    } finally {
      if (imageUrl) URL.revokeObjectURL(imageUrl);
      setLoading(false);
      if (qrInput) {
        qrInput.value = '';
      }
    }
  }

  function attachListener() {
    const qrInput = document.getElementById('qrFile');
    const pickFromGallery = document.getElementById('pickFromGallery');
    if (!qrInput || !pickFromGallery) {
      return;
    }

    qrInput.addEventListener('change', async (event) => {
      const file = event.target.files?.[0];
      if (!file) {
        return;
      }
      await decodeQrFile(file, qrInput);
    });

    pickFromGallery.addEventListener('click', () => {
      qrInput.click();
    });
  }

  attachListener();
  function clearEntryForm() {
    scanVersion++;
    autoName = '';
    scanned = false;
    addForm.reset();
    secretField.setCustomValidity('');
    addForm.classList.remove('was-validated');
    addAlert.classList.add('d-none');
    assetRequest?.abort();
    assetRequest = null;
  }
  modal.addEventListener('hidden.bs.modal', clearEntryForm);
  window.addEventListener('pagehide', clearEntryForm);
})();

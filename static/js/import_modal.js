(function (global) {
  const DEFAULT_TEXTS = {
    previewSummary: '预览结果如下，请确认后导入：',
    parseError: '解析失败，请检查格式',
    applyError: '导入失败，请稍后再试',
  };

  function defaultSummary(summary, state) {
    if (!summary) {
      return DEFAULT_TEXTS.previewSummary;
    }
    const base = `共 ${summary.total} 条，预计新增 ${summary.new} 条，跳过 ${summary.existing} 条重复。`;
    if (state.targetLabel && state.targetSpace !== 'personal') {
      return `导入到 ${state.targetLabel}。团队成员可查看和复制验证码。${base}`;
    }
    return `导入到个人空间。${base}`;
  }

  function getCsrfToken() {
    if (global.appGetCsrfToken) {
      return global.appGetCsrfToken();
    }
    const match = document.cookie.match(/(?:^|;\s*)csrftoken=([^;]+)/);
    return match ? decodeURIComponent(match[1]) : '';
  }

  function setButtonLoading(button, loading, label) {
    if (global.appSetButtonLoading) {
      global.appSetButtonLoading(button, loading, { label: label || '' });
      return;
    }
    if (!button) {
      return;
    }
    if (loading) {
      button.disabled = true;
      if (!button.dataset.originalLabel) {
        button.dataset.originalLabel = button.innerHTML;
      }
      const text = label || button.dataset.originalLabel || '';
      button.innerHTML = `<span class="spinner-border spinner-border-sm me-1" role="status" aria-hidden="true"></span>${text}`;
    } else {
      button.disabled = false;
      if (button.dataset.originalLabel) {
        button.innerHTML = button.dataset.originalLabel;
        delete button.dataset.originalLabel;
      }
    }
  }

  function init(options) {
    const config = Object.assign(
      {
        modalId: 'importModal',
        previewUrl: '',
        applyUrl: '',
        defaultSpace: 'personal',
        summaryFormatter: defaultSummary,
      },
      options || {}
    );

    const modalEl = document.getElementById(config.modalId);
    if (!modalEl) {
      console.warn('[TotpImportModal] 未找到导入模态框元素');
      return null;
    }
    if (modalEl.dataset.importModalInitialized === '1') {
      return modalEl.__totpImportModal || null;
    }

    // 在选择备份和填写口令之前确认身份，避免跳转后丢失用户输入。
    if (modalEl.dataset.reauthUrl) {
      function confirmBeforeInput(event) {
        event.preventDefault();
        const next = new URLSearchParams({
          space: config.defaultSpace || 'personal',
          modal: event.currentTarget === modalEl ? 'import' : 'export_encrypted',
        });
        for (const key of ['q', 'group', 'asset', 'page']) {
          const value = new URLSearchParams(location.search).get(key);
          if (value) next.set(key, value);
        }
        const url = new URL(modalEl.dataset.reauthUrl, location.origin);
        url.searchParams.set('next', modalEl.dataset.listUrl + '?' + next);
        window.location.assign(url);
      }
      modalEl.addEventListener('show.bs.modal', confirmBeforeInput);
      document.getElementById('exportEncryptedModal')?.addEventListener('show.bs.modal', confirmBeforeInput);
    }

    const importModeRadios = modalEl.querySelectorAll('input[name="importMode"]');
    const importManualPanel = document.getElementById('importManualPanel');
    const importManualText = document.getElementById('importManualText');
    const importFilePanel = document.getElementById('importFilePanel');
    const importFileInput = document.getElementById('importFileInput');
    const password = document.getElementById('backupPassword');
    const passwordField = document.getElementById('backupPasswordField');
    let previewRequest;
    const importSpaceSelect = document.getElementById('importSpaceSelect');
    const importAssetField = document.getElementById('importAssetField');
    const importAssetSelect = document.getElementById('importAssetSelect');
    const importAssetUrlTemplate = document.getElementById('teamAssetOptionsUrlForImport');
    const importPreviewBtn = document.getElementById('importPreviewBtn');
    const importApplyBtn = document.getElementById('importApplyBtn');
    const importErrorAlert = document.getElementById('importErrorAlert');
    const importWarningAlert = document.getElementById('importWarningAlert');
    const importWarningList = document.getElementById('importWarningList');
    const importPreviewWrapper = document.getElementById('importPreviewWrapper');
    const importPreviewBody = document.getElementById('importPreviewBody');
    const importPreviewSummary = document.getElementById('importPreviewSummary');

    const state = {
      previewToken: '',
      targetSpace: null,
      targetLabel: '',
      targetAssetId: '',
    };
    let assetRequestController = null;

    function getCurrentSpace() {
      if (!importSpaceSelect) return config.defaultSpace;
      return importSpaceSelect.disabled ? 'personal' : importSpaceSelect.value;
    }

    function parseTeamId(space) {
      if (!space || typeof space !== 'string') {
        return '';
      }
      if (!space.startsWith('team:')) {
        return '';
      }
      return space.slice(5).trim();
    }

    function buildAssetUrl(teamId) {
      const template = importAssetUrlTemplate?.value || '';
      if (!template) {
        return '';
      }
      return template.replace('/0/', `/${teamId}/`);
    }

    function setAssetOptions(items) {
      if (!importAssetSelect) {
        return;
      }
      importAssetSelect.replaceChildren();
      const emptyOption = document.createElement('option');
      emptyOption.value = '';
      emptyOption.textContent = '未归属';
      importAssetSelect.appendChild(emptyOption);
      (items || []).forEach((item) => {
        const opt = document.createElement('option');
        opt.value = String(item.id);
        opt.textContent = item.name;
        importAssetSelect.appendChild(opt);
      });
    }

    async function refreshAssetField(requireSelection = false) {
      const teamId = parseTeamId(getCurrentSpace());
      importAssetField.classList.toggle('d-none', !teamId);
      assetRequestController?.abort();
      assetRequestController = null;
      setAssetOptions([]);
      importAssetSelect.disabled = !!teamId;
      if (!teamId) return;

      const controller = new AbortController();
      assetRequestController = controller;
      importAssetSelect.options[0].textContent = '正在加载资产…';
      const timeout = setTimeout(() => controller.abort(), 10000);
      try {
        const response = await fetch(buildAssetUrl(teamId), {
          headers: { 'X-Requested-With': 'fetch' }, signal: controller.signal,
        });
        const data = await response.json();
        if (controller !== assetRequestController) return;
        if (!response.ok || !data.ok) throw new Error();
        setAssetOptions(data.assets);
        if (state.targetAssetId) importAssetSelect.value = state.targetAssetId;
        if (requireSelection || importAssetSelect.selectedIndex < 0) {
          state.targetAssetId = '';
          const placeholder = new Option('请重新选择资产', '', false, true);
          placeholder.disabled = true;
          importAssetSelect.prepend(placeholder);
          importAssetSelect.selectedIndex = 0;
          showImportError('资产已变更，请重新选择并预览。');
        }
        importAssetSelect.disabled = false;
      } catch {
        if (controller === assetRequestController) {
          importAssetSelect.options[0].textContent = '资产加载失败，请重试';
          showImportError('资产加载失败，请点击预览重试。');
        }
      } finally {
        clearTimeout(timeout);
        if (controller === assetRequestController) assetRequestController = null;
      }
    }

    function currentImportMode() {
      const active = Array.from(importModeRadios).find((radio) => radio.checked);
      return active ? active.value : 'manual';
    }

    function hideImportFeedback() {
      importErrorAlert?.classList.add('d-none');
      if (importWarningAlert && importWarningList) {
        importWarningAlert.classList.add('d-none');
        importWarningList.replaceChildren();
      }
    }

    function showImportError(message) {
      if (global.appNotify) {
        global.appNotify({ alertEl: importErrorAlert, variant: 'danger', message: message || DEFAULT_TEXTS.parseError });
        return;
      }
      if (!importErrorAlert) {
        return;
      }
      importErrorAlert.textContent = message;
      importErrorAlert.classList.toggle('d-none', !message);
    }

    function focusImportInput(mode) {
      const focusTarget = (element) => {
        if (!element) {
          return;
        }
        if (global.appFocusElement) {
          global.appFocusElement(element);
          return;
        }
        element.focus();
      };
      if (mode === 'file') {
        focusTarget(importFileInput);
        return;
      }
      focusTarget(importManualText);
    }

    function showImportWarnings(warnings) {
      if (!importWarningAlert || !importWarningList) {
        return;
      }
      importWarningList.replaceChildren();
      if (warnings && warnings.length) {
        warnings.forEach((text) => {
          const li = document.createElement('li');
          li.textContent = text;
          importWarningList.appendChild(li);
        });
        importWarningAlert.classList.remove('d-none');
      } else {
        importWarningAlert.classList.add('d-none');
      }
    }

    function clearPreviewState() {
      previewRequest?.abort();
      previewRequest = null;
      importPreviewBtn.hidden = false;
      importPreviewBody?.replaceChildren();
      setButtonLoading(importPreviewBtn, false);
      state.previewToken = '';
      if (importPreviewWrapper) importPreviewWrapper.hidden = true;
      if (importPreviewSummary) {
        importPreviewSummary.textContent = DEFAULT_TEXTS.previewSummary;
      }
      if (importApplyBtn) {
        importApplyBtn.hidden = true;
        importApplyBtn.disabled = true;
      }
    }

    function setImportMode(mode) {
      window.appHideSensitiveFields(modalEl);
      if (mode === 'file') {
        importManualPanel?.classList.add('d-none');
        importFilePanel?.classList.remove('d-none');
      } else {
        importManualPanel?.classList.remove('d-none');
        importFilePanel?.classList.add('d-none');
      }
      hideImportFeedback();
      clearPreviewState();
      if (importApplyBtn) {
        delete importApplyBtn.dataset.originalLabel;
        importApplyBtn.innerHTML = '确认导入';
      }
      setButtonLoading(importPreviewBtn, false);
    }

    function resetModal() {
      state.previewToken = '';
      state.targetLabel = '';
      state.targetAssetId = '';
      if (assetRequestController) {
        assetRequestController.abort();
        assetRequestController = null;
      }
      state.targetSpace = null;
      if (importAssetSelect) {
        importAssetSelect.value = '';
      }

      if (importManualText) {
        importManualText.value = '';
      }
      if (importFileInput) {
        importFileInput.value = '';
        password.value = '';
        passwordField.classList.add('d-none');
      }
      hideImportFeedback();
      importPreviewBody?.replaceChildren();
      clearPreviewState();
      setButtonLoading(importPreviewBtn, false);
      if (importModeRadios.length) {
        importModeRadios.forEach((radio) => {
          radio.checked = radio.value === 'manual';
        });
        setImportMode('manual');
      }
    }

    function renderImportPreview(entries, summary) {
      if (!importPreviewWrapper || !importPreviewBody) {
        return;
      }
      importPreviewBody.replaceChildren();
      entries.forEach((entry) => {
        const tr = document.createElement('tr');
        const nameTd = document.createElement('td');
        nameTd.textContent = entry.name || '—';

        const groupTd = document.createElement('td');
        groupTd.textContent = entry.group || '—';

        const sourceTd = document.createElement('td');
        sourceTd.textContent = entry.source || '—';

        const statusTd = document.createElement('td');
        statusTd.className = 'text-nowrap';
        const badge = document.createElement('span');
        badge.className = entry.exists ? 'badge text-bg-secondary' : 'badge text-bg-success';
        badge.textContent = entry.exists ? '已存在' : '新建';
        statusTd.appendChild(badge);

        tr.appendChild(nameTd);
        tr.appendChild(groupTd);
        tr.appendChild(sourceTd);
        tr.appendChild(statusTd);
        importPreviewBody.appendChild(tr);
      });
      if (importPreviewSummary) {
        importPreviewSummary.textContent = config.summaryFormatter(summary, state);
      }
      importPreviewWrapper.hidden = false;
    }

    function handleSpaceChange() {
      state.targetSpace = getCurrentSpace();
      state.targetLabel = '';
      state.targetAssetId = '';
      if (importAssetSelect) {
        importAssetSelect.value = '';
      }
      refreshAssetField();
      clearPreviewState();
      hideImportFeedback();
    }

    function handleAssetChange() {
      state.targetAssetId = (importAssetSelect?.value || '').trim();
      clearPreviewState();
      hideImportFeedback();
    }

    function submitPreview() {
      window.appHideSensitiveFields(modalEl);
      hideImportFeedback();
      clearPreviewState();
      const mode = currentImportMode();
      const formData = new FormData();
      formData.append('mode', mode);
      const currentSpace = getCurrentSpace();
      if (!currentSpace) {
        showImportError('请选择要导入到的团队。');
        importSpaceSelect.focus();
        return;
      }
      formData.append('space', currentSpace);
      const teamId = parseTeamId(currentSpace);
      if (teamId && importAssetSelect.disabled) {
        if (!assetRequestController) refreshAssetField();
        showImportError('正在加载资产，请核对后重新预览。');
        return;
      }
      if (teamId && importAssetSelect) {
        if (importAssetSelect.selectedOptions[0]?.disabled) {
          showImportError('请先选择资产或“未归属”。');
          importAssetSelect.focus();
          return;
        }
        formData.append('asset_id', (importAssetSelect.value || '').trim());
      }
      if (mode === 'file') {
        const file = importFileInput?.files?.[0];
        if (!file) {
          showImportError('请选择要导入的文件');
          focusImportInput(mode);
          return;
        }
        formData.append('file', file);
        if (password.value) formData.append('passphrase', password.value);
      } else {
        const value = importManualText?.value.trim() || '';
        if (!value) {
          showImportError('请粘贴待导入的内容');
          focusImportInput(mode);
          return;
        }
        formData.append('manual_text', value);
      }

      setButtonLoading(importPreviewBtn, true, '解析中...');

      const controller = new AbortController();
      previewRequest = controller;
      const timeout = setTimeout(() => controller.abort(), 30000);
      fetch(config.previewUrl, {
        signal: controller.signal,
        method: 'POST',
        headers: {
          'X-CSRFToken': getCsrfToken(),
        },
        body: formData,
        credentials: 'same-origin',
      })
        .then(async (resp) => {
          const data = await resp.json().catch(() => ({}));
          if (controller !== previewRequest) return;
          if (!resp.ok || !data.ok) {
            if (data.error === 'invalid_asset') refreshAssetField(true);
            const message = (data.errors && data.errors[0]) || data.error || DEFAULT_TEXTS.parseError;
            throw new Error(message);
          }
          password.value = '';
          state.previewToken = data.preview_token || '';
          state.targetSpace = currentSpace;
          state.targetLabel = data.target_label || (state.targetSpace === 'personal' ? '个人空间' : '');
          if (data.asset_name) state.targetLabel += ' / ' + data.asset_name;
          state.targetAssetId = (data.asset_id || '').toString();
          if (importAssetSelect) {
            importAssetSelect.value = state.targetAssetId;
          }
          renderImportPreview(data.entries, data.summary);
          showImportWarnings(data.warnings || []);
          const hasNew = data.summary.new > 0;
          importPreviewBtn.hidden = true;
          importApplyBtn.hidden = !hasNew;
          importApplyBtn.disabled = !hasNew;
          if (!hasNew) importPreviewSummary.textContent += ' 无需重复导入。';
          importPreviewWrapper.scrollIntoView({ block: 'nearest' });
          if (typeof config.onPreviewSuccess === 'function') {
            config.onPreviewSuccess(data);
          }
        })
        .catch((err) => {
          if (controller !== previewRequest) return;
          const network = controller.signal.aborted || err instanceof TypeError;
          showImportError(network ? '预览失败，请检查网络后重试。' : err.message || DEFAULT_TEXTS.parseError);
          importErrorAlert.scrollIntoView({ block: 'nearest' });
        })
        .finally(() => {
          clearTimeout(timeout);
          if (controller === previewRequest) {
            previewRequest = null;
            setButtonLoading(importPreviewBtn, false);
          }
        });
    }

    const importBody = modalEl.querySelector('.modal-body');
    modalEl.addEventListener('hide.bs.modal', event => {
      if (importBody.inert) event.preventDefault();
    });

    function submitApply() {
      if (importBody.inert) return;
      window.appHideSensitiveFields(modalEl);
      if (!state.previewToken) {
        showImportError('请先完成预览');
        return;
      }
      importBody.inert = true;
      setButtonLoading(importApplyBtn, true, '导入中...');
      fetch(config.applyUrl, {
        signal: AbortSignal.timeout?.(30000),
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-CSRFToken': getCsrfToken(),
        },
        body: JSON.stringify({ preview_token: state.previewToken }),
        credentials: 'same-origin',
      })
        .then(async (resp) => {
          const data = await resp.json().catch(() => ({}));
          if (data && data.error === 'reauth_required' && data.redirect) {
            window.location.href = data.redirect;
            return;
          }
          if (!resp.ok || !data.ok) {
            if (data.error === 'invalid_asset') {
              refreshAssetField(true);
              throw new Error('资产已变更，请重新选择并预览。');
            }
            const message = (data.error === 'preview_expired' || data.error === 'preview_invalid')
              ? '导入预览已失效，请重新预览后再导入'
              : (data.error || DEFAULT_TEXTS.applyError);
            throw new Error(message);
          }
          importBody.inert = false;
          if (typeof config.onApplySuccess === 'function') {
            config.onApplySuccess(data);
            return;
          }
          if (data.redirect) {
            window.location.href = data.redirect;
          } else {
            window.location.reload();
          }
        })
        .catch((err) => {
          importBody.inert = false;
          setButtonLoading(importApplyBtn, false);
          clearPreviewState();
          const connectionError = err.name === 'TimeoutError' || err instanceof TypeError;
          showImportError(connectionError ? '未能确认导入结果，请检查列表后重新预览。' : err.message || DEFAULT_TEXTS.applyError);
          importErrorAlert.scrollIntoView({ block: 'nearest' });
        });
    }

    if (importModeRadios.length) {
      importModeRadios.forEach((radio) => {
        radio.addEventListener('change', () => setImportMode(radio.value));
      });
      setImportMode(currentImportMode());
    }

    modalEl.addEventListener('show.bs.modal', event => {
      if (event.defaultPrevented) return;
      state.targetAssetId = config.defaultAsset && config.defaultAsset !== '0' ? config.defaultAsset : '';
      refreshAssetField();
    });
    importSpaceSelect?.addEventListener('change', handleSpaceChange);
    importAssetSelect?.addEventListener('change', handleAssetChange);
    function inputChanged() {
      clearPreviewState();
      hideImportFeedback();
    }
    importManualText?.addEventListener('input', inputChanged);
    password.addEventListener('input', inputChanged);
    importFileInput?.addEventListener('change', () => {
      window.appHideSensitiveFields(modalEl);
      clearPreviewState();
      hideImportFeedback();
      password.value = '';
      passwordField.classList.toggle('d-none', !/\.json$/i.test(importFileInput.files[0]?.name || ''));
    });
    importPreviewBtn?.addEventListener('click', submitPreview);
    importApplyBtn?.addEventListener('click', submitApply);
    modalEl.addEventListener('hidden.bs.modal', resetModal);
    global.addEventListener('pagehide', resetModal);

    modalEl.dataset.importModalInitialized = '1';
    const api = { reset: resetModal };
    modalEl.__totpImportModal = api;
    return api;
  }

  global.TotpImportModal = Object.assign(global.TotpImportModal || {}, { init });
})(window);

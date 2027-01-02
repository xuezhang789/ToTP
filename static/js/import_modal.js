(function (global) {
  const DEFAULT_TEXTS = {
    parseError: '解析失败，请检查格式',
    applyError: '导入失败，请稍后再试',
  };

  function defaultSummary(summary) {
    if (!summary.new) return `识别到的 ${summary.total} 条账号均已存在，无需重复导入。`;
    return `识别到 ${summary.total} 条，预计新增 ${summary.new} 条`
      + (summary.existing ? `，跳过同名账号 ${summary.existing} 条。` : '。');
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
    button.disabled = loading;
    if (loading) {
      button.dataset.originalLabel = button.textContent;
      button.textContent = label;
    } else if (button.dataset.originalLabel) {
      button.textContent = button.dataset.originalLabel;
      delete button.dataset.originalLabel;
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
        for (const key of ['q', 'group', 'asset', 'page', 'favorites', 'sort', 'tag', 'service', 'recent', 'mark']) {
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

    const importBody = modalEl.querySelector('.modal-body');
    const importSource = document.getElementById('importSource');
    const importModeRadios = modalEl.querySelectorAll('input[name="importMode"]');
    const importManualPanel = document.getElementById('importManualPanel');
    const importManualText = document.getElementById('importManualText');
    const importFilePanel = document.getElementById('importFilePanel');
    const importFileInput = document.getElementById('importFileInput');
    const password = document.getElementById('backupPassword');
    const passwordField = document.getElementById('backupPasswordField');
    let previewRequest;
    let applyRequest;
    const importSpaceSelect = document.getElementById('importSpaceSelect');
    const importAssetField = document.getElementById('importAssetField');
    const importAssetSelect = document.getElementById('importAssetSelect');
    const importCancelBtn = document.getElementById('importCancelBtn');
    const importEditBtn = document.getElementById('importEditBtn');
    const importPreviewBtn = document.getElementById('importPreviewBtn');
    const importApplyBtn = document.getElementById('importApplyBtn');
    const importFileName = document.getElementById('importFileName');
    const importErrorAlert = document.getElementById('importErrorAlert');
    const importWarningAlert = document.getElementById('importWarningAlert');
    const importWarningList = document.getElementById('importWarningList');
    const importPreviewWrapper = document.getElementById('importPreviewWrapper');
    const importPreviewBody = document.getElementById('importPreviewBody');
    const importPreviewSummary = document.getElementById('importPreviewSummary');
    const importPreviewTarget = document.getElementById('importPreviewTarget');
    const importPreviewAccess = document.getElementById('importPreviewAccess');
    const importPreviewCounts = document.getElementById('importPreviewCounts');
    const importGroupHeading = document.getElementById('importGroupHeading');
    let readingImages = false;
    const migration = window.TotpMigration(modalEl, inputChanged, reading => {
      readingImages = reading;
      importPreviewBtn.disabled = readingImages || !!assetRequestController || !!previewRequest;
    });
    const checkAll = document.getElementById('importCheckAll');
    const checkLabel = document.getElementById('importCheckLabel');
    const selected = new Set();
    let available = [];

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

    function setAssetOptions(items) {
      if (!importAssetSelect) {
        return;
      }
      importAssetSelect.replaceChildren();
      const emptyOption = document.createElement('option');
      emptyOption.value = '';
      emptyOption.textContent = '未归属 · 全员可用';
      importAssetSelect.appendChild(emptyOption);
      (items || []).forEach((item) => {
        const opt = document.createElement('option');
        opt.value = String(item.id);
        opt.textContent = item.access_label ? item.name + ' · ' + item.access_label : item.name;
        opt.dataset.version = item.version || '';
        importAssetSelect.appendChild(opt);
      });
    }

    async function refreshAssetField(requireSelection = false) {
      const teamId = parseTeamId(getCurrentSpace());
      migration.destination(!!teamId);
      importAssetField.classList.toggle('d-none', !teamId);
      importAssetField.hidden = !teamId;
      assetRequestController?.abort();
      assetRequestController = null;
      setAssetOptions([]);
      importAssetSelect.disabled = true;
      importPreviewBtn.disabled = !!teamId || readingImages;
      if (!teamId) return;

      const controller = new AbortController();
      assetRequestController = controller;
      importAssetSelect.options[0].textContent = '正在加载资产…';
      const timeout = setTimeout(() => controller.abort(), 10000);
      try {
        const response = await fetch(config.teamAssetOptionsUrl(teamId), {
          headers: { 'X-Requested-With': 'fetch' }, signal: controller.signal,
        });
        const data = await response.json();
        if (controller !== assetRequestController) return;
        if (!response.ok || !data.ok) throw new Error();
        setAssetOptions(data.assets);
        if (state.targetAssetId) importAssetSelect.value = state.targetAssetId;
        importAssetSelect.disabled = false;
        if (requireSelection || importAssetSelect.selectedIndex < 0) {
          state.targetAssetId = '';
          const placeholder = new Option('请重新选择资产', '', false, true);
          placeholder.disabled = true;
          importAssetSelect.prepend(placeholder);
          importAssetSelect.selectedIndex = 0;
          showImportError('资产已变更，请重新选择并预览。', importAssetSelect);
        }
      } catch {
        if (controller === assetRequestController) {
          importAssetSelect.options[0].textContent = '资产加载失败，请重试';
          showImportError('资产加载失败，请点击预览重试。');
        }
      } finally {
        clearTimeout(timeout);
        if (controller === assetRequestController) {
          assetRequestController = null;
          importPreviewBtn.disabled = readingImages;
        }
      }
    }

    function currentImportMode() {
      const active = Array.from(importModeRadios).find((radio) => radio.checked);
      return active ? active.value : 'manual';
    }

    function showImportError(message, field) {
      window.appHideSensitiveFields(modalEl);
      // 窄屏下将目标错误放在选择器旁，避免提示被输入区推到屏幕外。
      if (field === importSpaceSelect || field === importAssetSelect) importSource.before(importErrorAlert);
      else importSource.after(importErrorAlert);
      importErrorAlert.textContent = message || DEFAULT_TEXTS.parseError;
      importErrorAlert.classList.remove('d-none');
      importErrorAlert.hidden = false;
      (field || importErrorAlert).focus({ preventScroll: true });
      importErrorAlert.scrollIntoView({ block: 'nearest' });
    }

    // 大备份只渲染可见页。翻页不重新请求预览，确认仍使用整批预览凭据。
    function pagedPreview(id, label, render) {
      const select = document.getElementById(id);
      const size = 50;
      let items = [];
      function showPage() {
        const start = Number(select.value);
        render(items.slice(start, start + size));
      }
      select.addEventListener('change', showPage);
      return values => {
        items = values;
        select.hidden = items.length <= size;
        const options = document.createDocumentFragment();
        if (!select.hidden) {
          for (let i = 0; i < items.length; i += size) {
            const range = (i + 1) + '–' + Math.min(i + size, items.length);
            options.append(new Option(label + ' ' + range + ' / 共 ' + items.length + ' 条', i));
          }
        }
        select.replaceChildren(options);
        showPage();
      };
    }

    const showPreviewRows = pagedPreview('importPreviewPage', '明细', renderPreviewRows);
    const showImportWarnings = pagedPreview('importWarningPage', '提示', warnings => {
      importWarningList.replaceChildren();
      for (const text of warnings) {
        const li = document.createElement('li');
        li.textContent = text;
        importWarningList.appendChild(li);
      }
      importWarningAlert.hidden = !warnings.length;
      importWarningList.scrollTop = 0;
    });

    // 目的地在预览时仍可修改。返回编辑只撤销本次预览，保留原始文本或文件。
    function clearPreviewState() {
      previewRequest?.abort();
      previewRequest = null;
      setButtonLoading(importPreviewBtn, false);
      importPreviewBtn.disabled = !!assetRequestController || readingImages;
      state.previewToken = '';
      selected.clear();
      available = [];
      importErrorAlert.classList.add('d-none');
      importErrorAlert.hidden = true;
      importErrorAlert.textContent = '';
      importSource.hidden = false;
      importPreviewWrapper.hidden = true;
      showPreviewRows([]);
      importPreviewTarget.textContent = '';
      importPreviewAccess.textContent = '';
      importPreviewCounts.textContent = '';
      showImportWarnings([]);
      importEditBtn.hidden = true;
      importCancelBtn.hidden = false;
      importPreviewBtn.hidden = false;
      importApplyBtn.hidden = true;
      importApplyBtn.disabled = true;
    }

    function setImportMode(mode) {
      window.appHideSensitiveFields(modalEl);
      importManualPanel.hidden = mode !== 'manual';
      importFilePanel.hidden = mode !== 'file';
      migration.show(mode === 'migration');
      clearPreviewState();
    }

    function resetModal() {
      if (applyRequest) {
        applyRequest.abort();
        setApplying(false);
      }
      state.targetSpace = null;
      state.targetLabel = '';
      state.targetAssetId = '';
      assetRequestController?.abort();
      assetRequestController = null;
      importAssetSelect.value = '';
      importManualText.value = '';
      importFileInput.value = '';
      importFileName.textContent = '未选择文件';
      password.value = '';
      migration.reset();
      migration.group.value = migration.group.querySelector('option[selected]')?.value || '';
      passwordField.hidden = true;
      for (const radio of importModeRadios) radio.checked = radio.defaultChecked;
      setImportMode(currentImportMode());
      importBody.scrollTop = 0;
    }

    function updateSelection() {
      checkAll.checked = selected.size === available.length;
      checkAll.indeterminate = selected.size > 0 && selected.size < available.length;
      importApplyBtn.disabled = selected.size === 0;
      importApplyBtn.textContent = '确认导入 ' + selected.size + ' 条';
    }

    checkAll.addEventListener('change', () => {
      selected.clear();
      if (checkAll.checked) available.forEach(index => selected.add(index));
      importPreviewBody.querySelectorAll('input').forEach(box => { box.checked = checkAll.checked; });
      updateSelection();
    });

    function renderPreviewRows(entries) {
      const personal = state.targetSpace === 'personal';
      importGroupHeading.hidden = !personal;
      const rows = document.createDocumentFragment();
      for (const entry of entries) {
        const tr = document.createElement('tr');
        const nameTd = document.createElement('td');
        nameTd.className = 'text-break';
        nameTd.textContent = entry.name || '—';
        if (!entry.exists) {
          const box = document.createElement('input');
          box.type = 'checkbox';
          box.checked = selected.has(entry.index);
          box.className = 'form-check-input';
          box.setAttribute('aria-label', '导入 ' + entry.name);
          box.addEventListener('change', () => {
            if (box.checked) selected.add(entry.index);
            else selected.delete(entry.index);
            updateSelection();
          });
          nameTd.prepend(box);
        }

        const groupTd = document.createElement('td');
        groupTd.hidden = !personal;
        groupTd.className = 'text-break';
        groupTd.textContent = personal ? entry.group || '未分组' : '';

        const sourceTd = document.createElement('td');
        sourceTd.textContent = entry.source || '—';
        if (entry.options) {
          const options = document.createElement('small');
          options.className = 'd-block';
          const {algorithm, digits, period} = entry.options;
          options.textContent = algorithm + ' · ' + digits + ' 位 · ' + period + ' 秒';
          sourceTd.append(options);
        }

        const statusTd = document.createElement('td');
        statusTd.className = 'text-nowrap';
        const badge = document.createElement('span');
        badge.className = entry.exists ? 'badge text-bg-secondary' : 'badge text-bg-success';
        badge.textContent = entry.exists ? '跳过' : '新增';
        statusTd.appendChild(badge);

        tr.append(nameTd, groupTd, sourceTd, statusTd);
        rows.appendChild(tr);
      }
      importPreviewBody.replaceChildren(rows);
      importPreviewBody.closest('.table-responsive').scrollTop = 0;
    }

    function renderImportPreview(entries, summary) {
      window.appHideSensitiveFields(modalEl);
      const personal = state.targetSpace === 'personal';
      entries.forEach((entry, index) => {
        entry.index = index;
        if (!entry.exists) { selected.add(index); available.push(index); }
      });
      showPreviewRows(entries);
      importPreviewTarget.textContent = '导入到 ' + state.targetLabel;
      importPreviewAccess.textContent = personal ? '仅自己可用' : '可用范围 · ' + state.assetAccess;
      importPreviewCounts.textContent = config.summaryFormatter(summary, state);
      importSource.hidden = true;
      importPreviewWrapper.hidden = false;
      importPreviewBtn.hidden = true;
      importEditBtn.hidden = false;
      const hasNew = summary.new > 0;
      importCancelBtn.hidden = hasNew;
      importApplyBtn.hidden = !hasNew;
      importApplyBtn.disabled = !hasNew;
      checkLabel.hidden = !hasNew;
      updateSelection();
      importBody.scrollTop = 0;
      importPreviewSummary.focus({ preventScroll: true });
      importPreviewSummary.scrollIntoView({ block: 'nearest' });
    }

    function handleSpaceChange() {
      window.appHideSensitiveFields(modalEl);
      state.targetAssetId = '';
      clearPreviewState();
      refreshAssetField();
    }

    function handleAssetChange() {
      window.appHideSensitiveFields(modalEl);
      state.targetAssetId = importAssetSelect.value;
      clearPreviewState();
    }

    function submitPreview() {
      window.appHideSensitiveFields(modalEl);
      clearPreviewState();
      const mode = currentImportMode();
      const formData = new FormData();
      formData.append('mode', mode);
      const currentSpace = getCurrentSpace();
      if (!currentSpace) {
        showImportError('请选择要导入到的团队。', importSpaceSelect);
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
          showImportError('请先选择资产或“未归属”。', importAssetSelect);
          return;
        }
        formData.append('asset_id', (importAssetSelect.value || '').trim());
        if (importAssetSelect.value) formData.append('asset_version', importAssetSelect.selectedOptions[0].dataset.version);
      }
      if (mode === 'migration') {
        const value = migration.value();
        if (!value) {
          showImportError('请先扫描迁移码或等待图片识别完成。', migration.choose);
          return;
        }
        if (!teamId) formData.append('group_id', migration.group.value);
        formData.append('manual_text', value);
      } else if (mode === 'file') {
        const file = importFileInput?.files?.[0];
        if (!file) {
          showImportError('请选择要导入的文件。', importFileInput);
          return;
        }
        if (!file.size || file.size > 2 * 1024 * 1024) {
          showImportError(file.size ? '文件超过 2 MB，请选择较小的文件。请勿拆分加密备份。' : '文件为空，请重新选择。', importFileInput);
          return;
        }
        formData.append('file', file);
        if (password.value) formData.append('passphrase', password.value);
      } else {
        const value = importManualText?.value.trim() || '';
        if (!value) {
          showImportError('请粘贴待导入的内容。', importManualText);
          return;
        }
        formData.append('manual_text', value);
      }

      setButtonLoading(importPreviewBtn, true, '正在预览…');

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
            if (data.error === 'backup_passphrase_required') {
              // 文件可能已改名，以服务器识别出的内容为准。
              passwordField.hidden = false;
              showImportError(message, password);
              return;
            }
            throw new Error(message);
          }
          password.value = '';
          state.previewToken = data.summary.new ? data.preview_token : '';
          state.targetSpace = currentSpace;
          state.targetLabel = data.target_label;
          state.assetAccess = data.asset_access_label;
          if (teamId) state.targetLabel += ' / ' + (data.asset_name || '未归属资产');
          state.targetAssetId = String(data.asset_id || '');
          showImportWarnings(data.warnings || []);
          renderImportPreview(data.entries, data.summary);
          if (typeof config.onPreviewSuccess === 'function') {
            config.onPreviewSuccess(data);
          }
        })
        .catch((err) => {
          if (controller !== previewRequest) return;
          const network = controller.signal.aborted || err instanceof TypeError;
          showImportError(network ? '预览失败，请检查网络后重试。' : err.message || DEFAULT_TEXTS.parseError);
        })
        .finally(() => {
          clearTimeout(timeout);
          if (controller === previewRequest) {
            previewRequest = null;
            setButtonLoading(importPreviewBtn, false);
            importPreviewBtn.disabled = !!assetRequestController || readingImages;
          }
        });
    }

    modalEl.addEventListener('hide.bs.modal', event => {
      if (applyRequest) event.preventDefault();
    });

    function setApplying(busy) {
      if (!busy) applyRequest = null;
      importBody.inert = busy;
      importEditBtn.disabled = busy;
      modalEl.querySelector('.btn-close').disabled = busy;
      setButtonLoading(importApplyBtn, busy, '正在导入…');
    }

    function submitApply() {
      if (applyRequest) return;
      window.appHideSensitiveFields(modalEl);
      if (!state.previewToken || getCurrentSpace() !== state.targetSpace || importAssetSelect.value !== state.targetAssetId) {
        clearPreviewState();
        showImportError('请重新核对导入位置并预览。');
        return;
      }
      const controller = new AbortController();
      applyRequest = controller;
      setApplying(true);
      const timeout = setTimeout(() => controller.abort(), 30000);
      fetch(config.applyUrl, {
        signal: controller.signal,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-CSRFToken': getCsrfToken(),
        },
        body: JSON.stringify({ preview_token: state.previewToken, selected: Array.from(selected) }),
        credentials: 'same-origin',
      })
        .then(async (resp) => {
          const data = await resp.json().catch(() => ({}));
          if (controller !== applyRequest) return;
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
          if (typeof config.onApplySuccess === 'function') {
            setApplying(false);
            clearPreviewState();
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
          if (controller !== applyRequest) return;
          setApplying(false);
          clearPreviewState();
          const connectionError = controller.signal.aborted || err instanceof TypeError;
          showImportError(connectionError ? '未能确认导入结果，请检查列表后重新预览。' : err.message || DEFAULT_TEXTS.applyError);
        })
        .finally(() => clearTimeout(timeout));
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
      if (previewRequest || !importPreviewWrapper.hidden || importErrorAlert.textContent) clearPreviewState();
    }
    importManualText?.addEventListener('input', inputChanged);
    password.addEventListener('input', inputChanged);
    importFileInput?.addEventListener('change', () => {
      window.appHideSensitiveFields(modalEl);
      clearPreviewState();
      password.value = '';
      const filename = importFileInput.files[0]?.name || '';
      importFileName.textContent = filename || '未选择文件';
      passwordField.hidden = !/\.json$/i.test(filename);
    });
    importEditBtn.addEventListener('click', () => {
      clearPreviewState();
      importBody.scrollTop = 0;
      const field = { file: importFileInput, manual: importManualText, migration: migration.choose }[currentImportMode()];
      field.focus();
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

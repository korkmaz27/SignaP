/**
 * SignaP - Log Bütünlük ve Aralık Toplu Doğrulama Platformu
 * Frontend Application Core Logic
 */

// Application State
const state = {
  token: localStorage.getItem('signap_token') || null,
  user: null,
  theme: localStorage.getItem('signap_theme') || 'dark',
  activeJobId: null,
  jobPollInterval: null,
  pendingJobParams: null,
  loadedUsers: [],
  userToDelete: null,
  syslogTargets: [],
  syslogEnabled: false,
  ntpConfig: null,
  ntpClockInterval: null,
  ingestionConfig: null
};

// =============================================================================
// Initialization
// =============================================================================

document.addEventListener('DOMContentLoaded', () => {
  initTrDateTimeInputs();
  initTheme();
  setupEventListeners();
  setDefaultTimeRanges();

  addPageRefreshButtons();
  window.addEventListener('hashchange', () => {
    const { view, job } = parseViewHash();
    const active = document.querySelector('.view-section.active');
    if (state.token && view && (!active || active.id !== view)) navigateTo(view, { job });
  });

  if (state.token) {
    validateSession();
  } else {
    showLoginOverlay();
  }
});

// The current page lives in the URL (#jobsView, #jobsView/job=<id>), so a browser
// reload or a bookmark opens the same page instead of the start page.
function parseViewHash() {
  const h = decodeURIComponent((location.hash || '').replace(/^#/, ''));
  const [view, ...rest] = h.split('/');
  const params = {};
  rest.forEach(p => { const i = p.indexOf('='); if (i > 0) params[p.slice(0, i)] = p.slice(i + 1); });
  const valid = view && document.getElementById(view) && document.getElementById(view).classList.contains('view-section');
  return { view: valid ? view : null, job: params.job || null };
}

function setViewHash(viewId, job) {
  const h = '#' + viewId + (job ? '/job=' + encodeURIComponent(job) : '');
  if (location.hash !== h) history.replaceState(null, '', h);
}

function restoreViewFromHash() {
  const { view, job } = parseViewHash();
  navigateTo(view || 'rangeVerifyView', { job });
}

// "Yenile" button in every page header: reloads that page's data without a browser reload.
function addPageRefreshButtons() {
  document.querySelectorAll('.view-section > .page-header').forEach(header => {
    if (header.querySelector('.btn-page-refresh')) return;
    // pages that already have their own refresh button (e.g. audit log) keep only that one
    if (Array.from(header.querySelectorAll('button')).some(b => /Yenile/i.test(b.textContent))) return;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn btn-secondary btn-page-refresh';
    btn.title = 'Bu sayfanın verilerini yenile';
    btn.style.cssText = 'padding: 6px 12px; font-size: 12.5px; white-space: nowrap; flex-shrink: 0;';
    btn.innerHTML = '⟳ Yenile';
    btn.addEventListener('click', () => refreshCurrentView(btn));

    const kids = Array.from(header.children);
    const isFlex = getComputedStyle(header).display === 'flex';
    if (isFlex && kids.length >= 2) {
      const actions = kids[kids.length - 1];
      const box = document.createElement('div');
      box.style.cssText = 'display: flex; gap: 8px; align-items: center; flex-shrink: 0;';
      header.insertBefore(box, actions);
      box.appendChild(btn);
      box.appendChild(actions);
    } else {
      const titleWrap = document.createElement('div');
      titleWrap.style.cssText = 'flex: 1; min-width: 0;';
      kids.forEach(k => titleWrap.appendChild(k));
      header.style.display = 'flex';
      header.style.justifyContent = 'space-between';
      header.style.alignItems = 'flex-start';
      header.style.gap = '12px';
      header.appendChild(titleWrap);
      header.appendChild(btn);
    }
  });
}

async function refreshCurrentView(btn) {
  const active = document.querySelector('.view-section.active');
  if (!active || !state.token) return;
  if (btn) { btn.disabled = true; btn.innerHTML = '⟳ Yenileniyor...'; }
  try {
    const { job } = parseViewHash();
    navigateTo(active.id, { job });
    fetchGovernanceStatus();
    showToast('Sayfa yenilendi', 'info');
  } finally {
    if (btn) setTimeout(() => { btn.disabled = false; btn.innerHTML = '⟳ Yenile'; }, 600);
  }
}

function initTheme() {
  document.body.setAttribute('data-theme', state.theme);
}

function toggleTheme() {
  state.theme = state.theme === 'dark' ? 'light' : 'dark';
  localStorage.setItem('signap_theme', state.theme);
  document.body.setAttribute('data-theme', state.theme);
  showToast(`Tema değiştirildi: ${state.theme === 'dark' ? 'Koyu Mod' : 'Açık Mod'}`, 'info');
}

// =============================================================================
// Navigation & Layout Interactions
// =============================================================================

function setupEventListeners() {
  // Hamburger Toggle
  const hamburgerBtn = document.getElementById('hamburgerBtn');
  const sidebar = document.getElementById('sidebar');
  const mainContent = document.getElementById('mainContent');

  if (hamburgerBtn) {
    hamburgerBtn.addEventListener('click', () => {
      sidebar.classList.toggle('collapsed');
      mainContent.classList.toggle('expanded');
    });
  }

  // User Dropdown Toggle
  const userAvatarBtn = document.getElementById('userAvatarBtn');
  const userDropdown = document.getElementById('userDropdown');
  if (userAvatarBtn && userDropdown) {
    userAvatarBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      userDropdown.classList.toggle('show');
    });

    document.addEventListener('click', (e) => {
      if (!userDropdown.contains(e.target) && e.target !== userAvatarBtn) {
        closeUserDropdown();
      }
    });
  }

  // User Menu Actions
  const menuItemChangePw = document.getElementById('menuItemChangePw');
  if (menuItemChangePw) {
    menuItemChangePw.addEventListener('click', () => {
      closeUserDropdown();
      openModal('modalChangePassword');
    });
  }

  const menuItemToggleTheme = document.getElementById('menuItemToggleTheme');
  if (menuItemToggleTheme) {
    menuItemToggleTheme.addEventListener('click', () => {
      toggleTheme();
      closeUserDropdown();
    });
  }

  const menuItemLogout = document.getElementById('menuItemLogout');
  if (menuItemLogout) {
    menuItemLogout.addEventListener('click', () => {
      closeUserDropdown();
      logout();
    });
  }

  // Sidebar Navigation Links
  const navItems = document.querySelectorAll('.sidebar-nav-item');
  navItems.forEach(item => {
    item.addEventListener('click', () => {
      const viewId = item.getAttribute('data-view');
      if (viewId) {
        navigateTo(viewId);
      }
    });
  });

  // Login Form
  const loginForm = document.getElementById('loginForm');
  if (loginForm) {
    loginForm.addEventListener('submit', handleLogin);
  }

  // Range Verification Actions
  const btnEstimateScope = document.getElementById('btnEstimateScope');
  if (btnEstimateScope) {
    btnEstimateScope.addEventListener('click', handleEstimateScope);
  }

  const rangeVerifyForm = document.getElementById('rangeVerifyForm');
  if (rangeVerifyForm) {
    rangeVerifyForm.addEventListener('submit', handleStartVerification);
  }

  // Search Bulk Verify Shortcut
  const btnSearchVerifyShortcut = document.getElementById('btnSearchVerifyShortcut');
  if (btnSearchVerifyShortcut) {
    btnSearchVerifyShortcut.addEventListener('click', handleSearchVerifyShortcut);
  }

  const btnRunSearch = document.getElementById('btnRunSearch');
  if (btnRunSearch) {
    btnRunSearch.addEventListener('click', handleSearchFilter);
  }

  const btnRefreshEsIndices = document.getElementById('btnRefreshEsIndices');
  if (btnRefreshEsIndices) {
    btnRefreshEsIndices.addEventListener('click', () => loadElasticsearchIndices(true));
  }

  const searchIndexSelect = document.getElementById('searchIndexSelect');
  if (searchIndexSelect) {
    searchIndexSelect.addEventListener('change', () => {
      const customInput = document.getElementById('searchIndexCustom');
      if (customInput) {
        const isCustom = searchIndexSelect.value === '__custom__';
        customInput.style.display = isCustom ? 'block' : 'none';
        if (isCustom) customInput.focus();
      }
    });
  }

  const searchQueryInput = document.getElementById('searchQuery');
  if (searchQueryInput) {
    searchQueryInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        handleSearchFilter();
      }
    });
  }

  // Active Job Cancellation
  const btnCancelActiveJob = document.getElementById('btnCancelActiveJob');
  if (btnCancelActiveJob) {
    btnCancelActiveJob.addEventListener('click', handleCancelActiveJob);
  }

  // High Volume Confirmation
  const btnConfirmHighVolume = document.getElementById('btnConfirmHighVolume');
  if (btnConfirmHighVolume) {
    btnConfirmHighVolume.addEventListener('click', () => {
      closeModal('modalVolumeWarning');
      if (state.pendingJobParams) {
        launchVerificationJob(state.pendingJobParams);
        state.pendingJobParams = null;
      }
    });
  }

  // Password Change
  const btnSubmitChangePw = document.getElementById('btnSubmitChangePw');
  if (btnSubmitChangePw) {
    btnSubmitChangePw.addEventListener('click', handleChangePassword);
  }

  // User Management
  const btnOpenAddUserModal = document.getElementById('btnOpenAddUserModal');
  if (btnOpenAddUserModal) {
    btnOpenAddUserModal.addEventListener('click', () => {
      document.getElementById('addUserForm').reset();
      syncAddUserAuthFields();
      openModal('modalAddUser');
    });
  }

  const newUserAuthProvider = document.getElementById('newUserAuthProvider');
  if (newUserAuthProvider) {
    newUserAuthProvider.addEventListener('change', syncAddUserAuthFields);
  }

  const editUserAuthProvider = document.getElementById('editUserAuthProvider');
  if (editUserAuthProvider) {
    editUserAuthProvider.addEventListener('change', syncEditUserAuthFields);
  }

  const btnSubmitAddUser = document.getElementById('btnSubmitAddUser');
  if (btnSubmitAddUser) {
    btnSubmitAddUser.addEventListener('click', handleAddUser);
  }

  const btnSubmitEditUser = document.getElementById('btnSubmitEditUser');
  if (btnSubmitEditUser) {
    btnSubmitEditUser.addEventListener('click', handleEditUser);
  }

  const btnConfirmDeleteUser = document.getElementById('btnConfirmDeleteUser');
  if (btnConfirmDeleteUser) {
    btnConfirmDeleteUser.addEventListener('click', handleConfirmDeleteUser);
  }

  // Auth Settings Form
  const authSettingsForm = document.getElementById('authSettingsForm');
  if (authSettingsForm) {
    authSettingsForm.addEventListener('submit', handleSaveAuthSettings);
  }

  // Auth Providers Multi-Provider Event Listeners
  const btnOpenAddAuthProviderModal = document.getElementById('btnOpenAddAuthProviderModal');
  if (btnOpenAddAuthProviderModal) {
    btnOpenAddAuthProviderModal.addEventListener('click', openAddAuthProviderModal);
  }

  const addProvType = document.getElementById('addProvType');
  if (addProvType) {
    addProvType.addEventListener('change', handleProvTypeChange);
  }

  const btnSubmitAddAuthProvider = document.getElementById('btnSubmitAddAuthProvider');
  if (btnSubmitAddAuthProvider) {
    btnSubmitAddAuthProvider.addEventListener('click', handleAddAuthProvider);
  }

  const btnSubmitEditAuthProvider = document.getElementById('btnSubmitEditAuthProvider');
  if (btnSubmitEditAuthProvider) {
    btnSubmitEditAuthProvider.addEventListener('click', handleEditAuthProvider);
  }

  const btnConfirmDeleteAuthProvider = document.getElementById('btnConfirmDeleteAuthProvider');
  if (btnConfirmDeleteAuthProvider) {
    btnConfirmDeleteAuthProvider.addEventListener('click', handleConfirmDeleteAuthProvider);
  }


  // S3 Settings
  const chkS3Enabled = document.getElementById('chkS3Enabled');
  if (chkS3Enabled) {
    chkS3Enabled.addEventListener('change', () => {
      const endpoint = (document.getElementById('s3Endpoint') ? document.getElementById('s3Endpoint').value : '').trim();
      updateS3StatusBadge(chkS3Enabled.checked ? 'CONFIGURED' : 'DISABLED', chkS3Enabled.checked, endpoint);
    });
  }

  const btnTestS3 = document.getElementById('btnTestS3');
  if (btnTestS3) {
    btnTestS3.addEventListener('click', async () => {
      const endpoint = (document.getElementById('s3Endpoint') ? document.getElementById('s3Endpoint').value : '').trim();
      const bucket = (document.getElementById('s3Bucket') ? document.getElementById('s3Bucket').value : '').trim();
      const mode = document.getElementById('s3Mode') ? document.getElementById('s3Mode').value : 'COMPLIANCE';
      const retention = parseInt(document.getElementById('s3Retention') ? document.getElementById('s3Retention').value : '365', 10) || 365;

      if (!endpoint) {
        showToast('⚠️ Lütfen sınama yapmak için bir S3 Endpoint URL adresi giriniz.', 'warning');
        return;
      }
      if (!bucket) {
        showToast('⚠️ Lütfen sınama yapmak için bir S3 Bucket adı giriniz.', 'warning');
        return;
      }

      btnTestS3.disabled = true;
      const originalText = btnTestS3.innerHTML;
      btnTestS3.innerHTML = '⏳ Sınanıyor...';

      try {
        const res = await fetch('/api/settings/s3/test', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Authorization': `Bearer ${state.token}`
          },
          body: JSON.stringify({ endpoint, bucket, mode, retention_period_days: retention })
        });
        const result = await res.json();
        if (result.success) {
          updateS3StatusBadge('CONNECTED', true, endpoint);
          showToast(`✓ ${result.message || 'S3 / WORM Nesne Kilidi bağlantısı başarılı!'}`, 'success');
        } else {
          updateS3StatusBadge(result.status || 'ERROR', true, endpoint);
          showToast(`❌ S3 Bağlantı Hatası: ${result.error || 'Bağlantı kurulamadı'}`, 'error');
        }
      } catch (err) {
        updateS3StatusBadge('ERROR', true, endpoint);
        showToast(`❌ S3 Bağlantı Hatası: ${err.message}`, 'error');
      } finally {
        btnTestS3.disabled = false;
        btnTestS3.innerHTML = originalText;
      }
    });
  }

  const s3SettingsForm = document.getElementById('s3SettingsForm');
  if (s3SettingsForm) {
    s3SettingsForm.addEventListener('submit', handleSaveS3Settings);
  }

  // Elasticsearch Settings Event Listeners
  const chkEsEnabled = document.getElementById('chkEsEnabled');
  if (chkEsEnabled) {
    chkEsEnabled.addEventListener('change', () => {
      updateEsStatusBadge(chkEsEnabled.checked);
    });
  }

  const esAuthType = document.getElementById('esAuthType');
  if (esAuthType) {
    esAuthType.addEventListener('change', () => {
      const isApiKey = esAuthType.value === 'api_key';
      const keyGroup = document.getElementById('esApiKeyGroup');
      const basicGroup = document.getElementById('esBasicAuthGroup');
      if (keyGroup) keyGroup.style.display = isApiKey ? 'block' : 'none';
      if (basicGroup) basicGroup.style.display = isApiKey ? 'none' : 'grid';
    });
  }

  const btnToggleEsApiKey = document.getElementById('btnToggleEsApiKey');
  if (btnToggleEsApiKey) {
    btnToggleEsApiKey.addEventListener('click', () => {
      const input = document.getElementById('esApiKey');
      if (!input) return;
      if (input.type === 'password') {
        input.type = 'text';
        btnToggleEsApiKey.textContent = '🔒';
      } else {
        input.type = 'password';
        btnToggleEsApiKey.textContent = '👁️';
      }
    });
  }

  const btnTestEs = document.getElementById('btnTestEs');
  if (btnTestEs) {
    btnTestEs.addEventListener('click', handleTestElasticsearch);
  }

  const esSettingsForm = document.getElementById('esSettingsForm');
  if (esSettingsForm) {
    esSettingsForm.addEventListener('submit', handleSaveElasticsearchSettings);
  }

  // Syslog Settings
  const btnOpenAddSyslogTargetModal = document.getElementById('btnOpenAddSyslogTargetModal');
  if (btnOpenAddSyslogTargetModal) {
    btnOpenAddSyslogTargetModal.addEventListener('click', () => {
      openModal('modalAddSyslogTarget');
    });
  }

  const btnSubmitAddSyslogTarget = document.getElementById('btnSubmitAddSyslogTarget');
  if (btnSubmitAddSyslogTarget) {
    btnSubmitAddSyslogTarget.addEventListener('click', handleAddSyslogTarget);
  }

  const btnTestAllSyslog = document.getElementById('btnTestAllSyslog');
  if (btnTestAllSyslog) {
    btnTestAllSyslog.addEventListener('click', handleTestAllSyslog);
  }

  const btnSaveSyslogConfig = document.getElementById('btnSaveSyslogConfig');
  if (btnSaveSyslogConfig) {
    btnSaveSyslogConfig.addEventListener('click', handleSaveSyslogConfig);
  }

  // NTP Settings
  const ntpPresetSelect = document.getElementById('ntpPresetSelect');
  if (ntpPresetSelect) {
    ntpPresetSelect.addEventListener('change', handleNtpPresetChange);
  }

  const btnTestNtp = document.getElementById('btnTestNtp');
  if (btnTestNtp) {
    btnTestNtp.addEventListener('click', handleTestNtp);
  }

  const ntpSettingsForm = document.getElementById('ntpSettingsForm');
  if (ntpSettingsForm) {
    ntpSettingsForm.addEventListener('submit', handleSaveNtpSettings);
  }

  const ntpTimezoneSelect = document.getElementById('ntpTimezoneSelect');
  if (ntpTimezoneSelect) {
    ntpTimezoneSelect.addEventListener('change', updateNtpLiveClocks);
  }

  // Data Ingestion Multi-Integration Event Listeners
  const btnOpenAddIngestionModal = document.getElementById('btnOpenAddIngestionModal');
  if (btnOpenAddIngestionModal) {
    btnOpenAddIngestionModal.addEventListener('click', openAddIntegrationModal);
  }

  const addIngestType = document.getElementById('addIngestType');
  if (addIngestType) {
    addIngestType.addEventListener('change', handleIngestTypeChange);
  }

  const btnSubmitAddIntegration = document.getElementById('btnSubmitAddIntegration');
  if (btnSubmitAddIntegration) {
    btnSubmitAddIntegration.addEventListener('click', handleAddIntegration);
  }

  const btnSubmitEditIntegration = document.getElementById('btnSubmitEditIntegration');
  if (btnSubmitEditIntegration) {
    btnSubmitEditIntegration.addEventListener('click', handleEditIntegration);
  }

  const btnConfirmDeleteIntegration = document.getElementById('btnConfirmDeleteIntegration');
  if (btnConfirmDeleteIntegration) {
    btnConfirmDeleteIntegration.addEventListener('click', handleConfirmDeleteIntegration);
  }

  // Proxy Settings Listeners
  const chkProxyEnabled = document.getElementById('chkProxyEnabled');
  if (chkProxyEnabled) {
    chkProxyEnabled.addEventListener('change', () => {
      updateProxyStatusBadge(chkProxyEnabled.checked);
    });
  }

  const btnToggleProxyPass = document.getElementById('btnToggleProxyPass');
  if (btnToggleProxyPass) {
    btnToggleProxyPass.addEventListener('click', () => {
      const inp = document.getElementById('txtProxyPassword');
      if (inp) inp.type = inp.type === 'password' ? 'text' : 'password';
    });
  }

  const btnTestProxy = document.getElementById('btnTestProxy');
  if (btnTestProxy) {
    btnTestProxy.addEventListener('click', handleTestProxy);
  }

  const proxySettingsForm = document.getElementById('proxySettingsForm');
  if (proxySettingsForm) {
    proxySettingsForm.addEventListener('submit', handleSaveProxySettings);
  }

  // Kamu SM Settings Listeners
  const chkKamuSmEnabled = document.getElementById('chkKamuSmEnabled');
  if (chkKamuSmEnabled) {
    chkKamuSmEnabled.addEventListener('change', () => {
      updateKamuSmStatusBadge(chkKamuSmEnabled.checked);
      updateKamuSmHeaderBadge(chkKamuSmEnabled.checked, state.kamusm_credit);
    });
  }

  const btnToggleKamuSmPass = document.getElementById('btnToggleKamuSmPass');
  if (btnToggleKamuSmPass) {
    btnToggleKamuSmPass.addEventListener('click', () => {
      const inp = document.getElementById('txtKamuSmCustomerPass');
      if (inp) inp.type = inp.type === 'password' ? 'text' : 'password';
    });
  }

  const btnTestKamuSm = document.getElementById('btnTestKamuSm');
  if (btnTestKamuSm) {
    btnTestKamuSm.addEventListener('click', handleTestKamuSm);
  }

  const kamuSmSettingsForm = document.getElementById('kamuSmSettingsForm');
  if (kamuSmSettingsForm) {
    kamuSmSettingsForm.addEventListener('submit', handleSaveKamuSmSettings);
  }

  // Refresh Kamu SM Credit Button
  const btnRefreshKamuSmCredit = document.getElementById('btnRefreshKamuSmCredit');
  if (btnRefreshKamuSmCredit) {
    btnRefreshKamuSmCredit.addEventListener('click', refreshKamuSmCredit);
  }

  // Periodic hourly check
  setInterval(() => {
    if (state.token && state.kamusm_enabled) {
      refreshKamuSmCredit();
    }
  }, 3600000);
}

function closeUserDropdown() {
  const userDropdown = document.getElementById('userDropdown');
  if (userDropdown) {
    userDropdown.classList.remove('show');
  }
}

function navigateTo(viewId, opts = {}) {
  setViewHash(viewId, viewId === 'jobsView' ? opts.job : null);
  // Update sidebar active status
  document.querySelectorAll('.sidebar-nav-item').forEach(item => {
    if (item.getAttribute('data-view') === viewId) {
      item.classList.add('active');
    } else {
      item.classList.remove('active');
    }
  });

  // Switch visible view
  document.querySelectorAll('.view-section').forEach(sec => {
    sec.classList.remove('active');
  });

  const targetView = document.getElementById(viewId);
  if (targetView) {
    targetView.classList.add('active');
  }

  // Lazy-load view data
  if (viewId === 'searchView') {
    loadElasticsearchIndices(false);
  } else if (viewId === 'rangeVerifyView') {
    loadVerifySources();
  } else if (viewId === 'jobsView') {
    loadJobsHistory();
    if (opts.job) loadJobResults(opts.job);
  } else if (viewId === 'userSettingsView') {
    loadUsers();
  } else if (viewId === 'authSettingsView') {
    loadAuthSettings();
    loadAuthProviders();
  } else if (viewId === 'ingestionSettingsView') {
    loadIngestionSettings();
  } else if (viewId === 's3SettingsView') {
    loadS3Settings();
  } else if (viewId === 'elasticsearchSettingsView') {
    loadElasticsearchSettings();
  } else if (viewId === 'proxySettingsView') {
    loadProxySettings();
  } else if (viewId === 'kamuSmSettingsView') {
    loadKamuSmSettings();
  } else if (viewId === 'syslogSettingsView') {
    loadSyslogSettings();
  } else if (viewId === 'ntpSettingsView') {
    loadNtpSettings();
  } else if (viewId === 'auditView') {
    loadAuditLogs();
  }
}

// =============================================================================
// Authentication & Session
// =============================================================================

function showLoginOverlay() {
  const overlay = document.getElementById('loginOverlay');
  if (overlay) overlay.style.display = 'flex';
}

function hideLoginOverlay() {
  const overlay = document.getElementById('loginOverlay');
  if (overlay) overlay.style.display = 'none';
}

// Fills the "Veri Akışı / Kaynak" list with the sources that actually have sealed
// windows on this server. Keeps the built-in list if none exist yet.
async function loadVerifySources() {
  const select = document.getElementById('verifySource');
  if (!select || !state.token) return;
  try {
    const res = await fetch('/api/verification/sources', {
      headers: { 'Authorization': `Bearer ${state.token}` }
    });
    if (!res.ok) return;
    const data = await res.json();
    const sources = (data && data.sources) || [];
    if (!sources.length) return;

    const previous = select.value;
    select.innerHTML = '';
    state.verifySources = {};
    sources.forEach(({ source, partitions }) => {
      state.verifySources[source] = partitions;
      const opt = document.createElement('option');
      opt.value = source;
      opt.textContent = `${source} (${partitions.length} bölüm)`;
      select.appendChild(opt);
    });
    if (state.verifySources[previous]) select.value = previous;
    updateVerifyPartitionLimit();
    select.onchange = updateVerifyPartitionLimit;
  } catch (_) { /* liste alınamazsa varsayılan seçenekler kalır */ }
}

function updateVerifyPartitionLimit() {
  const select = document.getElementById('verifySource');
  const input = document.getElementById('verifyPartition');
  const parts = (state.verifySources || {})[select && select.value];
  if (!input || !parts || !parts.length) return;
  input.min = Math.min(...parts);
  input.max = Math.max(...parts);
  input.title = `Mevcut bölümler: ${parts.join(', ')}`;
  if (!parts.includes(Number(input.value))) input.value = parts[0];
}

async function handleLogin(e) {
  e.preventDefault();
  const username = document.getElementById('loginUsername').value.trim();
  const password = document.getElementById('loginPassword').value;
  const alertEl = document.getElementById('loginAlert');
  alertEl.style.display = 'none';

  try {
    const res = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });
    const data = await res.json();

    if (!res.ok || !data.success) {
      alertEl.textContent = data.error || 'Giriş başarısız. Lütfen bilgilerinizi kontrol edin.';
      alertEl.style.display = 'block';
      return;
    }

    state.token = data.token;
    state.user = data.user;
    localStorage.setItem('signap_token', data.token);

    updateUserUI();
    hideLoginOverlay();
    fetchGovernanceStatus();
    restoreViewFromHash();
    showToast(`Hoş geldiniz, ${state.user.username}!`, 'success');
  } catch (err) {
    alertEl.textContent = 'Sunucuya bağlanılamadı: ' + err.message;
    alertEl.style.display = 'block';
  }
}

async function validateSession() {
  try {
    const res = await fetch('/api/auth/me', {
      headers: { 'Authorization': `Bearer ${state.token}` }
    });
    if (res.ok) {
      const user = await res.json();
      state.user = user;
      updateUserUI();
      hideLoginOverlay();
      fetchGovernanceStatus();
      restoreViewFromHash();
    } else {
      logout();
    }
  } catch (err) {
    showLoginOverlay();
  }
}

async function logout() {
  if (state.token) {
    try {
      await fetch('/api/auth/logout', {
        method: 'POST',
        headers: { 'Authorization': `Bearer ${state.token}` }
      });
    } catch (_) {}
  }
  state.token = null;
  state.user = null;
  localStorage.removeItem('signap_token');
  if (state.jobPollInterval) {
    clearInterval(state.jobPollInterval);
    state.jobPollInterval = null;
  }
  showLoginOverlay();
  updateKamuSmHeaderBadge(false, null);
  showToast('Oturum kapatıldı', 'info');
}

function updateUserUI() {
  if (!state.user) return;
  const username = state.user.username;
  const roles = (state.user.roles || []).join(', ');

  const initials = username.substring(0, 2).toUpperCase();
  const avatarInitials = document.getElementById('userAvatarInitials');
  if (avatarInitials) avatarInitials.textContent = initials;

  const dropdownUser = document.getElementById('dropdownUsername');
  const dropdownRole = document.getElementById('dropdownRole');
  if (dropdownUser) dropdownUser.textContent = username;
  if (dropdownRole) dropdownRole.textContent = `Rol: ${roles}`;
}

async function fetchGovernanceStatus() {
  try {
    const pill = document.getElementById('governancePill');
    const authRiskCard = document.getElementById('authRiskCard');
    if (pill) pill.style.display = 'none';
    if (authRiskCard) authRiskCard.style.display = 'none';

    const res = await fetch('/api/system/auth_status');
    if (res.ok) {
      const data = await res.json();
      state.kamusm_enabled = Boolean(data.kamusm_enabled);
      state.kamusm_credit = data.kamusm_credit;
      updateKamuSmHeaderBadge(state.kamusm_enabled, state.kamusm_credit);

      // If Kamu SM is enabled and credit is not yet cached or loaded, fetch credit in background
      if (state.kamusm_enabled && (state.kamusm_credit === null || state.kamusm_credit === undefined) && state.token) {
        fetch('/api/kamusm/credit', {
          headers: { 'Authorization': `Bearer ${state.token}` }
        }).then(r => r.ok ? r.json() : null).then(cData => {
          if (cData && cData.credit !== undefined && cData.credit !== null) {
            state.kamusm_credit = cData.credit;
            updateKamuSmHeaderBadge(true, cData.credit);
          }
        }).catch(() => {});
      }
    }
  } catch (err) {
    console.error('Governance status fetch error:', err);
  }
}

// =============================================================================
// Range Verification & Scope Estimation
// =============================================================================

function setDefaultTimeRanges() {
  const now = new Date();
  const past24h = new Date(now.getTime() - 24 * 60 * 60 * 1000);

  const formatIsoForInput = (d) => {
    return toTrInput(d);
  };

  const vStart = document.getElementById('verifyStartTime');
  const vEnd = document.getElementById('verifyEndTime');
  const sStart = document.getElementById('searchStartTime');
  const sEnd = document.getElementById('searchEndTime');

  if (vStart && vEnd) {
    vStart.value = formatIsoForInput(past24h);
    vEnd.value = formatIsoForInput(now);
  }
  if (sStart && sEnd) {
    sStart.value = formatIsoForInput(past24h);
    sEnd.value = formatIsoForInput(now);
  }
}

function verifyRangeError(startIso, endIso) {
  const start = new Date(startIso), end = new Date(endIso);
  if (isNaN(start) || isNaN(end)) return 'Lütfen başlangıç ve bitiş zamanını belirtin';
  if (end <= start) return 'Bitiş zamanı başlangıçtan sonra olmalı';
  if (start > new Date()) return 'Başlangıç zamanı henüz gelmedi (saatler Türkiye saatidir)';
  return null;
}

function setTimePreset(hours) {
  const now = new Date();
  const past = new Date(now.getTime() - hours * 60 * 60 * 1000);
  const vStart = document.getElementById('verifyStartTime');
  const vEnd = document.getElementById('verifyEndTime');
  if (vStart && vEnd) {
    vStart.value = toTrInput(past);
    vEnd.value = toTrInput(now);
  }
  showToast(`Zaman aralığı ayarlandı: Son ${hours} saat`, 'info');
}

async function handleEstimateScope() {
  const source = document.getElementById('verifySource').value;
  const partition = parseInt(document.getElementById('verifyPartition').value, 10) || 0;
  const startTime = toIsoUtc(document.getElementById('verifyStartTime').value);
  const endTime = toIsoUtc(document.getElementById('verifyEndTime').value);

  if (!startTime || !endTime) {
    showToast('Lütfen başlangıç ve bitiş zamanını belirtin', 'error');
    return;
  }

  try {
    const res = await fetch('/api/verification/estimate', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify({ source, partition, start_time: startTime, end_time: endTime })
    });
    const data = await res.json();

    if (!res.ok) {
      showToast(data.error || 'Kapsam tahmini başarısız', 'error');
      return;
    }

    const card = document.getElementById('estimateCard');
    card.style.display = 'block';

    document.getElementById('estWindows').textContent = data.estimated_windows.toLocaleString('tr-TR');
    document.getElementById('estGroups').textContent = data.estimated_groups.toLocaleString('tr-TR');
    document.getElementById('estDuration').textContent = `${data.estimated_duration_seconds} sn`;

    const warningNotice = document.getElementById('estWarningNotice');
    const warningText = document.getElementById('estWarningText');
    const estStatus = document.getElementById('estStatus');

    if (data.requires_warning && data.warning_message) {
      warningNotice.style.display = 'block';
      warningText.textContent = data.warning_message;
      estStatus.textContent = 'Yüksek Hacim';
      estStatus.style.color = 'var(--warning-text)';
    } else {
      warningNotice.style.display = 'none';
      estStatus.textContent = 'Uygun';
      estStatus.style.color = 'var(--success-text)';
    }

    showToast('Kapsam tahmini tamamlandı', 'info');
  } catch (err) {
    showToast('Hata: ' + err.message, 'error');
  }
}

async function handleStartVerification(e) {
  e.preventDefault();
  const source = document.getElementById('verifySource').value;
  const partition = parseInt(document.getElementById('verifyPartition').value, 10) || 0;
  const startTime = toIsoUtc(document.getElementById('verifyStartTime').value);
  const endTime = toIsoUtc(document.getElementById('verifyEndTime').value);

  const rangeError = verifyRangeError(startTime, endTime);
  if (rangeError) { showToast(rangeError, 'error'); return; }

  const params = { source, partition, start_time: startTime, end_time: endTime };

  // Check volume limit locally before firing
  const startDt = new Date(startTime);
  const endDt = new Date(endTime);
  const diffDays = (endDt - startDt) / (1000 * 60 * 60 * 24);

  if (diffDays > 30) {
    state.pendingJobParams = params;
    openModal('modalVolumeWarning');
    return;
  }

  await launchVerificationJob(params);
}

function handleSearchVerifyShortcut() {
  const source = document.getElementById('searchSource').value;
  const startTimeInput = document.getElementById('searchStartTime').value;
  const endTimeInput = document.getElementById('searchEndTime').value;
  const startTime = startTimeInput ? toIsoUtc(startTimeInput) : null;
  const endTime = endTimeInput ? toIsoUtc(endTimeInput) : null;

  if (!source || source === '*') {
    showToast('Toplu WORM doğrulama için lütfen belirli bir Kaynak Akış (örn. audit-events) seçiniz.', 'warning');
    return;
  }

  if (!startTime || !endTime) {
    showToast('Lütfen başlangıç ve bitiş zamanı seçiniz.', 'warning');
    return;
  }

  const params = { source, partition: 0, start_time: startTime, end_time: endTime };
  launchVerificationJob(params);
  showToast('Arama aralığı için WORM doğrulama işi başlatıldı. İş Takibi ekranına yönlendiriliyorsunuz...', 'info');
  navigateTo('jobsView');
}

function getSelectedSearchIndex() {
  const selectElem = document.getElementById('searchIndexSelect');
  const customElem = document.getElementById('searchIndexCustom');
  if (!selectElem) return '';
  if (selectElem.value === '__custom__') {
    return customElem ? customElem.value.trim() : '';
  }
  return selectElem.value || '';
}

async function loadElasticsearchIndices(showFeedback = false) {
  const selectElem = document.getElementById('searchIndexSelect');
  const hintElem = document.getElementById('searchIndexHint');
  const btnRefresh = document.getElementById('btnRefreshEsIndices');
  if (!selectElem) return;

  const previousVal = selectElem.value;

  if (btnRefresh) {
    btnRefresh.disabled = true;
    btnRefresh.innerHTML = '⏳ ...';
  }
  if (hintElem) {
    hintElem.style.color = 'var(--text-muted)';
    hintElem.textContent = 'Elasticsearch indeksleri yükleniyor...';
  }

  try {
    const res = await fetch('/api/elasticsearch/indices', {
      headers: { 'Authorization': `Bearer ${state.token}` }
    });
    const data = await res.json();
    const defaultPattern = data.default_pattern || '*';
    const indices = Array.isArray(data.indices) ? data.indices : [];

    // Rebuild options cleanly
    selectElem.innerHTML = '';

    const optDefault = document.createElement('option');
    optDefault.value = '';
    optDefault.textContent = `Varsayılan Pattern (${defaultPattern})`;
    selectElem.appendChild(optDefault);

    const optAll = document.createElement('option');
    optAll.value = '*';
    optAll.textContent = 'Tüm İndeksler (*)';
    selectElem.appendChild(optAll);

    if (indices.length > 0) {
      const optGroup = document.createElement('optgroup');
      optGroup.label = `Kümedeki İndeksler (${indices.length})`;
      indices.forEach(item => {
        const opt = document.createElement('option');
        opt.value = item.name;
        const metaParts = [];
        if (item.type === 'data_stream') metaParts.push('data stream');
        if (item.docs_count !== null && item.docs_count !== undefined) {
          metaParts.push(`${Number(item.docs_count).toLocaleString('tr-TR')} belge`);
        }
        if (item.store_size) metaParts.push(item.store_size);
        if (item.health && item.health !== 'unknown') metaParts.push(item.health);
        opt.textContent = metaParts.length > 0 ? `${item.name} (${metaParts.join(' • ')})` : item.name;
        optGroup.appendChild(opt);
      });
      selectElem.appendChild(optGroup);
    }

    const optCustom = document.createElement('option');
    optCustom.value = '__custom__';
    optCustom.textContent = '✏️ Özel İndeks / Wildcard Pattern Gir...';
    selectElem.appendChild(optCustom);

    // Restore previous selection if still available
    const hasPrevious = Array.from(selectElem.options).some(o => o.value === previousVal);
    if (hasPrevious) {
      selectElem.value = previousVal;
    }
    const customInput = document.getElementById('searchIndexCustom');
    if (customInput) {
      customInput.style.display = selectElem.value === '__custom__' ? 'block' : 'none';
    }

    if (data.success) {
      if (hintElem) {
        hintElem.style.color = 'var(--text-muted)';
        hintElem.textContent = indices.length > 0
          ? `${indices.length} indeks bulundu. Tekil indeks seçebilir veya özel wildcard deseni girebilirsiniz.`
          : 'Bağlantı başarılı ancak kullanıcı indeksi bulunamadı; özel desen veya "*" ile arayabilirsiniz.';
      }
      if (showFeedback) {
        showToast(`Elasticsearch'ten ${indices.length} indeks yüklendi.`, 'success');
      }
    } else {
      if (hintElem) {
        hintElem.style.color = data.enabled ? 'var(--danger-text)' : 'var(--text-muted)';
        hintElem.textContent = data.error || 'İndeks listesi alınamadı.';
      }
      if (showFeedback) {
        showToast(data.error || 'İndeks listesi alınamadı.', data.enabled ? 'error' : 'warning');
      }
    }
  } catch (err) {
    console.error('Failed to load ES indices:', err);
    if (hintElem) {
      hintElem.style.color = 'var(--danger-text)';
      hintElem.textContent = 'İndeks listesi alınırken bağlantı hatası oluştu.';
    }
    if (showFeedback) {
      showToast('Elasticsearch indeks listesi alınamadı.', 'error');
    }
  } finally {
    if (btnRefresh) {
      btnRefresh.disabled = false;
      btnRefresh.innerHTML = '🔄 Yenile';
    }
  }
}

async function handleSearchFilter() {
  const queryElem = document.getElementById('searchQuery');
  const query = queryElem ? queryElem.value.trim() : '';
  const source = document.getElementById('searchSource').value;
  const selectedIndex = getSelectedSearchIndex();
  const selectElem = document.getElementById('searchIndexSelect');
  if (selectElem && selectElem.value === '__custom__' && !selectedIndex) {
    showToast('Lütfen özel bir indeks adı veya wildcard deseni giriniz (örn. logs-*).', 'warning');
    const customInput = document.getElementById('searchIndexCustom');
    if (customInput) customInput.focus();
    return;
  }

  const startTimeInput = document.getElementById('searchStartTime').value;
  const endTimeInput = document.getElementById('searchEndTime').value;
  const startTime = startTimeInput ? toIsoUtc(startTimeInput) : null;
  const endTime = endTimeInput ? toIsoUtc(endTimeInput) : null;

  const btn = document.getElementById('btnRunSearch');
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = '⏳ Aranıyor...';
  }

  const statsBadge = document.getElementById('searchResultStats');
  if (statsBadge) {
    statsBadge.className = 'badge badge-warning';
    statsBadge.textContent = 'Sorgulanıyor...';
  }

  try {
    const res = await fetch('/api/elasticsearch/search', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify({
        query: query,
        index: selectedIndex,
        source: source,
        start_time: startTime,
        end_time: endTime,
        size: 50
      })
    });

    const data = await res.json();
    if (!res.ok) {
      showToast(data.error || 'Elasticsearch araması başarısız oldu.', 'error');
      renderSearchResults([], 0, data.error);
      if (statsBadge) {
        statsBadge.className = 'badge badge-danger';
        statsBadge.textContent = 'Hata';
      }
      return;
    }

    renderSearchResults(data.hits || [], data.total || 0, null, Boolean(data.kamusm_enabled));
    const queriedIndexLabel = data.index ? ` [${data.index}]` : '';
    if (statsBadge) {
      statsBadge.className = 'badge badge-success';
      statsBadge.textContent = `${data.total || 0}${data.total_is_lower_bound ? '+' : ''} Olay Bulundu${queriedIndexLabel}`;
    }
    showToast(`Elasticsearch'ten (${data.index || '*'}) ${data.returned || 0} kayıt başarıyla getirildi (Toplam eşleşen: ${data.total || 0}).`, 'success');
  } catch (err) {
    console.error('Search error:', err);
    showToast('Elasticsearch API sunucusuna erişilemedi.', 'error');
    renderSearchResults([], 0, 'Bağlantı hatası: Sunucuya ulaşılamadı', false);
    if (statsBadge) {
      statsBadge.className = 'badge badge-danger';
      statsBadge.textContent = 'Bağlantı Hatası';
    }
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = '🔎 Sorgula';
    }
  }
}

function renderSearchResults(hits, total, errorMsg, kamusmEnabled) {
  const tbody = document.getElementById('searchResultsTableBody');
  const thKamuSm = document.getElementById('thSearchKamuSmStatus');
  const isKamusmActive = kamusmEnabled !== undefined ? Boolean(kamusmEnabled) : Boolean(state.kamusm_enabled);

  if (thKamuSm) {
    thKamuSm.style.display = isKamusmActive ? '' : 'none';
  }
  const colSpan = isKamusmActive ? 8 : 7;
  if (!tbody) return;

  if (errorMsg) {
    tbody.innerHTML = `
      <tr>
        <td colspan="${colSpan}" style="text-align: center; color: var(--danger-text); padding: 24px; background: var(--bg-subtle);">
          ⚠️ ${escapeHtml(errorMsg)}
        </td>
      </tr>
    `;
    return;
  }

  if (!hits || hits.length === 0) {
    tbody.innerHTML = `
      <tr>
        <td colspan="${colSpan}" style="text-align: center; color: var(--text-muted); padding: 24px;">
          🔍 Belirtilen kriterlere uygun log kaydı bulunamadı.
        </td>
      </tr>
    `;
    return;
  }

  tbody.innerHTML = hits.map(hit => {
    let kamusmCell = '';
    if (isKamusmActive) {
      let kBadge = 'badge-success';
      let kText = hit.kamusm_status || 'Bilinmiyor';
      if (kText.includes('Bekliyor')) kBadge = 'badge-warning';
      else if (kText.includes('Bozulma') || kText.includes('Hata') || kText.includes('İhlal')) kBadge = 'badge-danger';
      else if (kText.includes('Mühürsüz') || kText.includes('Kapsam Dışı') || kText === 'Bilinmiyor') kBadge = 'badge-neutral';
      kamusmCell = `<td class="col-kamusm"><span class="badge ${kBadge}" title="${escapeHtml(hit.seal_detail || '')}">${escapeHtml(kText)}</span></td>`;
    }

    return `
      <tr>
        <td class="mono">#${hit.offset}</td>
        <td>${escapeHtml(trTime(hit.timestamp) || '-')}</td>
        <td class="mono" style="font-size: 12px;"><span class="badge badge-info">${escapeHtml(hit.index || '-')}</span></td>
        <td>${escapeHtml(hit.source || '-')}</td>
        <td class="mono">${hit.seq ?? '-'}</td>
        <td title="${escapeHtml(hit.payload || '')}" style="max-width: 320px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">
          ${escapeHtml(hit.payload || '-')}
        </td>
        <td><span class="badge ${hit.status === 'Mühürlü' ? 'badge-success' : (hit.status === 'Mühür Bekliyor' ? 'badge-warning' : 'badge-neutral')}" title="${escapeHtml(hit.seal_detail || '')}">${escapeHtml(hit.status || 'Bilinmiyor')}</span></td>
        ${kamusmCell}
      </tr>
    `;
  }).join('');
}

async function launchVerificationJob(params) {
  try {
    const res = await fetch('/api/verification/jobs', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify(params)
    });
    const data = await res.json();

    if (!res.ok) {
      showToast(data.error || 'Doğrulama işi başlatılamadı', 'error');
      return;
    }

    state.activeJobId = data.job_id;
    showToast(`Doğrulama işi oluşturuldu: ${data.job_id}`, 'success');

    // Switch to jobsView and begin polling
    navigateTo('jobsView');
    startJobPolling(data.job_id);
  } catch (err) {
    showToast('İş başlatma hatası: ' + err.message, 'error');
  }
}

// =============================================================================
// Active Job Polling & Dashboard Display
// =============================================================================

function startJobPolling(jobId) {
  if (state.jobPollInterval) {
    clearInterval(state.jobPollInterval);
  }

  const activeCard = document.getElementById('activeJobCard');
  const resultsCard = document.getElementById('resultsCard');
  const alarmBox = document.getElementById('alarmBox');

  activeCard.style.display = 'block';
  resultsCard.style.display = 'none';
  alarmBox.style.display = 'none';

  document.getElementById('activeJobId').textContent = jobId;

  const poll = async () => {
    try {
      const res = await fetch(`/api/verification/jobs/${jobId}`, {
        headers: { 'Authorization': `Bearer ${state.token}` }
      });
      if (!res.ok) return;

      const job = await res.json();
      updateActiveJobCard(job);

      if (job.status === 'COMPLETED') {
        clearInterval(state.jobPollInterval);
        state.jobPollInterval = null;
        activeCard.style.display = 'none';
        showToast('Doğrulama işi başarıyla tamamlandı!', 'success');
        loadJobResults(jobId);
        loadJobsHistory();
      } else if (job.status === 'CANCELLED' || job.status === 'FAILED') {
        clearInterval(state.jobPollInterval);
        state.jobPollInterval = null;
        activeCard.style.display = 'none';
        showToast(`Doğrulama işi ${job.status === 'CANCELLED' ? 'iptal edildi' : 'başarısız oldu'}!`, 'info');
        loadJobsHistory();
      }
    } catch (err) {
      console.error('Job polling error:', err);
    }
  };

  poll();
  state.jobPollInterval = setInterval(poll, 1000);
}

function updateActiveJobCard(job) {
  document.getElementById('activeJobScope').textContent = `Kaynak: ${job.source} | Bölüm: ${job.partition} | ${trTime(job.requested_start_time)} - ${trTime(job.requested_end_time)}`;
  document.getElementById('activeJobProgressBar').style.width = `${job.progress_percent}%`;
  document.getElementById('activeJobPercent').textContent = `${job.progress_percent}%`;
  document.getElementById('activeJobWindows').textContent = `${job.processed_windows} / ${job.total_windows}`;
  document.getElementById('activeJobGroups').textContent = job.processed_groups;
  document.getElementById('activeJobEta').textContent = `${job.estimated_remaining_seconds} sn`;
}

async function handleCancelActiveJob() {
  if (!state.activeJobId) return;

  try {
    const res = await fetch(`/api/verification/jobs/${state.activeJobId}/cancel`, {
      method: 'POST',
      headers: { 'Authorization': `Bearer ${state.token}` }
    });
    const data = await res.json();

    if (res.ok) {
      showToast('Doğrulama işi iptal edildi (Kanıt paketi oluşturulmadı)', 'info');
      if (state.jobPollInterval) {
        clearInterval(state.jobPollInterval);
        state.jobPollInterval = null;
      }
      document.getElementById('activeJobCard').style.display = 'none';
      loadJobsHistory();
    } else {
      showToast(data.error || 'İptal başarısız', 'error');
    }
  } catch (err) {
    showToast('Hata: ' + err.message, 'error');
  }
}

async function loadJobResults(jobId) {
  if (document.getElementById('jobsView').classList.contains('active')) setViewHash('jobsView', jobId);
  try {
    const res = await fetch(`/api/verification/jobs/${jobId}/results`, {
      headers: { 'Authorization': `Bearer ${state.token}` }
    });
    if (!res.ok) return;

    const data = await res.json();
    renderResultsDashboard(jobId, data);
  } catch (err) {
    console.error('Load results error:', err);
  }
}

document.addEventListener('click', (e) => {
  const a = e.target.closest && e.target.closest('.lnkDownloadListenerCert');
  if (!a) return;
  e.preventDefault();
  downloadWithAuth('/api/settings/ingestion/tls-certificate', 'signap-listener.crt');
});

async function downloadWithAuth(url, fallbackName) {
  try {
    const res = await fetch(url, { headers: { 'Authorization': `Bearer ${state.token}` } });
    if (!res.ok) {
      let msg = `İndirme başarısız (HTTP ${res.status})`;
      try { msg = (await res.json()).error || msg; } catch (_) {}
      showToast(msg, 'error');
      return;
    }
    const cd = res.headers.get('Content-Disposition') || '';
    const m = /filename="?([^";]+)"?/.exec(cd);
    const blob = await res.blob();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = (m && m[1]) || fallbackName;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
  } catch (err) {
    showToast('İndirme hatası: ' + err.message, 'error');
  }
}

// The results API returns RangeVerificationResult.to_dict() (status, actual_verified_range,
// corruption_count, windows[].groups[] ...). The dashboard was written for another shape
// (overall_status, actual_aligned_range, corrupted_count, groups_breakdown ...); reading a
// missing field threw and left every counter at 0. Map the API shape onto what the view uses.
const GROUP_STATUS_MAP = {
  'DOĞRULANDI': 'VERIFIED',
  'YETKİLİ DEĞİŞİKLİK': 'AUTHORIZED_ALTERATION',
  'BOZULMA TESPİT EDİLDİ': 'CORRUPTED',
  'MÜHÜR BEKLENİYOR': 'UNSEALED_WINDOW',
  'SAKLAMA SÜRESİ DOLDU': 'EXPIRED_RETENTION'
};

function normalizeVerificationResult(res) {
  if (!res || res.groups_breakdown) return res;   // already in dashboard shape
  const windows = res.windows || [];
  const breakdown = [];
  let totalEvents = 0, verifiedGroups = 0;

  windows.forEach(w => {
    const groups = w.groups || [];
    if (!groups.length) {
      breakdown.push({
        window_start: w.start_time, window_end: w.end_time, group_id: '-',
        event_count: w.event_count || 0, es_root_hash: null, worm_root_hash: null,
        status: GROUP_STATUS_MAP[w.status] || w.status
      });
      return;
    }
    groups.forEach(g => {
      const st = GROUP_STATUS_MAP[g.status] || g.status;
      totalEvents += g.events || 0;   // all events read from ES, corrupted groups included
      if (st === 'VERIFIED') verifiedGroups += 1;
      breakdown.push({
        window_start: w.start_time, window_end: w.end_time, group_id: g.group_id,
        event_count: (g.sealed_events !== undefined && g.sealed_events !== g.events)
          ? `${g.events} / ${g.sealed_events}` : g.events,
        es_root_hash: g.es_root_hash || null,
        worm_root_hash: g.sealed_root_hash || null,
        status: st
      });
    });
  });

  const empty = { start_time: '-', end_time: '-' };
  return Object.assign({}, res, {
    overall_status: res.status,
    requested_range: res.requested_range || empty,
    actual_aligned_range: res.actual_verified_range || res.actual_aligned_range || empty,
    corrupted_count: res.corruption_count || 0,
    authorized_alterations_count: res.authorized_alterations_count || 0,
    total_events_verified: totalEvents,
    verified_groups_count: verifiedGroups,
    unsealed_windows_count: res.awaiting_seal_count || 0,
    expired_windows_count: res.expired_retention_count || 0,
    groups_breakdown: breakdown
  });
}

function renderResultsDashboard(jobId, res) {
  res = normalizeVerificationResult(res);
  const resultsCard = document.getElementById('resultsCard');
  resultsCard.style.display = 'block';

  // Badge Status
  const badge = document.getElementById('resultsStatusBadge');
  badge.className = 'badge';

  const statusStr = res.overall_status || res.status || '';

  if (statusStr === 'VERIFIED' || statusStr === 'DOĞRULANDI') {
    badge.classList.add('badge-success');
    const skipped = (res.unsealed_windows_count || 0) + (res.expired_windows_count || 0);
    badge.textContent = skipped > 0 ? `✓ DOĞRULANDI (${skipped} pencere kapsam dışı)`
      : (res.total_events_verified > 0 ? '✓ DOĞRULANDI (TAM)' : '✓ DOĞRULANDI (bu aralıkta olay yok)');
  } else if (statusStr === 'DOĞRULANACAK MÜHÜR YOK') {
    badge.classList.add('badge-warning');
    badge.textContent = '⚠️ KONTROL EDİLEN MÜHÜR YOK';
  } else if (statusStr === 'AUTHORIZED_ALTERATION' || statusStr.includes('YETKİLİ DEĞİŞİKLİK')) {
    badge.classList.add('badge-warning');
    badge.textContent = '⚠️ YETKİLİ DEĞİŞİKLİK';
  } else if (statusStr === 'CORRUPTION_DETECTED' || statusStr === 'BOZULMA TESPİT EDİLDİ') {
    badge.classList.add('badge-danger');
    badge.textContent = '🚨 BOZULMA TESPİT EDİLDİ';
  } else if (statusStr === 'EMPTY_RANGE') {
    badge.classList.add('badge-info');
    badge.textContent = 'ℹ️ BOŞ ARALIK';
  } else {
    badge.classList.add('badge-neutral');
    badge.textContent = statusStr;
  }

  // Dual verification badges
  const platformBadge = document.getElementById('platformVerifyBadge');
  if (platformBadge) {
    if (statusStr === 'VERIFIED' || statusStr === 'DOĞRULANDI') {
      platformBadge.className = 'badge badge-success';
      platformBadge.textContent = '✓ GEÇERLİ';
    } else if (statusStr === 'CORRUPTION_DETECTED' || statusStr === 'BOZULMA TESPİT EDİLDİ') {
      platformBadge.className = 'badge badge-danger';
      platformBadge.textContent = '🚨 GEÇERSİZ / BOZULMA';
    } else if (statusStr === 'AUTHORIZED_ALTERATION' || statusStr.includes('YETKİLİ')) {
      platformBadge.className = 'badge badge-warning';
      platformBadge.textContent = '⚠️ YETKİLİ DEĞİŞİKLİK';
    } else {
      platformBadge.className = 'badge badge-neutral';
      platformBadge.textContent = statusStr === 'DOĞRULANACAK MÜHÜR YOK' ? 'KONTROL EDİLMEDİ' : (statusStr || 'NÖTR');
    }
  }

  const kamuSmRow = document.getElementById('kamuSmResultRow');
  const kamuSmBadge = document.getElementById('kamuSmVerifyBadge');
  if (kamuSmRow && kamuSmBadge) {
    if (res.kamusm_enabled) {
      kamuSmRow.style.display = 'flex';
      const kStatus = res.kamusm_status || '';
      if (kStatus === 'DOĞRULANDI' || kStatus === 'VERIFIED') {
        kamuSmBadge.className = 'badge badge-success';
        kamuSmBadge.textContent = '✓ GEÇERLİ (TÜBİTAK)';
        kamuSmBadge.title = res.kamusm_details || 'Zaman damgası geçerli';
      } else if (kStatus === 'BOZULMA TESPİT EDİLDİ' || kStatus === 'CORRUPTED' || kStatus === 'TAMPERED') {
        kamuSmBadge.className = 'badge badge-danger';
        kamuSmBadge.textContent = '🚨 BOZULMA / GEÇERSİZ';
        kamuSmBadge.title = res.kamusm_details || 'Zaman damgası bozulmuş';
      } else {
        kamuSmBadge.className = 'badge badge-neutral';
        kamuSmBadge.textContent = kStatus || 'DAMGA BEKLİYOR';
        kamuSmBadge.title = res.kamusm_details || 'Zaman damgası bekleniyor';
      }
    } else {
      kamuSmRow.style.display = 'none';
    }
  }

  // Alarm Box for Corruptions
  const alarmBox = document.getElementById('alarmBox');
  if (res.corrupted_count > 0 || res.overall_status === 'CORRUPTION_DETECTED') {
    alarmBox.style.display = 'block';
    document.getElementById('alarmDetails').textContent =
      `Toplam ${res.corrupted_count} bozulma: imzalı mühür (Merkle kök hash'i) ile Elasticsearch'teki veri uyuşmuyor ya da mühür kaydı eksik. Sistemde tahrifat veya veri kaybı gerçekleşmiş olabilir.`;
  } else {
    alarmBox.style.display = 'none';
  }

  // Scope & Boundary Info
  document.getElementById('resRequestedRange').textContent =
    `${trTime(res.requested_range.start_time)} — ${trTime(res.requested_range.end_time)}`;
  document.getElementById('resActualRange').textContent =
    `${trTime(res.actual_aligned_range.start_time)} — ${trTime(res.actual_aligned_range.end_time)}`;
  document.getElementById('resSourcePartition').textContent =
    `${res.source} (Partition ${res.partition})`;

  const boundaryNotes = [];
  if (res.boundary_handling) {
    if (res.boundary_handling.start_window) boundaryNotes.push(res.boundary_handling.start_window.note);
    if (res.boundary_handling.end_window) boundaryNotes.push(res.boundary_handling.end_window.note);
  }
  document.getElementById('resBoundaryNote').textContent =
    boundaryNotes.length > 0 ? boundaryNotes.join(' | ') : '5-dk sınırlarına tam hizalı';

  // Stats
  document.getElementById('resTotalEvents').textContent = res.total_events_verified.toLocaleString('tr-TR');
  document.getElementById('resTotalGroups').textContent = res.verified_groups_count.toLocaleString('tr-TR');
  document.getElementById('resAlterations').textContent = res.authorized_alterations_count.toLocaleString('tr-TR');
  document.getElementById('resCorruptions').textContent = res.corrupted_count.toLocaleString('tr-TR');

  // Why the result is only partial
  const reasons = [];
  if (res.out_of_scope_events_count > 0) reasons.push(`Elasticsearch'te bu aralıkta SignaP'tan geçmemiş (mühürsüz) ${res.out_of_scope_events_count.toLocaleString('tr-TR')} kayıt var. Bu sayı kaynağın bütün bölümleri içindir; mühürlü kayıtların sonucunu etkilemez.`);
  if (res.out_of_scope_periods_count > 0) reasons.push(`${res.out_of_scope_periods_count} zaman penceresinde bu kaynak ve bölüm için hiç mühür yok.`);
  if (res.access_error_count > 0) reasons.push(`${res.access_error_count} pencere Elasticsearch erişim hatası nedeniyle kontrol edilemedi.`);
  const partialNotice = document.getElementById('partialReasonNotice');
  partialNotice.style.display = reasons.length ? 'block' : 'none';
  partialNotice.textContent = reasons.length ? 'ℹ️ ' + reasons.join(' ') : '';

  // Neutral unsealed notice
  const neutralNotice = document.getElementById('neutralWindowsNotice');
  if (res.unsealed_windows_count > 0 || res.expired_windows_count > 0) {
    neutralNotice.style.display = 'block';
  } else {
    neutralNotice.style.display = 'none';
  }

  // Redaction Notice
  const redactionNotice = document.getElementById('redactionNotice');
  if (res.user_content_authorized === false) {
    redactionNotice.style.display = 'block';
  } else {
    redactionNotice.style.display = 'none';
  }

  // Download links
  const pdfBtn = document.getElementById('btnDownloadPdf');
  const zipBtn = document.getElementById('btnDownloadZip');
  // Plain links do not carry the Bearer token (it lives in localStorage), so the server
  // answered 401. Download through fetch with the Authorization header instead.
  pdfBtn.href = `/api/verification/jobs/${jobId}/report.pdf`;
  zipBtn.href = `/api/verification/jobs/${jobId}/evidence_pack.zip`;
  pdfBtn.onclick = (e) => { e.preventDefault(); downloadWithAuth(pdfBtn.href, `verification_report_${jobId}.pdf`); };
  zipBtn.onclick = (e) => { e.preventDefault(); downloadWithAuth(zipBtn.href, `evidence_pack_${jobId}.zip`); };

  // Groups Breakdown Table
  const tbody = document.getElementById('groupsBreakdownTableBody');
  tbody.innerHTML = '';

  if (res.groups_breakdown && res.groups_breakdown.length > 0) {
    res.groups_breakdown.forEach(g => {
      const tr = document.createElement('tr');

      let badgeHtml = '';
      if (g.status === 'VERIFIED') {
        badgeHtml = '<span class="badge badge-success">Doğrulandı</span>';
      } else if (g.status === 'AUTHORIZED_ALTERATION') {
        badgeHtml = '<span class="badge badge-warning">Yetkili Değişiklik</span>';
      } else if (g.status === 'CORRUPTED') {
        badgeHtml = '<span class="badge badge-danger">Bozulma</span>';
      } else if (g.status === 'UNSEALED_WINDOW') {
        badgeHtml = '<span class="badge badge-neutral">Mühürlenmemiş (Nötr)</span>';
      } else if (g.status === 'EXPIRED_RETENTION') {
        badgeHtml = '<span class="badge badge-neutral">Süresi Dolmuş (Nötr)</span>';
      } else {
        badgeHtml = `<span class="badge badge-neutral">${g.status}</span>`;
      }

      const esHash = g.es_root_hash ? `${g.es_root_hash.slice(0, 10)}...` : '-';
      const wormHash = g.worm_root_hash ? `${g.worm_root_hash.slice(0, 10)}...` : '-';

      tr.innerHTML = `
        <td class="mono">${trTime(g.window_start)} - ${trTime(g.window_end)}</td>
        <td class="mono">${g.group_id}</td>
        <td><strong>${g.event_count}</strong></td>
        <td class="mono">${esHash}</td>
        <td class="mono">${wormHash}</td>
        <td>${badgeHtml}</td>
      `;
      tbody.appendChild(tr);
    });
  } else {
    tbody.innerHTML = '<tr><td colspan="6" style="text-align: center; color: var(--text-muted);">Grup detayı bulunamadı</td></tr>';
  }
}

async function loadJobsHistory() {
  try {
    const res = await fetch('/api/verification/jobs', {
      headers: { 'Authorization': `Bearer ${state.token}` }
    });
    if (!res.ok) return;

    const jobs = await res.json();
    const tbody = document.getElementById('jobsHistoryTableBody');
    tbody.innerHTML = '';

    if (jobs.length === 0) {
      tbody.innerHTML = '<tr><td colspan="8" style="text-align: center; color: var(--text-muted);">Henüz yürütülmüş doğrulama işi bulunmuyor</td></tr>';
      return;
    }

    jobs.forEach(j => {
      const tr = document.createElement('tr');

      let statusBadge = '';
      if (j.status === 'COMPLETED') statusBadge = '<span class="badge badge-success">Tamamlandı</span>';
      else if (j.status === 'RUNNING') statusBadge = '<span class="badge badge-info">Çalışıyor</span>';
      else if (j.status === 'QUEUED') statusBadge = '<span class="badge badge-warning">Kuyrukta</span>';
      else if (j.status === 'CANCELLED') statusBadge = '<span class="badge badge-neutral">İptal Edildi</span>';
      else statusBadge = `<span class="badge badge-danger">${j.status}</span>`;

      tr.innerHTML = `
        <td class="mono"><strong>${j.job_id}</strong></td>
        <td>${j.username}</td>
        <td>${j.source} (p${j.partition})</td>
        <td style="font-size: 11.5px;">${trTime(j.requested_start_time)} <br> ${trTime(j.requested_end_time)}</td>
        <td>${statusBadge}</td>
        <td><strong>${j.progress_percent}%</strong></td>
        <td style="font-size: 11.5px;">${trTime(j.created_at)}</td>
        <td>
          ${j.status === 'COMPLETED' ?
            `<button class="btn btn-secondary" style="padding: 4px 8px; font-size: 11px;" onclick="loadJobResults('${j.job_id}')">Sonuçları Gör</button>` :
            (j.status === 'RUNNING' || j.status === 'QUEUED' ?
              `<button class="btn btn-primary" style="padding: 4px 8px; font-size: 11px;" onclick="startJobPolling('${j.job_id}')">İzle</button>` :
              '-'
            )
          }
        </td>
      `;
      tbody.appendChild(tr);
    });
  } catch (err) {
    console.error('Load jobs error:', err);
  }
}

// =============================================================================
// User Settings (Management - List, Create, Edit, Delete, Unlock)
// =============================================================================

function syncAddUserAuthFields() {
  const provSelect = document.getElementById('newUserAuthProvider');
  const prov = provSelect ? provSelect.value.toLowerCase() : 'local';
  const pwInput = document.getElementById('newUserPassword');
  const groupPw = document.getElementById('groupAddUserPassword');
  const noticeEl = document.getElementById('addUserExternalNotice');
  const helpEl = document.getElementById('addUserPasswordHelp');

  if (prov === 'local') {
    if (pwInput) {
      pwInput.disabled = false;
      pwInput.required = true;
      pwInput.placeholder = 'Geçici parola belirleyin';
      pwInput.style.backgroundColor = '';
    }
    if (groupPw) groupPw.style.opacity = '1';
    if (helpEl) helpEl.textContent = 'Yerel hesaplar için en az 4 karakter parola zorunludur.';
    if (noticeEl) noticeEl.style.display = 'none';
  } else {
    if (pwInput) {
      pwInput.disabled = true;
      pwInput.required = false;
      pwInput.value = '';
      pwInput.placeholder = 'Harici sağlayıcı tarafından doğrulanır (Parola devre dışı)';
      pwInput.style.backgroundColor = 'var(--bg-subtle)';
    }
    if (groupPw) groupPw.style.opacity = '0.65';
    if (helpEl) helpEl.textContent = 'Harici kimlik sağlayıcısı seçildiğinde yerel parola pasif kalır.';
    if (noticeEl) noticeEl.style.display = 'block';
  }
}

function syncEditUserAuthFields() {
  const provSelect = document.getElementById('editUserAuthProvider');
  const prov = provSelect ? provSelect.value.toLowerCase() : 'local';
  const pwInput = document.getElementById('editNewPassword');
  const groupPw = document.getElementById('groupEditUserPassword');
  const noticeEl = document.getElementById('editUserExternalNotice');
  const helpEl = document.getElementById('editUserPasswordHelp');

  if (prov === 'local') {
    if (pwInput) {
      pwInput.disabled = false;
      pwInput.placeholder = 'Yeni parola belirle (değiştirmek istemiyorsanız boş bırakın)';
      pwInput.style.backgroundColor = '';
    }
    if (groupPw) groupPw.style.opacity = '1';
    if (helpEl) helpEl.textContent = 'Parolayı değiştirmek istemiyorsanız boş bırakın.';
    if (noticeEl) noticeEl.style.display = 'none';
  } else {
    if (pwInput) {
      pwInput.disabled = true;
      pwInput.value = '';
      pwInput.placeholder = 'Harici kimlik sağlayıcısı tarafından yönetilmektedir';
      pwInput.style.backgroundColor = 'var(--bg-subtle)';
    }
    if (groupPw) groupPw.style.opacity = '0.65';
    if (helpEl) helpEl.textContent = 'Harici sağlayıcı kullanıcıları için yerel parola belirlenemez.';
    if (noticeEl) noticeEl.style.display = 'block';
  }
}

async function loadUsers() {
  try {
    const res = await fetch('/api/users', {
      headers: { 'Authorization': `Bearer ${state.token}` }
    });
    if (!res.ok) return;

    const users = await res.json();
    state.loadedUsers = users;
    const tbody = document.getElementById('usersTableBody');
    tbody.innerHTML = '';

    users.forEach(u => {
      const tr = document.createElement('tr');
      const lockBadge = u.is_locked ?
        '<span class="badge badge-danger">Kilitli</span>' :
        '<span class="badge badge-success">Aktif</span>';

      const isSelf = state.user && state.user.username === u.username;

      let actionsHtml = `
        <div style="display: flex; gap: 6px; align-items: center;">
          <button class="btn btn-secondary btn-sm" onclick="openEditUserModal('${u.username}')" title="Kullanıcıyı Düzenle">
            ✏️ Düzenle
          </button>
      `;

      if (u.is_locked) {
        actionsHtml += `
          <button class="btn btn-secondary btn-sm" onclick="unlockUser('${u.username}')" title="Kilidi Kaldır">
            🔓 Kilidi Aç
          </button>
        `;
      }

      if (!isSelf) {
        actionsHtml += `
          <button class="btn btn-danger btn-sm" onclick="openDeleteUserModal('${u.username}')" title="Kullanıcıyı Sil">
            🗑️ Sil
          </button>
        `;
      } else {
        actionsHtml += `
          <span style="font-size: 11px; color: var(--text-muted);">(Kendi Hesabınız)</span>
        `;
      }

      actionsHtml += `</div>`;

      // Provider badge
      let providerBadge = '<span class="badge badge-secondary">🔑 Yerel</span>';
      const prov = (u.auth_provider || 'local').toLowerCase();
      if (prov === 'ldaps') {
        providerBadge = '<span class="badge badge-info">🔒 LDAPS</span>';
      } else if (prov === 'ldap') {
        providerBadge = '<span class="badge badge-info">📁 LDAP</span>';
      } else if (prov === 'saml') {
        providerBadge = '<span class="badge badge-warning">🏢 SAML 2.0</span>';
      } else if (prov === 'oidc') {
        providerBadge = '<span class="badge badge-success">🌐 OIDC</span>';
      }

      tr.innerHTML = `
        <td><strong>${u.username}</strong></td>
        <td>${providerBadge}</td>
        <td>${u.roles.join(', ')}</td>
        <td>${lockBadge}</td>
        <td>${u.failed_login_attempts} / 5</td>
        <td>${u.elastic_user_mapping || '<span style="color:var(--text-muted);">(Yok)</span>'}</td>
        <td style="font-size: 11.5px;">${trTime(u.created_at)}</td>
        <td>${actionsHtml}</td>
      `;
      tbody.appendChild(tr);
    });
  } catch (err) {
    console.error('Load users error:', err);
  }
}

async function handleAddUser(e) {
  e.preventDefault();
  const username = document.getElementById('newUsername').value.trim();
  const password = document.getElementById('newUserPassword').value;
  const role = document.getElementById('newUserRole').value;
  const elasticUser = document.getElementById('newElasticUser').value.trim() || null;
  const authProvider = (document.getElementById('newUserAuthProvider').value || 'local').toLowerCase();
  const alertEl = document.getElementById('addUserAlert');
  alertEl.style.display = 'none';

  if (!username) {
    alertEl.textContent = 'Kullanıcı adı zorunludur.';
    alertEl.style.display = 'block';
    return;
  }

  if (authProvider === 'local' && !password) {
    alertEl.textContent = 'Yerel veritabanı (local) kullanıcıları için parola zorunludur.';
    alertEl.style.display = 'block';
    return;
  }

  try {
    const res = await fetch('/api/users', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify({
        username,
        password: authProvider === 'local' ? password : '',
        roles: [role],
        elastic_user: elasticUser,
        auth_provider: authProvider
      })
    });
    const data = await res.json();

    if (!res.ok) {
      alertEl.textContent = data.error || 'Kullanıcı eklenemedi.';
      alertEl.style.display = 'block';
      return;
    }

    closeModal('modalAddUser');
    document.getElementById('addUserForm').reset();
    syncAddUserAuthFields();
    showToast(`Kullanıcı eklendi: ${username} (${authProvider.toUpperCase()})`, 'success');
    loadUsers();
  } catch (err) {
    alertEl.textContent = 'Hata: ' + err.message;
    alertEl.style.display = 'block';
  }
}

function openEditUserModal(username) {
  const user = state.loadedUsers.find(u => u.username === username);
  if (!user) return;

  document.getElementById('editUsername').value = user.username;
  document.getElementById('editUserAuthProvider').value = user.auth_provider || 'local';
  document.getElementById('editUserRole').value = user.roles[0] || 'analyst';
  document.getElementById('editElasticUser').value = user.elastic_user_mapping || '';
  document.getElementById('editNewPassword').value = '';
  document.getElementById('editUserAlert').style.display = 'none';

  syncEditUserAuthFields();
  openModal('modalEditUser');
}

async function handleEditUser(e) {
  e.preventDefault();
  const username = document.getElementById('editUsername').value;
  const role = document.getElementById('editUserRole').value;
  const elasticUser = document.getElementById('editElasticUser').value.trim() || null;
  const authProvider = (document.getElementById('editUserAuthProvider').value || 'local').toLowerCase();
  const newPassword = document.getElementById('editNewPassword').value;
  const alertEl = document.getElementById('editUserAlert');
  alertEl.style.display = 'none';

  const bodyData = {
    roles: [role],
    elastic_user: elasticUser,
    auth_provider: authProvider
  };
  if (authProvider === 'local' && newPassword) {
    bodyData.new_password = newPassword;
  }

  try {
    const res = await fetch(`/api/users/${username}`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify(bodyData)
    });
    const data = await res.json();

    if (!res.ok) {
      alertEl.textContent = data.error || 'Kullanıcı güncellenemedi.';
      alertEl.style.display = 'block';
      return;
    }

    closeModal('modalEditUser');
    showToast(`${username} kullanıcısı güncellendi (${authProvider.toUpperCase()})`, 'success');
    loadUsers();
  } catch (err) {
    alertEl.textContent = 'Hata: ' + err.message;
    alertEl.style.display = 'block';
  }
}

function openDeleteUserModal(username) {
  state.userToDelete = username;
  document.getElementById('deleteTargetUsername').textContent = username;
  openModal('modalDeleteUser');
}

async function handleConfirmDeleteUser() {
  if (!state.userToDelete) return;
  const username = state.userToDelete;

  try {
    const res = await fetch(`/api/users/${username}`, {
      method: 'DELETE',
      headers: { 'Authorization': `Bearer ${state.token}` }
    });
    const data = await res.json();

    if (!res.ok) {
      showToast(data.error || 'Kullanıcı silinemedi.', 'error');
      closeModal('modalDeleteUser');
      return;
    }

    closeModal('modalDeleteUser');
    state.userToDelete = null;
    showToast(`${username} kullanıcısı başarıyla silindi`, 'info');
    loadUsers();
  } catch (err) {
    showToast('Hata: ' + err.message, 'error');
    closeModal('modalDeleteUser');
  }
}

async function unlockUser(username) {
  try {
    const res = await fetch(`/api/users/${username}/unlock`, {
      method: 'POST',
      headers: { 'Authorization': `Bearer ${state.token}` }
    });
    if (res.ok) {
      showToast(`${username} kullanıcısının kilidi kaldırıldı`, 'success');
      loadUsers();
    } else {
      showToast('Kilit kaldırılamadı', 'error');
    }
  } catch (err) {
    showToast('Hata: ' + err.message, 'error');
  }
}

// =============================================================================
// Authentication Settings
// =============================================================================

async function loadAuthSettings() {
  try {
    const res = await fetch('/api/settings/auth', {
      headers: { 'Authorization': `Bearer ${state.token}` }
    });
    if (!res.ok) return;

    const data = await res.json();
    if (data.max_failed_attempts) {
      document.getElementById('authLockoutThreshold').value = String(data.max_failed_attempts);
    }
    if (data.pbkdf2_iterations) {
      document.getElementById('authPbkdf2Iterations').value = String(data.pbkdf2_iterations);
    }
    if (data.session_duration_hours) {
      document.getElementById('authSessionDuration').value = String(data.session_duration_hours);
    }
    if (data.min_password_length) {
      document.getElementById('authMinPasswordLength').value = String(data.min_password_length);
    }
  } catch (err) {
    console.error('Load auth settings error:', err);
  }
}

async function handleSaveAuthSettings(e) {
  e.preventDefault();
  const lockout = parseInt(document.getElementById('authLockoutThreshold').value, 10) || 5;
  const iterations = parseInt(document.getElementById('authPbkdf2Iterations').value, 10) || 100000;
  const sessionDuration = parseInt(document.getElementById('authSessionDuration').value, 10) || 24;
  const minPwLength = parseInt(document.getElementById('authMinPasswordLength').value, 10) || 6;

  try {
    const res = await fetch('/api/settings/auth', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify({
        max_failed_attempts: lockout,
        pbkdf2_iterations: iterations,
        session_duration_hours: sessionDuration,
        min_password_length: minPwLength
      })
    });
    if (res.ok) {
      showToast('Kimlik doğrulama ayarları başarıyla kaydedildi', 'success');
      loadAuthSettings();
    } else {
      showToast('Ayarlar kaydedilemedi', 'error');
    }
  } catch (err) {
    showToast('Hata: ' + err.message, 'error');
  }
}

// =============================================================================
// Enterprise Authentication Providers (LDAP, LDAPS, SAML 2.0, OIDC)
// =============================================================================

async function loadAuthProviders() {
  try {
    const res = await fetch('/api/settings/auth/providers', {
      headers: { 'Authorization': `Bearer ${state.token}` }
    });
    if (!res.ok) return;

    const data = await res.json();
    state.authProvidersConfig = data;
    state.authProvidersList = data.providers || [];

    const isAdmin = state.user && state.user.roles && state.user.roles.includes('admin');
    const warningEl = document.getElementById('authAdminWarning');
    if (warningEl) {
      warningEl.style.display = isAdmin ? 'none' : 'block';
    }

    const btnAdd = document.getElementById('btnOpenAddAuthProviderModal');
    if (btnAdd) {
      btnAdd.disabled = !isAdmin;
      btnAdd.style.opacity = isAdmin ? '1' : '0.6';
      btnAdd.title = isAdmin ? 'Yeni Kimlik Sağlayıcısı Tanımla' : 'Yalnızca yönetici (admin) rolü ekleyebilir';
    }

    // Update count badge
    const countBadge = document.getElementById('authProvidersCountBadge');
    if (countBadge) {
      countBadge.textContent = `${state.authProvidersList.length} Sağlayıcı`;
    }

    // Render line-by-line table
    renderAuthProvidersTable(state.authProvidersList, isAdmin);
  } catch (err) {
    console.error('Load auth providers error:', err);
  }
}

function renderAuthProvidersTable(providers, isAdmin) {
  const tbody = document.getElementById('authProvidersTableBody');
  if (!tbody) return;
  tbody.innerHTML = '';

  if (!providers || providers.length === 0) {
    tbody.innerHTML = `
      <tr>
        <td colspan="7" style="text-align: center; color: var(--text-muted); padding: 32px 16px;">
          <div style="font-size: 28px; margin-bottom: 8px;">🔑</div>
          <div style="font-size: 14px; font-weight: 600;">Henüz kayıtlı harici kimlik doğrulama sağlayıcısı bulunmuyor.</div>
          <div style="font-size: 12px; margin-top: 4px;">Yukarıdaki "Yeni Sağlayıcı Ekle" butonu ile Active Directory, LDAP, SAML 2.0 veya OIDC sağlayıcısı ekleyebilirsiniz.</div>
        </td>
      </tr>
    `;
    return;
  }

  providers.forEach(item => {
    const tr = document.createElement('tr');
    tr.id = `row-auth-${item.id}`;

    // Type Badge
    let typeBadge = '';
    const ptype = (item.type || '').toLowerCase();
    if (ptype === 'ldap') {
      typeBadge = '<span class="badge" style="background: rgba(14, 165, 233, 0.15); color: #0284c7; font-weight: 700; font-size: 11px; padding: 2px 7px;">📂 LDAP</span>';
    } else if (ptype === 'ldaps') {
      typeBadge = '<span class="badge" style="background: rgba(16, 185, 129, 0.15); color: #059669; font-weight: 700; font-size: 11px; padding: 2px 7px;">🔒 LDAPS (SSL/TLS)</span>';
    } else if (ptype === 'saml') {
      typeBadge = '<span class="badge" style="background: rgba(245, 158, 11, 0.15); color: #d97706; font-weight: 700; font-size: 11px; padding: 2px 7px;">🛡️ SAML 2.0</span>';
    } else if (ptype === 'oidc') {
      typeBadge = '<span class="badge" style="background: rgba(139, 92, 246, 0.15); color: #7c3aed; font-weight: 700; font-size: 11px; padding: 2px 7px;">🔑 OpenID Connect</span>';
    } else {
      typeBadge = `<span class="badge badge-neutral" style="font-size: 11px; padding: 2px 7px;">${escapeHtml(ptype.toUpperCase())}</span>`;
    }

    // Endpoint / Connection info
    let connInfoHtml = '';
    if (ptype === 'ldap' || ptype === 'ldaps') {
      connInfoHtml = `
        <div style="font-family: monospace; font-size: 12.5px; font-weight: 600; color: var(--text-primary);">
          ${escapeHtml(item.host || '127.0.0.1')}:${item.port || (ptype === 'ldaps' ? 636 : 389)}
        </div>
        <div style="font-size: 11.5px; color: var(--text-secondary); margin-top: 2px;">
          Base: <code>${escapeHtml(item.base_dn || '-')}</code>
        </div>
      `;
    } else if (ptype === 'saml') {
      connInfoHtml = `
        <div style="font-size: 12px; font-family: monospace; font-weight: 600; color: var(--text-primary); word-break: break-all;">
          ${escapeHtml(item.sso_url || '-')}
        </div>
        <div style="font-size: 11.5px; color: var(--text-secondary); margin-top: 2px;">
          IdP: <span style="font-family: monospace;">${escapeHtml(item.idp_entity_id || '-')}</span>
        </div>
      `;
    } else if (ptype === 'oidc') {
      connInfoHtml = `
        <div style="font-size: 12px; font-family: monospace; font-weight: 600; color: var(--text-primary); word-break: break-all;">
          ${escapeHtml(item.issuer_url || '-')}
        </div>
        <div style="font-size: 11.5px; color: var(--text-secondary); margin-top: 2px;">
          Client: <code>${escapeHtml(item.client_id || '-')}</code>
        </div>
      `;
    }

    // Health badge and freshness relative elapsed time
    const healthBadgeClass = item.health_badge_class || 'badge-neutral';
    const healthStatusText = item.health_status || (item.enabled ? '🟢 Aktif' : '⚪ Pasif');
    const elapsedText = item.elapsed_text ? `⏱️ ${item.elapsed_text}` : '';
    const healthTitle = item.health_detail ? `title="${escapeHtml(item.health_detail)}"` : '';

    const healthHtml = `
      <div ${healthTitle}>
        <span class="badge ${healthBadgeClass}" style="font-size: 11.5px; padding: 3px 8px; font-weight: 600;">
          ${escapeHtml(healthStatusText)}
        </span>
        <div style="font-size: 11px; color: var(--text-muted); margin-top: 3px; font-family: monospace;">
          ${escapeHtml(elapsedText)}
        </div>
      </div>
    `;

    // Last test timestamp
    const lastTestHtml = item.last_test_time
      ? `<span style="font-size: 12px; font-family: monospace;">${escapeHtml(trTime(item.last_test_time))}</span>`
      : `<span style="color: var(--text-muted); font-size: 11.5px;">Henüz Sınanmadı</span>`;

    // Authenticated users count
    const usersCountHtml = `
      <span style="font-family: monospace; font-weight: 700; font-size: 13px; color: var(--accent-primary);">
        ${(item.authenticated_users_count || 0).toLocaleString('tr-TR')}
      </span>
      <small style="color: var(--text-muted); font-size: 11px; margin-left: 2px;">kullanıcı</small>
    `;

    // Action buttons (Edit, Test, Delete)
    const adminDisabledAttr = !isAdmin ? 'disabled' : '';
    const adminDisabledTitle = !isAdmin ? 'title="Yalnızca admin rolü değiştirebilir"' : '';

    const actionsHtml = `
      <div style="display: flex; gap: 6px; align-items: center;">
        <button type="button" class="btn btn-secondary" style="padding: 3px 9px; font-size: 11.5px;" onclick="openEditAuthProviderModal('${item.id}')" ${adminDisabledAttr} ${adminDisabledTitle}>
          ✏️ Düzenle
        </button>
        <button type="button" class="btn btn-secondary" style="padding: 3px 9px; font-size: 11.5px;" onclick="testSingleAuthProvider('${item.id}')" title="Bağlantıyı Sına">
          🔌 Sına
        </button>
        <button type="button" class="btn btn-danger" style="padding: 3px 8px; font-size: 11.5px;" onclick="openDeleteAuthProviderModal('${item.id}')" ${adminDisabledAttr} ${adminDisabledTitle}>
          🗑️ Sil
        </button>
      </div>
    `;

    // Far-right toggle switch
    const toggleHtml = `
      <div style="text-align: right;">
        <label class="toggle-switch" style="vertical-align: middle;">
          <input type="checkbox" ${item.enabled ? 'checked' : ''} ${adminDisabledAttr} onchange="toggleAuthProviderState('${item.id}', this.checked)">
          <span class="toggle-slider"></span>
        </label>
      </div>
    `;

    tr.innerHTML = `
      <td>
        <div>${typeBadge}</div>
        <div style="font-weight: 600; font-size: 13.5px; margin-top: 3px;">${escapeHtml(item.name || '')}</div>
        <small style="color: var(--text-muted); font-size: 10.5px; font-family: monospace;">ID: ${escapeHtml(item.id)}</small>
      </td>
      <td>${connInfoHtml}</td>
      <td>${healthHtml}</td>
      <td>${lastTestHtml}</td>
      <td>${usersCountHtml}</td>
      <td>${actionsHtml}</td>
      <td>${toggleHtml}</td>
    `;

    tbody.appendChild(tr);
  });
}

function handleProvTypeChange() {
  const typeSelect = document.getElementById('addProvType');
  const ldapFields = document.getElementById('addProvLdapFields');
  const samlFields = document.getElementById('addProvSamlFields');
  const oidcFields = document.getElementById('addProvOidcFields');
  if (!typeSelect || !ldapFields || !samlFields || !oidcFields) return;

  const val = typeSelect.value;
  ldapFields.style.display = (val === 'ldap' || val === 'ldaps') ? 'block' : 'none';
  samlFields.style.display = (val === 'saml') ? 'block' : 'none';
  oidcFields.style.display = (val === 'oidc') ? 'block' : 'none';

  const portInput = document.getElementById('addProvPort');
  const hostInput = document.getElementById('addProvHost');
  if (portInput) {
    if (val === 'ldaps') {
      portInput.value = '636';
      if (hostInput && (!hostInput.value || hostInput.value === 'ldap.kurum.local')) {
        hostInput.value = 'ldaps.kurum.local';
      }
    } else if (val === 'ldap') {
      portInput.value = '389';
      if (hostInput && (!hostInput.value || hostInput.value === 'ldaps.kurum.local')) {
        hostInput.value = 'ldap.kurum.local';
      }
    }
  }
}

function openAddAuthProviderModal() {
  const isAdmin = state.user && state.user.roles && state.user.roles.includes('admin');
  if (!isAdmin) {
    showToast('Yeni kimlik doğrulama sağlayıcısı eklemek için yönetici (admin) yetkisi gereklidir', 'warning');
    return;
  }

  const form = document.getElementById('addAuthProviderForm');
  if (form) form.reset();

  const typeSelect = document.getElementById('addProvType');
  if (typeSelect) typeSelect.value = 'ldap';

  const nameInput = document.getElementById('addProvName');
  if (nameInput) nameInput.value = '';

  const hostInput = document.getElementById('addProvHost');
  if (hostInput) hostInput.value = 'ldap.kurum.local';
  const portInput = document.getElementById('addProvPort');
  if (portInput) portInput.value = '389';
  const baseDnInput = document.getElementById('addProvBaseDn');
  if (baseDnInput) baseDnInput.value = 'dc=kurum,dc=local';
  const bindDnInput = document.getElementById('addProvBindDn');
  if (bindDnInput) bindDnInput.value = '';
  const filterInput = document.getElementById('addProvFilter');
  if (filterInput) filterInput.value = '(&(objectClass=user)(sAMAccountName={username}))';

  const samlSso = document.getElementById('addProvSamlSsoUrl');
  if (samlSso) samlSso.value = '';
  const samlIdp = document.getElementById('addProvSamlIdpEntityId');
  if (samlIdp) samlIdp.value = '';
  const samlSp = document.getElementById('addProvSamlSpEntityId');
  if (samlSp) samlSp.value = 'https://signap.kurum.local/saml/metadata';

  const oidcIss = document.getElementById('addProvOidcIssuerUrl');
  if (oidcIss) oidcIss.value = '';
  const oidcClient = document.getElementById('addProvOidcClientId');
  if (oidcClient) oidcClient.value = '';
  const oidcSecret = document.getElementById('addProvOidcClientSecret');
  if (oidcSecret) oidcSecret.value = '';
  const oidcScopes = document.getElementById('addProvOidcScopes');
  if (oidcScopes) oidcScopes.value = 'openid profile email';

  const chk = document.getElementById('addProvEnabled');
  if (chk) chk.checked = true;

  handleProvTypeChange();
  openModal('modalAddAuthProvider');
}

async function handleAddAuthProvider(e) {
  if (e) e.preventDefault();
  const isAdmin = state.user && state.user.roles && state.user.roles.includes('admin');
  if (!isAdmin) {
    showToast('Bu işlemi yalnızca sistem yöneticisi (admin) yapabilir', 'warning');
    return;
  }

  const type = document.getElementById('addProvType').value;
  const name = document.getElementById('addProvName').value.trim();
  const enabled = document.getElementById('addProvEnabled').checked;

  if (!name) {
    showToast('Lütfen sağlayıcı tanımı / adı giriniz', 'error');
    return;
  }

  const payload = {
    type,
    name,
    enabled
  };

  if (type === 'ldap' || type === 'ldaps') {
    payload.host = document.getElementById('addProvHost').value.trim() || (type === 'ldaps' ? 'ldaps.kurum.local' : 'ldap.kurum.local');
    payload.port = parseInt(document.getElementById('addProvPort').value, 10) || (type === 'ldaps' ? 636 : 389);
    payload.base_dn = document.getElementById('addProvBaseDn').value.trim() || 'dc=kurum,dc=local';
    payload.bind_dn = document.getElementById('addProvBindDn').value.trim();
    payload.user_search_filter = document.getElementById('addProvFilter').value.trim() || '(&(objectClass=user)(sAMAccountName={username}))';
    payload.use_ssl = (type === 'ldaps');
  } else if (type === 'saml') {
    payload.sso_url = document.getElementById('addProvSamlSsoUrl').value.trim();
    payload.idp_entity_id = document.getElementById('addProvSamlIdpEntityId').value.trim();
    payload.sp_entity_id = document.getElementById('addProvSamlSpEntityId').value.trim() || 'https://signap.kurum.local/saml/metadata';
  } else if (type === 'oidc') {
    payload.issuer_url = document.getElementById('addProvOidcIssuerUrl').value.trim();
    payload.client_id = document.getElementById('addProvOidcClientId').value.trim();
    payload.client_secret = document.getElementById('addProvOidcClientSecret').value;
    payload.scopes = document.getElementById('addProvOidcScopes').value.trim() || 'openid profile email';
  }

  try {
    const res = await fetch('/api/settings/auth/providers/items', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify(payload)
    });

    const data = await res.json();
    if (res.ok && data.success) {
      showToast(`✓ "${name}" sağlayıcısı başarıyla eklendi`, 'success');
      closeModal('modalAddAuthProvider');
      loadAuthProviders();
    } else {
      showToast(data.error || 'Sağlayıcı eklenemedi', 'error');
    }
  } catch (err) {
    showToast('Hata: ' + err.message, 'error');
  }
}

function openEditAuthProviderModal(providerId) {
  const isAdmin = state.user && state.user.roles && state.user.roles.includes('admin');
  if (!isAdmin) {
    showToast('Sağlayıcı düzenlemek için admin yetkisi gereklidir', 'warning');
    return;
  }

  const item = (state.authProvidersList || []).find(p => p.id === providerId);
  if (!item) {
    showToast('Sağlayıcı bulunamadı: ' + providerId, 'error');
    return;
  }

  document.getElementById('editProvId').value = item.id;
  document.getElementById('editProvType').value = item.type;
  document.getElementById('editProvName').value = item.name || '';
  document.getElementById('editProvEnabled').checked = !!item.enabled;

  const ptype = (item.type || '').toLowerCase();
  const badgeEl = document.getElementById('editProvTypeBadge');
  if (badgeEl) {
    if (ptype === 'ldap') {
      badgeEl.innerHTML = '<span class="badge" style="background: rgba(14, 165, 233, 0.15); color: #0284c7; font-weight:700; font-size: 12px; padding: 3px 8px;">📂 LDAP</span>';
    } else if (ptype === 'ldaps') {
      badgeEl.innerHTML = '<span class="badge" style="background: rgba(16, 185, 129, 0.15); color: #059669; font-weight:700; font-size: 12px; padding: 3px 8px;">🔒 LDAPS (SSL/TLS)</span>';
    } else if (ptype === 'saml') {
      badgeEl.innerHTML = '<span class="badge" style="background: rgba(245, 158, 11, 0.15); color: #d97706; font-weight:700; font-size: 12px; padding: 3px 8px;">🛡️ SAML 2.0</span>';
    } else if (ptype === 'oidc') {
      badgeEl.innerHTML = '<span class="badge" style="background: rgba(139, 92, 246, 0.15); color: #7c3aed; font-weight:700; font-size: 12px; padding: 3px 8px;">🔑 OpenID Connect</span>';
    }
  }

  const ldapFields = document.getElementById('editProvLdapFields');
  const samlFields = document.getElementById('editProvSamlFields');
  const oidcFields = document.getElementById('editProvOidcFields');

  if (ldapFields) ldapFields.style.display = (ptype === 'ldap' || ptype === 'ldaps') ? 'block' : 'none';
  if (samlFields) samlFields.style.display = (ptype === 'saml') ? 'block' : 'none';
  if (oidcFields) oidcFields.style.display = (ptype === 'oidc') ? 'block' : 'none';

  if (ptype === 'ldap' || ptype === 'ldaps') {
    document.getElementById('editProvHost').value = item.host || '';
    document.getElementById('editProvPort').value = item.port || (ptype === 'ldaps' ? 636 : 389);
    document.getElementById('editProvBaseDn').value = item.base_dn || '';
    document.getElementById('editProvBindDn').value = item.bind_dn || '';
    document.getElementById('editProvFilter').value = item.user_search_filter || '';
  } else if (ptype === 'saml') {
    document.getElementById('editProvSamlSsoUrl').value = item.sso_url || '';
    document.getElementById('editProvSamlIdpEntityId').value = item.idp_entity_id || '';
    document.getElementById('editProvSamlSpEntityId').value = item.sp_entity_id || '';
  } else if (ptype === 'oidc') {
    document.getElementById('editProvOidcIssuerUrl').value = item.issuer_url || '';
    document.getElementById('editProvOidcClientId').value = item.client_id || '';
    document.getElementById('editProvOidcClientSecret').value = item.client_secret || '';
    document.getElementById('editProvOidcScopes').value = item.scopes || '';
  }

  openModal('modalEditAuthProvider');
}

async function handleEditAuthProvider(e) {
  if (e) e.preventDefault();
  const isAdmin = state.user && state.user.roles && state.user.roles.includes('admin');
  if (!isAdmin) {
    showToast('Bu işlemi yalnızca sistem yöneticisi (admin) yapabilir', 'warning');
    return;
  }

  const id = document.getElementById('editProvId').value;
  const type = document.getElementById('editProvType').value;
  const name = document.getElementById('editProvName').value.trim();
  const enabled = document.getElementById('editProvEnabled').checked;

  if (!name) {
    showToast('Lütfen sağlayıcı tanımı / adı giriniz', 'error');
    return;
  }

  const payload = {
    name,
    enabled
  };

  if (type === 'ldap' || type === 'ldaps') {
    payload.host = document.getElementById('editProvHost').value.trim();
    payload.port = parseInt(document.getElementById('editProvPort').value, 10) || (type === 'ldaps' ? 636 : 389);
    payload.base_dn = document.getElementById('editProvBaseDn').value.trim();
    payload.bind_dn = document.getElementById('editProvBindDn').value.trim();
    payload.user_search_filter = document.getElementById('editProvFilter').value.trim();
  } else if (type === 'saml') {
    payload.sso_url = document.getElementById('editProvSamlSsoUrl').value.trim();
    payload.idp_entity_id = document.getElementById('editProvSamlIdpEntityId').value.trim();
    payload.sp_entity_id = document.getElementById('editProvSamlSpEntityId').value.trim();
  } else if (type === 'oidc') {
    payload.issuer_url = document.getElementById('editProvOidcIssuerUrl').value.trim();
    payload.client_id = document.getElementById('editProvOidcClientId').value.trim();
    payload.client_secret = document.getElementById('editProvOidcClientSecret').value;
    payload.scopes = document.getElementById('editProvOidcScopes').value.trim();
  }

  try {
    const res = await fetch(`/api/settings/auth/providers/items/${encodeURIComponent(id)}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify(payload)
    });

    const data = await res.json();
    if (res.ok && data.success) {
      showToast(`✓ "${name}" ayarları başarıyla güncellendi`, 'success');
      closeModal('modalEditAuthProvider');
      loadAuthProviders();
    } else {
      showToast(data.error || 'Ayarlar güncellenemedi', 'error');
    }
  } catch (err) {
    showToast('Hata: ' + err.message, 'error');
  }
}

function openDeleteAuthProviderModal(providerId) {
  const isAdmin = state.user && state.user.roles && state.user.roles.includes('admin');
  if (!isAdmin) {
    showToast('Sağlayıcı silmek için admin yetkisi gereklidir', 'warning');
    return;
  }

  const item = (state.authProvidersList || []).find(p => p.id === providerId);
  if (!item) return;

  document.getElementById('deleteTargetProvId').value = item.id;
  document.getElementById('deleteTargetProvName').textContent = item.name || item.id;
  openModal('modalDeleteAuthProvider');
}

async function handleConfirmDeleteAuthProvider() {
  const id = document.getElementById('deleteTargetProvId').value;
  if (!id) return;

  try {
    const res = await fetch(`/api/settings/auth/providers/items/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: { 'Authorization': `Bearer ${state.token}` }
    });

    const data = await res.json();
    if (res.ok && data.success) {
      showToast('Sağlayıcı başarıyla silindi', 'info');
      closeModal('modalDeleteAuthProvider');
      loadAuthProviders();
    } else {
      showToast(data.error || 'Silme işlemi başarısız', 'error');
    }
  } catch (err) {
    showToast('Hata: ' + err.message, 'error');
  }
}

async function toggleAuthProviderState(providerId, enabled) {
  const isAdmin = state.user && state.user.roles && state.user.roles.includes('admin');
  if (!isAdmin) {
    showToast('Sağlayıcı durumunu yalnızca admin değiştirebilir', 'warning');
    loadAuthProviders();
    return;
  }

  try {
    const res = await fetch(`/api/settings/auth/providers/items/${encodeURIComponent(providerId)}/toggle`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify({ enabled })
    });

    const data = await res.json();
    if (res.ok && data.success) {
      showToast(`Sağlayıcı durumu: ${enabled ? '🟢 Aktif Edildi' : '⚪ Pasif Yapıldı'}`, 'success');
      loadAuthProviders();
    } else {
      showToast(data.error || 'Durum değiştirilemedi', 'error');
      loadAuthProviders();
    }
  } catch (err) {
    showToast('Hata: ' + err.message, 'error');
    loadAuthProviders();
  }
}

async function testSingleAuthProvider(providerId) {
  const item = (state.authProvidersList || []).find(p => p.id === providerId);
  const name = item ? item.name : providerId;

  showToast(`⏳ "${name}" bağlantısı sınanıyor...`, 'info');

  try {
    const res = await fetch(`/api/settings/auth/providers/items/${encodeURIComponent(providerId)}/test`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      }
    });

    const data = await res.json();
    if (res.ok && data.success) {
      const lat = data.latency_ms ? ` (${data.latency_ms} ms)` : '';
      showToast(`✓ "${name}" testi başarılı${lat}: ${data.message || 'Erişildi / Yanıt alındı'}`, 'success');
      loadAuthProviders();
    } else {
      showToast(`⚠️ "${name}" testi: ${data.error || data.message || 'Bağlantı kurulamadı'}`, 'warning');
      loadAuthProviders();
    }
  } catch (err) {
    showToast('Hata: ' + err.message, 'error');
    loadAuthProviders();
  }
}

// =============================================================================
// S3 Settings
// =============================================================================

async function loadS3Settings() {
  try {
    const res = await fetch('/api/settings/s3', {
      headers: { 'Authorization': `Bearer ${state.token}` }
    });
    if (!res.ok) return;

    const data = await res.json();
    const chk = document.getElementById('chkS3Enabled');
    const isEnabled = data.enabled === true;
    if (chk) chk.checked = isEnabled;

    if (document.getElementById('s3Endpoint')) document.getElementById('s3Endpoint').value = data.endpoint || '';
    if (document.getElementById('s3Bucket')) document.getElementById('s3Bucket').value = data.bucket || '';
    if (data.mode && document.getElementById('s3Mode')) document.getElementById('s3Mode').value = data.mode;
    if (data.retention_period_days && document.getElementById('s3Retention')) document.getElementById('s3Retention').value = data.retention_period_days;

    updateS3StatusBadge(data.status, isEnabled, data.endpoint);
  } catch (err) {
    console.error('Load S3 settings error:', err);
  }
}

function updateS3StatusBadge(status, enabled, endpoint) {
  const badge = document.getElementById('s3StatusBadge');
  if (!badge) return;
  if (!enabled) {
    badge.className = 'badge badge-neutral';
    badge.textContent = '⚪ Pasif (Devre Dışı)';
  } else if (!endpoint) {
    badge.className = 'badge badge-neutral';
    badge.textContent = '⚪ Yapılandırılmadı / Pasif';
  } else if (status === 'CONNECTED') {
    badge.className = 'badge badge-success';
    badge.textContent = '🟢 Aktif (Bağlı)';
  } else if (status === 'AUTH_ERROR') {
    badge.className = 'badge badge-warning';
    badge.textContent = '🟡 Yetkilendirme Gerekli';
  } else if (status === 'ERROR' || status === 'DISCONNECTED') {
    badge.className = 'badge badge-danger';
    badge.textContent = '🔴 Bağlantı Hatası';
  } else {
    badge.className = 'badge badge-info';
    badge.textContent = '🔵 Yapılandırıldı';
  }
}

async function handleSaveS3Settings(e) {
  e.preventDefault();
  const chk = document.getElementById('chkS3Enabled');
  const enabled = chk ? chk.checked : false;
  const endpoint = (document.getElementById('s3Endpoint') ? document.getElementById('s3Endpoint').value : '').trim();
  const bucket = (document.getElementById('s3Bucket') ? document.getElementById('s3Bucket').value : '').trim();
  const mode = document.getElementById('s3Mode') ? document.getElementById('s3Mode').value : 'COMPLIANCE';
  const retention = parseInt(document.getElementById('s3Retention') ? document.getElementById('s3Retention').value : '365', 10) || 365;

  try {
    const res = await fetch('/api/settings/s3', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify({ enabled, endpoint, bucket, mode, retention_period_days: retention })
    });
    if (res.ok) {
      const data = await res.json();
      updateS3StatusBadge(data.status, enabled, endpoint);
      showToast(`S3 / WORM ayarları başarıyla kaydedildi (${enabled ? '🟢 Aktif' : '⚪ Pasif'})`, 'success');
    } else {
      showToast('S3 ayarları kaydedilemedi', 'error');
    }
  } catch (err) {
    showToast('Hata: ' + err.message, 'error');
  }
}

// =============================================================================
// Elasticsearch Settings & API Integration
// =============================================================================

async function loadElasticsearchSettings() {
  try {
    const res = await fetch('/api/settings/elasticsearch', {
      headers: { 'Authorization': `Bearer ${state.token}` }
    });
    if (!res.ok) return;

    const data = await res.json();
    const chk = document.getElementById('chkEsEnabled');
    const hasEndpoint = Boolean(data.endpoint && data.endpoint.trim());
    const isEnabled = Boolean(data.enabled && hasEndpoint);
    if (chk) chk.checked = Boolean(data.enabled);
    updateEsStatusBadge(isEnabled, data.status, data.health);
    // What verifications actually use right now (not just what is configured)
    const badge = document.getElementById('esStatusBadge');
    if (badge && data.active_client === 'unconfigured') {
      badge.className = 'badge badge-danger';
      badge.textContent = '🔴 Bağlantı yok: doğrulamalar ERİŞİM HATASI verir';
      badge.title = data.active_client_error || '';
    } else if (badge && data.active_client === 'demo-mock') {
      badge.className = 'badge badge-warning';
      badge.textContent = '🟡 DEMO: bellek içi örnek veri kullanılıyor';
    } else if (badge && data.status === 'ERROR') {
      badge.className = 'badge badge-danger';
      badge.textContent = '🔴 Bağlantı hatası';
      badge.title = data.last_error || '';
    }

    if (document.getElementById('esEndpoint')) {
      document.getElementById('esEndpoint').value = data.endpoint || '';
    }
    if (data.auth_type && document.getElementById('esAuthType')) {
      document.getElementById('esAuthType').value = data.auth_type;
      const isApiKey = data.auth_type === 'api_key';
      const keyGroup = document.getElementById('esApiKeyGroup');
      const basicGroup = document.getElementById('esBasicAuthGroup');
      if (keyGroup) keyGroup.style.display = isApiKey ? 'block' : 'none';
      if (basicGroup) basicGroup.style.display = isApiKey ? 'none' : 'grid';
    }
    if (document.getElementById('esApiKey')) {
      document.getElementById('esApiKey').value = data.api_key || '';
    }
    if (document.getElementById('esUsername')) {
      document.getElementById('esUsername').value = data.username || '';
    }
    if (document.getElementById('esPassword')) {
      document.getElementById('esPassword').value = data.password || '';
    }
    if (document.getElementById('esIndexPattern')) {
      document.getElementById('esIndexPattern').value = data.index_pattern || 'audit-events*, logs-*';
    }
    if (data.timeout_seconds && document.getElementById('esTimeout')) {
      document.getElementById('esTimeout').value = data.timeout_seconds;
    }
    if (document.getElementById('chkEsSslVerify')) {
      document.getElementById('chkEsSslVerify').checked = data.ssl_verify !== false;
    }

    const healthElem = document.getElementById('esClusterHealth');
    if (healthElem) {
      if (hasEndpoint && data.health === 'green') {
        healthElem.textContent = '🟢 GREEN (Sağlıklı)';
        healthElem.style.color = 'var(--success)';
      } else if (hasEndpoint && data.health === 'yellow') {
        healthElem.textContent = '🟡 YELLOW (Uyarılı)';
        healthElem.style.color = 'var(--warning)';
      } else if (hasEndpoint && data.health === 'red') {
        healthElem.textContent = '🔴 RED (Kritik)';
        healthElem.style.color = 'var(--danger)';
      } else {
        healthElem.textContent = '- (Bilinmiyor)';
        healthElem.style.color = 'var(--text-muted)';
      }
    }
    const versionElem = document.getElementById('esClusterVersion');
    if (versionElem) {
      if (hasEndpoint && data.cluster_name) {
        versionElem.textContent = `${data.cluster_name} (v${data.cluster_version || data.version || 'Bilinmiyor'})`;
        versionElem.style.color = 'var(--text-primary)';
      } else {
        versionElem.textContent = '- (Yapılandırılmadı)';
        versionElem.style.color = 'var(--text-muted)';
      }
    }
    const supportElem = document.getElementById('esClusterSupport');
    if (supportElem) {
      if (hasEndpoint && data.status === 'CONNECTED') {
        supportElem.textContent = 'PIT & search_after Aktif';
        supportElem.style.color = 'var(--primary)';
      } else {
        supportElem.textContent = '-';
        supportElem.style.color = 'var(--text-muted)';
      }
    }
  } catch (err) {
    console.error('Load Elasticsearch settings error:', err);
  }
}

function updateEsStatusBadge(enabled, status, health) {
  const badge = document.getElementById('esStatusBadge');
  if (!badge) return;
  if (enabled && status === 'CONNECTED') {
    badge.className = 'badge badge-success';
    badge.textContent = '🟢 Aktif (Bağlı)';
  } else if (enabled) {
    badge.className = 'badge badge-warning';
    badge.textContent = '🟡 Yapılandırıldı (Bağlantı Sınanmadı)';
  } else {
    badge.className = 'badge badge-neutral';
    badge.textContent = '⚪ Yapılandırılmadı / Pasif';
  }
}

async function handleSaveElasticsearchSettings(e) {
  e.preventDefault();
  const chk = document.getElementById('chkEsEnabled');
  const enabled = chk ? chk.checked : false;
  const endpoint = document.getElementById('esEndpoint').value.trim();
  const auth_type = document.getElementById('esAuthType').value;
  const api_key = document.getElementById('esApiKey').value.trim();
  const username = document.getElementById('esUsername').value.trim();
  const password = document.getElementById('esPassword').value;
  const index_pattern = document.getElementById('esIndexPattern').value.trim();
  const timeout_seconds = parseInt(document.getElementById('esTimeout').value) || 30;
  const ssl_verify = document.getElementById('chkEsSslVerify') ? document.getElementById('chkEsSslVerify').checked : true;

  const btn = document.getElementById('btnSaveEs');
  if (btn) btn.disabled = true;

  try {
    const res = await fetch('/api/settings/elasticsearch', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify({
        enabled,
        endpoint,
        auth_type,
        api_key,
        username,
        password,
        index_pattern,
        timeout_seconds,
        ssl_verify
      })
    });
    if (res.ok) {
      updateEsStatusBadge(enabled && Boolean(endpoint), 'SAVED');
      showToast(`Elasticsearch yapılandırması başarıyla kaydedildi (${enabled ? '🟢 Aktif' : '⚪ Pasif'})`, 'success');
    } else {
      const err = await res.json();
      showToast('Elasticsearch ayarları kaydedilemedi: ' + (err.error || 'Bilinmeyen hata'), 'error');
    }
  } catch (err) {
    showToast('Hata: ' + err.message, 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function handleTestElasticsearch() {
  const endpoint = document.getElementById('esEndpoint').value.trim();
  if (!endpoint) {
    showToast('⚠️ Lütfen sınama yapmak için geçerli bir Elasticsearch Endpoint URL adresi giriniz.', 'warning');
    const input = document.getElementById('esEndpoint');
    if (input) input.focus();
    return;
  }

  const auth_type = document.getElementById('esAuthType').value;
  const api_key = document.getElementById('esApiKey').value.trim();
  const username = document.getElementById('esUsername').value.trim();
  const password = document.getElementById('esPassword').value;
  const timeout_seconds = parseInt(document.getElementById('esTimeout').value) || 10;
  const ssl_verify = document.getElementById('chkEsSslVerify') ? document.getElementById('chkEsSslVerify').checked : true;

  const btn = document.getElementById('btnTestEs');
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = '⏳ Sınanıyor...';
  }

  try {
    const res = await fetch('/api/settings/elasticsearch/test', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify({ endpoint, auth_type, api_key, username, password, timeout_seconds, ssl_verify })
    });
    const data = await res.json();
    const healthElem = document.getElementById('esClusterHealth');
    const versionElem = document.getElementById('esClusterVersion');
    const supportElem = document.getElementById('esClusterSupport');

    if (data.success) {
      showToast(`✓ Elasticsearch API bağlantısı başarılı! Küme: ${data.cluster_name} (v${data.version}), Durum: ${(data.health || 'GREEN').toUpperCase()}`, 'success');
      if (healthElem) {
        healthElem.textContent = `🟢 ${(data.health || 'GREEN').toUpperCase()} (Sağlıklı)`;
        healthElem.style.color = 'var(--success)';
      }
      if (versionElem) {
        versionElem.textContent = `${data.cluster_name} (v${data.version})`;
        versionElem.style.color = 'var(--text-primary)';
      }
      if (supportElem) {
        supportElem.textContent = 'PIT & search_after Aktif';
        supportElem.style.color = 'var(--primary)';
      }
      updateEsStatusBadge(true, 'CONNECTED', data.health);
    } else {
      showToast(`✗ Bağlantı başarısız: ${data.error || 'Kümeden yanıt alınamadı'}`, 'error');
      if (healthElem) {
        healthElem.textContent = '🔴 RED / Başarısız';
        healthElem.style.color = 'var(--danger)';
      }
      if (versionElem) {
        versionElem.textContent = 'Bağlantı Kurulamadı';
        versionElem.style.color = 'var(--danger)';
      }
      if (supportElem) {
        supportElem.textContent = 'Erişilemedi';
        supportElem.style.color = 'var(--danger)';
      }
      updateEsStatusBadge(false, 'DISCONNECTED', 'red');
    }
  } catch (err) {
    showToast(`Bağlantı hatası: ${err.message}`, 'error');
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = '🔌 Bağlantıyı Sına';
    }
  }
}

// =============================================================================
// Syslog SIEM Integration
// =============================================================================

async function loadSyslogSettings() {
  try {
    const res = await fetch('/api/settings/syslog', {
      headers: { 'Authorization': `Bearer ${state.token}` }
    });
    if (!res.ok) return;

    const data = await res.json();
    state.syslogEnabled = !!data.enabled;
    state.syslogTargets = data.targets || [];

    const chk = document.getElementById('chkSyslogEnabled');
    if (chk) chk.checked = state.syslogEnabled;

    renderSyslogTargetsTable();
  } catch (err) {
    console.error('Load syslog settings error:', err);
  }
}

function renderSyslogTargetsTable() {
  const tbody = document.getElementById('syslogTargetsTableBody');
  if (!tbody) return;
  tbody.innerHTML = '';

  if (state.syslogTargets.length === 0) {
    tbody.innerHTML = '<tr><td colspan="7" style="text-align: center; color: var(--text-muted);">Tanımlı Syslog hedefi bulunmuyor</td></tr>';
    return;
  }

  state.syslogTargets.forEach(t => {
    const tr = document.createElement('tr');
    const statusBadge = t.enabled ?
      '<span class="badge badge-success">Aktif</span>' :
      '<span class="badge badge-neutral">Pasif</span>';

    tr.innerHTML = `
      <td><strong>${t.name}</strong></td>
      <td class="mono">${t.host}</td>
      <td class="mono">${t.port}</td>
      <td><span class="badge badge-info">${t.protocol}</span></td>
      <td>${t.facility}</td>
      <td>${statusBadge}</td>
      <td>
        <div style="display: flex; gap: 6px;">
          <button class="btn btn-secondary btn-sm" onclick="testSyslogTarget('${t.id}')">
            🔌 Sına
          </button>
          <button class="btn btn-danger btn-sm" onclick="deleteSyslogTarget('${t.id}')">
            🗑️ Sil
          </button>
        </div>
      </td>
    `;
    tbody.appendChild(tr);
  });
}

async function handleSaveSyslogConfig() {
  const chk = document.getElementById('chkSyslogEnabled');
  const enabled = chk ? chk.checked : false;

  try {
    const res = await fetch('/api/settings/syslog', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify({ enabled, targets: state.syslogTargets })
    });
    if (res.ok) {
      showToast('Syslog yapılandırması başarıyla kaydedildi', 'success');
      loadSyslogSettings();
    } else {
      showToast('Syslog yapılandırması kaydedilemedi', 'error');
    }
  } catch (err) {
    showToast('Hata: ' + err.message, 'error');
  }
}

async function handleAddSyslogTarget(e) {
  e.preventDefault();
  const name = document.getElementById('targetName').value.trim();
  const host = document.getElementById('targetHost').value.trim();
  const port = parseInt(document.getElementById('targetPort').value, 10) || 514;
  const protocol = document.getElementById('targetProtocol').value;
  const facility = document.getElementById('targetFacility').value;

  if (!name || !host) {
    showToast('Hedef adı ve sunucu host/IP zorunludur', 'error');
    return;
  }

  const newTarget = {
    id: `target_${Date.now()}`,
    name,
    host,
    port,
    protocol,
    facility,
    enabled: true
  };

  state.syslogTargets.push(newTarget);

  const chk = document.getElementById('chkSyslogEnabled');
  const enabled = chk ? chk.checked : state.syslogEnabled;

  try {
    const res = await fetch('/api/settings/syslog', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify({ enabled, targets: state.syslogTargets })
    });

    if (res.ok) {
      closeModal('modalAddSyslogTarget');
      document.getElementById('addSyslogTargetForm').reset();
      showToast(`Yeni Syslog hedefi eklendi: ${name}`, 'success');
      loadSyslogSettings();
    } else {
      showToast('Hedef eklenemedi', 'error');
    }
  } catch (err) {
    showToast('Hata: ' + err.message, 'error');
  }
}

async function deleteSyslogTarget(targetId) {
  state.syslogTargets = state.syslogTargets.filter(t => t.id !== targetId);
  const chk = document.getElementById('chkSyslogEnabled');
  const enabled = chk ? chk.checked : state.syslogEnabled;

  try {
    const res = await fetch('/api/settings/syslog', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify({ enabled, targets: state.syslogTargets })
    });
    if (res.ok) {
      showToast('Syslog hedefi silindi', 'info');
      loadSyslogSettings();
    }
  } catch (err) {
    showToast('Hata: ' + err.message, 'error');
  }
}

async function testSyslogTarget(targetId) {
  try {
    const res = await fetch('/api/settings/syslog/test', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify({ target_id: targetId })
    });
    const data = await res.json();
    if (res.ok && data.results && data.results.length > 0) {
      const r = data.results[0];
      if (r.success) {
        showToast(`Syslog testi başarılı! [${r.name}] paket iletildi.`, 'success');
      } else {
        showToast(`Syslog testi başarısız: ${r.error}`, 'error');
      }
    } else {
      showToast('Test gerçekleştirilemedi', 'error');
    }
  } catch (err) {
    showToast('Hata: ' + err.message, 'error');
  }
}

async function handleTestAllSyslog() {
  try {
    const res = await fetch('/api/settings/syslog/test', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify({})
    });
    const data = await res.json();
    if (res.ok && data.results) {
      const successCount = data.results.filter(r => r.success).length;
      showToast(`Syslog testi tamamlandı: ${successCount} / ${data.results.length} hedefe paket iletildi.`, 'info');
    }
  } catch (err) {
    showToast('Hata: ' + err.message, 'error');
  }
}

// =============================================================================
// NTP & Time Synchronization Management
// =============================================================================

async function loadNtpSettings() {
  try {
    const res = await fetch('/api/settings/ntp', {
      headers: { 'Authorization': `Bearer ${state.token}` }
    });
    if (!res.ok) return;

    const serverNow = Date.parse(res.headers.get('Date'));
    if (!isNaN(serverNow)) state.serverClockOffset = serverNow - Date.now();

    const data = await res.json();
    state.ntpConfig = data;

    // Populate Toggle
    const chk = document.getElementById('chkNtpEnabled');
    if (chk) chk.checked = !!data.enabled;

    // Populate Preset Select
    const presetSelect = document.getElementById('ntpPresetSelect');
    if (presetSelect && data.preset_id) {
      presetSelect.value = data.preset_id;
    }

    // Populate Host and Port
    const hostInput = document.getElementById('ntpHostInput');
    if (hostInput && data.primary_server) {
      hostInput.value = data.primary_server;
    }

    const portInput = document.getElementById('ntpPortInput');
    if (portInput && data.port) {
      portInput.value = data.port;
    }

    // Populate Timezone Select
    const tzSelect = document.getElementById('ntpTimezoneSelect');
    if (tzSelect && data.timezone) {
      tzSelect.value = data.timezone;
    }

    // Populate Drift Threshold
    const driftSelect = document.getElementById('ntpDriftThresholdSelect');
    if (driftSelect && data.max_drift_threshold_ms) {
      driftSelect.value = data.max_drift_threshold_ms;
    }

    // Render Last Sync status if available
    renderNtpSyncStatus(data.last_sync);

    // Start live clock updates
    startNtpLiveClock();
  } catch (err) {
    console.error('Load NTP settings error:', err);
  }
}

function handleNtpPresetChange() {
  const presetSelect = document.getElementById('ntpPresetSelect');
  const hostInput = document.getElementById('ntpHostInput');
  const portInput = document.getElementById('ntpPortInput');
  if (!presetSelect || !hostInput) return;

  const val = presetSelect.value;
  if (val !== 'custom') {
    hostInput.value = val;
    if (portInput) portInput.value = 123;
  } else {
    hostInput.value = '';
    hostInput.focus();
  }
}

function renderNtpSyncStatus(syncRes) {
  const badgeEl = document.getElementById('ntpStatusBadgeDisplay');
  const resultCard = document.getElementById('ntpTestResultCard');
  if (!badgeEl) return;

  if (!syncRes) {
    badgeEl.innerHTML = '<span class="badge badge-info" style="font-size: 12.5px; padding: 4px 10px;">Henüz Sınanmadı</span>';
    if (resultCard) resultCard.style.display = 'none';
    return;
  }

  if (syncRes.success) {
    const isDriftOk = syncRes.drift_status === 'IN_SPEC' || Math.abs(syncRes.offset_ms) <= (syncRes.max_allowed_drift_ms || 1000);
    if (isDriftOk) {
      badgeEl.innerHTML = `<span class="badge badge-success" style="font-size: 12.5px; padding: 4px 10px;">✓ Senkronize (${syncRes.offset_ms >= 0 ? '+' : ''}${syncRes.offset_ms} ms)</span>`;
    } else {
      badgeEl.innerHTML = `<span class="badge badge-warning" style="font-size: 12.5px; padding: 4px 10px;">⚠️ Sapma Aşıldı (${syncRes.offset_ms >= 0 ? '+' : ''}${syncRes.offset_ms} ms)</span>`;
    }

    if (resultCard) {
      resultCard.style.display = 'block';
      const statusBadge = document.getElementById('ntpTestResultStatusBadge');
      if (statusBadge) {
        statusBadge.className = isDriftOk ? 'badge badge-success' : 'badge badge-warning';
        statusBadge.textContent = isDriftOk ? 'SENKRONİZE (OK)' : 'SAPMA LİMİT DIŞI';
      }

      const hostEl = document.getElementById('ntpResHost');
      if (hostEl) hostEl.textContent = `${syncRes.host}:${syncRes.port || 123}`;

      const offsetEl = document.getElementById('ntpResOffset');
      if (offsetEl) {
        offsetEl.textContent = `${syncRes.offset_ms >= 0 ? '+' : ''}${syncRes.offset_ms} ms`;
        offsetEl.style.color = isDriftOk ? 'var(--success-text)' : 'var(--warning-text)';
      }

      const delayEl = document.getElementById('ntpResDelay');
      if (delayEl) delayEl.textContent = `${syncRes.round_trip_delay_ms} ms`;

      const stratumEl = document.getElementById('ntpResStratum');
      if (stratumEl) stratumEl.textContent = syncRes.stratum_desc || `Stratum ${syncRes.stratum}`;

      const refIdEl = document.getElementById('ntpResRefId');
      if (refIdEl) refIdEl.textContent = syncRes.ref_id || '--';

      const sTimeEl = document.getElementById('ntpResServerTime');
      if (sTimeEl) sTimeEl.textContent = trTime(syncRes.server_time) || '--';

      const cTimeEl = document.getElementById('ntpResClientTime');
      if (cTimeEl) cTimeEl.textContent = trTime(syncRes.local_time) || '--';

      const driftStatusEl = document.getElementById('ntpResDriftStatus');
      if (driftStatusEl) {
        driftStatusEl.textContent = isDriftOk ? `✓ İzin Verilen Limit İçinde (±${syncRes.max_allowed_drift_ms || 1000} ms)` : `🚨 Eşik Aşıldı (Azami: ±${syncRes.max_allowed_drift_ms || 1000} ms)`;
        driftStatusEl.style.color = isDriftOk ? 'var(--success-text)' : 'var(--danger-text)';
      }

      const errEl = document.getElementById('ntpTestResultErrorMsg');
      if (errEl) errEl.style.display = 'none';
    }
  } else {
    badgeEl.innerHTML = '<span class="badge badge-danger" style="font-size: 12.5px; padding: 4px 10px;">✕ Bağlantı Hatası</span>';
    if (resultCard) {
      resultCard.style.display = 'block';
      const statusBadge = document.getElementById('ntpTestResultStatusBadge');
      if (statusBadge) {
        statusBadge.className = 'badge badge-danger';
        statusBadge.textContent = 'BAĞLANTI HATASI';
      }
      const errEl = document.getElementById('ntpTestResultErrorMsg');
      if (errEl) {
        errEl.textContent = syncRes.error || 'NTP sunucusuna ulaşılamadı.';
        errEl.style.display = 'block';
      }
    }
  }
}

async function handleTestNtp() {
  const btn = document.getElementById('btnTestNtp');
  const host = document.getElementById('ntpHostInput').value.trim();
  const port = parseInt(document.getElementById('ntpPortInput').value, 10) || 123;

  if (!host) {
    showToast('NTP sunucu host adresi boş olamaz', 'error');
    return;
  }

  const origText = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = '⏳ NTP Sorgulanıyor...';

  try {
    const res = await fetch('/api/settings/ntp/sync-test', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify({ server: host, port })
    });

    const data = await res.json();
    renderNtpSyncStatus(data);

    if (res.ok && data.success) {
      showToast(`NTP testi başarılı! Sapma: ${data.offset_ms} ms (Stratum ${data.stratum})`, 'success');
    } else {
      showToast(`NTP testi başarısız: ${data.error || 'Bilinmeyen hata'}`, 'error');
    }
  } catch (err) {
    showToast('Hata: ' + err.message, 'error');
  } finally {
    btn.disabled = false;
    btn.innerHTML = origText;
  }
}

async function handleSaveNtpSettings(e) {
  e.preventDefault();
  const chk = document.getElementById('chkNtpEnabled');
  const presetSelect = document.getElementById('ntpPresetSelect');
  const hostInput = document.getElementById('ntpHostInput');
  const portInput = document.getElementById('ntpPortInput');
  const tzSelect = document.getElementById('ntpTimezoneSelect');
  const driftSelect = document.getElementById('ntpDriftThresholdSelect');

  const enabled = chk ? chk.checked : true;
  const primary_server = hostInput ? hostInput.value.trim() : 'pool.ntp.org';
  const port = portInput ? parseInt(portInput.value, 10) : 123;
  const preset_id = presetSelect ? presetSelect.value : 'pool.ntp.org';
  const timezone = tzSelect ? tzSelect.value : 'Europe/Istanbul';
  const max_drift_threshold_ms = driftSelect ? parseInt(driftSelect.value, 10) : 1000;

  if (!primary_server) {
    showToast('NTP sunucu adresi zorunludur', 'error');
    return;
  }

  try {
    const res = await fetch('/api/settings/ntp', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify({
        enabled,
        primary_server,
        port,
        preset_id,
        timezone,
        max_drift_threshold_ms
      })
    });

    if (res.ok) {
      const data = await res.json();
      state.ntpConfig = data;
      showToast('NTP ve zaman dilimi ayarları başarıyla kaydedildi', 'success');
      updateNtpLiveClocks();
    } else {
      showToast('NTP ayarları kaydedilemedi', 'error');
    }
  } catch (err) {
    showToast('Hata: ' + err.message, 'error');
  }
}

function startNtpLiveClock() {
  if (state.ntpClockInterval) {
    clearInterval(state.ntpClockInterval);
  }
  updateNtpLiveClocks();
  state.ntpClockInterval = setInterval(updateNtpLiveClocks, 1000);
}

function updateNtpLiveClocks() {
  const utcEl = document.getElementById('ntpUtcClockDisplay');
  const localEl = document.getElementById('ntpLocalClockDisplay');
  const tzLabelEl = document.getElementById('ntpTzLabelDisplay');
  if (!utcEl || !localEl) return;

  const now = new Date();

  const pad = (n) => String(n).padStart(2, '0');
  // SignaP sunucusunun kendi saati (HTTP Date başlığından); bilgisayarın saatinden bağımsızdır
  utcEl.textContent = state.serverClockOffset === undefined ? '--'
    : trTime(new Date(now.getTime() + state.serverClockOffset).toISOString().slice(0, 19) + 'Z');

  // Selected timezone
  const tzSelect = document.getElementById('ntpTimezoneSelect');
  const tzName = tzSelect ? tzSelect.value : (state.ntpConfig?.timezone || 'Europe/Istanbul');

  try {
    const localFormatted = new Intl.DateTimeFormat('tr-TR', {
      timeZone: tzName,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false
    }).format(now);

    localEl.textContent = localFormatted;
  } catch (e) {
    localEl.textContent = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())} ${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
  }

  if (tzLabelEl) {
    tzLabelEl.textContent = tzName;
  }
}

// =============================================================================
// Data Ingestion Management (Kafka & Logstash Multi-Integration)
// =============================================================================

async function loadIngestionSettings() {
  try {
    const res = await fetch('/api/settings/ingestion', {
      headers: { 'Authorization': `Bearer ${state.token}` }
    });
    if (!res.ok) return;

    const data = await res.json();
    state.ingestionConfig = data;
    state.integrations = data.integrations || [];

    // Check user admin role
    const isAdmin = state.user && state.user.roles && state.user.roles.includes('admin');
    const warningEl = document.getElementById('ingestionAdminWarning');
    if (warningEl) {
      warningEl.style.display = isAdmin ? 'none' : 'block';
    }

    const btnAdd = document.getElementById('btnOpenAddIngestionModal');
    if (btnAdd) {
      btnAdd.disabled = !isAdmin;
      btnAdd.style.opacity = isAdmin ? '1' : '0.6';
      btnAdd.title = isAdmin ? 'Yeni Veri Entegrasyonu Tanımla' : 'Yalnızca yönetici (admin) rolü ekleyebilir';
    }

    // Update count badge
    const countBadge = document.getElementById('integrationsCountBadge');
    if (countBadge) {
      countBadge.textContent = `${state.integrations.length} Entegrasyon`;
    }

    // Render line-by-line table
    renderIntegrationsTable(state.integrations, isAdmin);
    renderSealingStatus(data.sealing);
  } catch (err) {
    console.error('Load ingestion settings error:', err);
  }
}

function renderSealingStatus(sealing) {
  const card = document.getElementById('sealingStatusCard');
  if (!card) return;
  const badge = document.getElementById('sealingSummaryBadge');
  const totals = document.getElementById('sealingTotals');
  const body = document.getElementById('sealingPartitionsBody');
  if (!sealing || !sealing.enabled) {
    badge.className = 'badge badge-warning';
    badge.textContent = 'Mühürleme kapalı';
    totals.textContent = 'Bu sunucuda canlı mühürleyici çalışmıyor; Logstash dinleyicisi yalnızca olay sayar.';
    body.innerHTML = '';
    return;
  }
  const st = sealing.stats || {};
  const parts = sealing.partitions || [];
  badge.className = 'badge badge-success';
  const shards = sealing.shards || [];
  const upShards = shards.filter(x => x.status === 'listening').length;
  badge.textContent = shards.length
    ? `Aktif · ${upShards}/${shards.length} süreç · ${parts.length} kaynak/partition`
    : `Aktif · ${parts.length} kaynak/partition`;
  if (shards.length && upShards < shards.length) badge.className = 'badge badge-danger';
  const fmt = n => (n || 0).toLocaleString('tr-TR');
  totals.innerHTML = `Kabul edilen: <strong>${fmt(st.accepted)}</strong> · Tekrar (yok sayıldı): ${fmt(st.duplicates)} · ` +
    `Sıra boşluğu: ${fmt(st.gaps)} · Reddedilen: ${fmt(st.rejected)} · ` +
    `Bu oturumda mühürlenen grup/pencere/dönem: ${fmt(sealing.sealed_groups)} / ${fmt(sealing.sealed_windows)} / ${fmt(sealing.sealed_epochs)}` +
    (st.last_error ? `<br><span style="color: var(--danger, #ef4444);">Son hata: ${escapeHtml(String(st.last_error))}</span>` : '');
  if (!parts.length) {
    body.innerHTML = '<tr><td colspan="6" style="color: var(--text-muted); font-size: 12px;">Henüz mühürlenen olay yok. Logstash http çıkışını bu sunucuya yönlendirin.</td></tr>';
    return;
  }
  body.innerHTML = parts.map(p => {
    const end = p.open_window_end ? trTime(new Date(p.open_window_end * 1000).toISOString().slice(0, 19) + 'Z') : '-';
    return `<tr><td style="font-family: monospace; font-size: 12.5px;">${escapeHtml(p.source)}</td>` +
      `<td>${p.partition}</td><td style="font-family: monospace;">${fmt(p.last_seq)}</td>` +
      `<td style="font-family: monospace;">${fmt(p.sealed_upto)}</td><td style="font-size: 12px;">${end}</td>` +
      `<td style="font-family: monospace; font-size: 11.5px;">${escapeHtml(p.shard || '-')}</td></tr>`;
  }).join('');
}

function renderIntegrationsTable(integrations, isAdmin) {
  const tbody = document.getElementById('integrationsTableBody');
  if (!tbody) return;
  tbody.innerHTML = '';

  if (!integrations || integrations.length === 0) {
    tbody.innerHTML = `
      <tr>
        <td colspan="7" style="text-align: center; color: var(--text-muted); padding: 32px 16px;">
          <div style="font-size: 28px; margin-bottom: 8px;">📡</div>
          <div style="font-size: 14px; font-weight: 600;">Henüz kayıtlı veri entegrasyonu bulunmuyor.</div>
          <div style="font-size: 12px; margin-top: 4px;">Yukarıdaki "Yeni Entegrasyon Ekle" butonu ile Kafka Broker veya Logstash dinleyicisi ekleyebilirsiniz.</div>
        </td>
      </tr>
    `;
    return;
  }

  integrations.forEach(item => {
    const tr = document.createElement('tr');
    tr.id = `row-ingest-${item.id}`;

    const isKafka = item.type === 'kafka';
    const typeBadge = isKafka
      ? '<span class="badge" style="background: rgba(245, 158, 11, 0.15); color: #f59e0b; font-weight:700; font-size: 11px; padding: 2px 7px;">⚡ Apache Kafka</span>'
      : '<span class="badge" style="background: rgba(59, 130, 246, 0.15); color: #3b82f6; font-weight:700; font-size: 11px; padding: 2px 7px;">📥 Logstash</span>';

    // Connection detail snippet
    let connInfoHtml = '';
    if (isKafka) {
      connInfoHtml = `
        <div style="font-family: monospace; font-size: 12.5px; font-weight: 600; color: var(--text-primary);">
          ${escapeHtml(item.broker_host || '127.0.0.1')}:${item.broker_port || 9093}
        </div>
        <div style="font-size: 11.5px; color: var(--text-secondary); margin-top: 2px;">
          Topic: <strong>${escapeHtml(item.topic || '-')}</strong> (${escapeHtml(item.security_protocol || 'SSL')})
        </div>
      `;
    } else {
      connInfoHtml = `
        <div style="font-family: monospace; font-size: 12.5px; font-weight: 600; color: var(--text-primary);">
          ${escapeHtml(item.listener_host || '0.0.0.0')}:${item.listener_port || 5044}
        </div>
        <div style="font-size: 11.5px; color: var(--text-secondary); margin-top: 2px;">
          ${item.tls_enabled ? '🔒 HTTPS' : '⚠️ HTTP (şifresiz)'} &rarr; <code>${escapeHtml(item.endpoint_path || '/api/ingest/logstash')}</code>
        </div>
      `;
    }

    // Health badge and freshness relative elapsed time
    const healthBadgeClass = item.health_badge_class || 'badge-neutral';
    const healthStatusText = item.health_status || (item.enabled ? '🟢 Sağlıklı' : '⚪ Pasif');
    const elapsedText = item.elapsed_text ? `⏱️ ${item.elapsed_text}` : '';
    const healthTitle = item.health_detail ? `title="${escapeHtml(item.health_detail)}"` : '';

    const healthHtml = `
      <div ${healthTitle}>
        <span class="badge ${healthBadgeClass}" style="font-size: 11.5px; padding: 3px 8px; font-weight: 600;">
          ${escapeHtml(healthStatusText)}
        </span>
        <div style="font-size: 11px; color: var(--text-muted); margin-top: 3px; font-family: monospace;">
          ${escapeHtml(elapsedText)}
        </div>
      </div>
    `;

    // Last event timestamp
    const lastEventHtml = item.last_event_time
      ? `<span style="font-size: 12px; font-family: monospace;">${escapeHtml(trTime(item.last_event_time))}</span>`
      : `<span style="color: var(--text-muted); font-size: 11.5px;">Henüz Veri Yok</span>`;

    // Events count
    const eventsCountHtml = `
      <span style="font-family: monospace; font-weight: 700; font-size: 13px; color: var(--accent-primary);">
        ${(item.events_received || 0).toLocaleString('tr-TR')}
      </span>
      <small style="color: var(--text-muted); font-size: 11px; margin-left: 2px;">olay</small>
    `;

    const tokenHtml = isKafka ? '' : `
      <div style="font-size: 11.5px; color: var(--text-secondary); margin-top: 2px;">
        ${item.auth_token_set ? '🔑 Token ile korumalı' : "⚠️ Token yok: porta erişen herkes veri gönderebilir"}
      </div>`;

    // Action buttons (Edit, Test, Delete)
    const adminDisabledAttr = !isAdmin ? 'disabled' : '';
    const adminDisabledTitle = !isAdmin ? 'title="Yalnızca admin rolü değiştirebilir"' : '';

    const actionsHtml = `
      <div style="display: flex; gap: 6px; align-items: center;">
        <button type="button" class="btn btn-secondary" style="padding: 3px 9px; font-size: 11.5px;" onclick="openEditIntegrationModal('${item.id}')" ${adminDisabledAttr} ${adminDisabledTitle}>
          ✏️ Düzenle
        </button>
        <button type="button" class="btn btn-secondary" style="padding: 3px 9px; font-size: 11.5px;" onclick="testSingleIntegration('${item.id}')" title="Bağlantıyı / Dinleyiciyi Sına">
          🔌 Sına
        </button>
        ${isKafka ? '' : `<button type="button" class="btn btn-secondary" style="padding: 3px 9px; font-size: 11.5px;" onclick="openTokenModal('${item.id}')" ${adminDisabledAttr} ${!isAdmin ? 'title="Yalnızca admin rolü görebilir"' : 'title="Erişim token\'ını göster / yenile"'}>
          🔑 Token
        </button>`}
        <button type="button" class="btn btn-danger" style="padding: 3px 8px; font-size: 11.5px;" onclick="openDeleteIntegrationModal('${item.id}')" ${adminDisabledAttr} ${adminDisabledTitle}>
          🗑️ Sil
        </button>
      </div>
    `;

    // Toggle switch on the far right
    const toggleHtml = `
      <div style="text-align: right;">
        <label class="toggle-switch" style="vertical-align: middle;">
          <input type="checkbox" ${item.enabled ? 'checked' : ''} ${adminDisabledAttr} onchange="toggleIntegrationState('${item.id}', this.checked)">
          <span class="toggle-slider"></span>
        </label>
      </div>
    `;

    tr.innerHTML = `
      <td>
        <div>${typeBadge}</div>
        <div style="font-weight: 600; font-size: 13.5px; margin-top: 3px;">${escapeHtml(item.name || '')}</div>
        <small style="color: var(--text-muted); font-size: 10.5px; font-family: monospace;">ID: ${escapeHtml(item.id)}</small>
      </td>
      <td>${connInfoHtml}${tokenHtml}</td>
      <td>${healthHtml}</td>
      <td>${lastEventHtml}</td>
      <td>${eventsCountHtml}</td>
      <td>${actionsHtml}</td>
      <td>${toggleHtml}</td>
    `;

    tbody.appendChild(tr);
  });
}

function handleIngestTypeChange() {
  const typeSelect = document.getElementById('addIngestType');
  const kafkaFields = document.getElementById('addKafkaFields');
  const logstashFields = document.getElementById('addLogstashFields');
  if (!typeSelect || !kafkaFields || !logstashFields) return;

  const isKafka = typeSelect.value === 'kafka';
  kafkaFields.style.display = isKafka ? 'block' : 'none';
  logstashFields.style.display = isKafka ? 'none' : 'block';
}

function openAddIntegrationModal() {
  const isAdmin = state.user && state.user.roles && state.user.roles.includes('admin');
  if (!isAdmin) {
    showToast('Yeni entegrasyon eklemek için sistem yöneticisi (admin) yetkisi gereklidir', 'warning');
    return;
  }

  const form = document.getElementById('addIntegrationForm');
  if (form) form.reset();

  const typeSelect = document.getElementById('addIngestType');
  if (typeSelect) typeSelect.value = 'logstash';

  const nameInput = document.getElementById('addIngestName');
  if (nameInput) nameInput.value = '';

  const kHost = document.getElementById('addKafkaHost');
  if (kHost) kHost.value = '127.0.0.1';
  const kPort = document.getElementById('addKafkaPort');
  if (kPort) kPort.value = '9093';
  const kTopic = document.getElementById('addKafkaTopic');
  if (kTopic) kTopic.value = 'audit-events';
  const kGroup = document.getElementById('addKafkaGroupId');
  if (kGroup) kGroup.value = 'signap-integrity-sealer';
  const kSec = document.getElementById('addKafkaSecurity');
  if (kSec) kSec.value = 'SSL';
  const kTs = document.getElementById('addKafkaTimestampType');
  if (kTs) kTs.value = 'LogAppendTime';

  const lsHost = document.getElementById('addLogstashHost');
  if (lsHost) lsHost.value = '0.0.0.0';
  const lsPort = document.getElementById('addLogstashPort');
  if (lsPort) lsPort.value = '5044';
  const lsProto = document.getElementById('addLogstashProtocol');
  if (lsProto) lsProto.value = 'HTTP_JSON';
  const lsEnd = document.getElementById('addLogstashEndpoint');
  if (lsEnd) lsEnd.value = '/api/ingest/logstash';

  const chk = document.getElementById('addIngestEnabled');
  if (chk) chk.checked = true;

  handleIngestTypeChange();
  openModal('modalAddIntegration');
}

async function handleAddIntegration(e) {
  if (e) e.preventDefault();
  const isAdmin = state.user && state.user.roles && state.user.roles.includes('admin');
  if (!isAdmin) {
    showToast('Bu işlemi yalnızca sistem yöneticisi (admin) yapabilir', 'warning');
    return;
  }

  const typeSelect = document.getElementById('addIngestType');
  const type = typeSelect ? typeSelect.value : 'kafka';
  const name = document.getElementById('addIngestName').value.trim();
  const enabled = document.getElementById('addIngestEnabled').checked;

  if (!name) {
    showToast('Lütfen entegrasyon adı giriniz', 'error');
    return;
  }

  const payload = {
    type,
    name,
    enabled
  };

  if (type === 'kafka') {
    payload.broker_host = document.getElementById('addKafkaHost').value.trim() || '127.0.0.1';
    payload.broker_port = parseInt(document.getElementById('addKafkaPort').value, 10) || 9093;
    payload.topic = document.getElementById('addKafkaTopic').value.trim() || 'audit-events';
    payload.group_id = document.getElementById('addKafkaGroupId').value.trim() || 'signap-integrity-sealer';
    payload.security_protocol = document.getElementById('addKafkaSecurity').value || 'SSL';
    payload.timestamp_type = document.getElementById('addKafkaTimestampType').value || 'LogAppendTime';
  } else {
    payload.listener_host = document.getElementById('addLogstashHost').value.trim() || '0.0.0.0';
    payload.listener_port = parseInt(document.getElementById('addLogstashPort').value, 10) || 5044;
    payload.protocol = document.getElementById('addLogstashProtocol').value || 'HTTP_JSON';
    payload.endpoint_path = document.getElementById('addLogstashEndpoint').value.trim() || '/api/ingest/logstash';
    payload.tls_enabled = document.getElementById('addLogstashTls').checked;
  }

  try {
    const res = await fetch('/api/settings/ingestion/integrations', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify(payload)
    });

    const data = await res.json();
    if (res.ok && data.success) {
      showToast(`✓ "${name}" entegrasyonu başarıyla eklendi`, 'success');

      closeModal('modalAddIntegration');
      await loadIngestionSettings();
      if (type === 'logstash' && data.integration) openTokenModal(data.integration.id);
    } else {
      showToast(data.error || 'Entegrasyon eklenemedi', 'error');
    }
  } catch (err) {
    showToast('Hata: ' + err.message, 'error');
  }
}

// --- Logstash listener access token (admin only, every view is written to the audit log) ---

async function requestListenerToken(id, body) {
  const res = await fetch(`/api/settings/ingestion/integrations/${encodeURIComponent(id)}/token`, {
    method: body ? 'POST' : 'GET',
    headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${state.token}` },
    body: body ? JSON.stringify(body) : undefined
  });
  const data = await res.json();
  if (!res.ok || !data.success) throw new Error(data.error || 'Token alınamadı');
  return data;
}

function showListenerToken(d) {
  document.getElementById('tokenIntegrationId').value = d.id;
  document.getElementById('tokenIntegrationName').textContent = `${d.name || d.id} (port ${d.listener_port})`;
  const input = document.getElementById('tokenValue');
  input.type = 'password';
  input.value = d.token;
  input.placeholder = d.token ? '' : 'Token tanımlı değil';
  document.getElementById('btnTokenReveal').textContent = '👁 Göster';
  document.getElementById('btnTokenReveal').disabled = !d.token;
  document.getElementById('btnTokenCopy').disabled = !d.token;
  document.getElementById('btnTokenRotate').textContent = d.token ? '🔄 Token\'ı Yenile' : '🔑 Token Oluştur';
  document.getElementById('tokenRevokeRow').style.display = d.token ? 'flex' : 'none';
  document.getElementById('tokenRevokePrevious').checked = false;
  document.getElementById('tokenCustomValue').value = '';
  const info = [];
  if (!d.token) info.push('⚠️ Bu dinleyici kimlik kontrolü yapmıyor. Token oluşturduğunuz anda token göndermeyen Logstash\'ler reddedilir (HTTP 401).');
  if (d.created) info.push(`Oluşturulma: ${d.created}`);
  if (d.previous_valid_until) info.push(`Önceki token ${d.previous_valid_until} saatine kadar geçerli; bu süre içinde Logstash'leri yeni token'a geçirin.`);
  if (!d.tls_enabled) info.push('⚠️ TLS kapalı: token ağda açık metin olarak gider. TLS\'yi açmanız önerilir.');
  document.getElementById('tokenInfo').textContent = info.join('\n');
  const scheme = d.tls_enabled ? 'https' : 'http';
  document.getElementById('tokenLogstashExample').textContent =
    `url => "${scheme}://${location.hostname}:${d.listener_port}${d.endpoint_path || '/api/ingest/logstash'}"\n` +
    '# değeri keystore\'a koyun: bin/logstash-keystore add SIGNAP_TOKEN\n' +
    'headers => { "Authorization" => "Bearer ${SIGNAP_TOKEN}" }\n' +
    '# 401 de yeniden denensin: token değişirken olay kaybolmasın\n' +
    'retryable_codes => [401, 429, 500, 502, 503, 504]';
}

async function openTokenModal(integrationId) {
  try {
    showListenerToken(await requestListenerToken(integrationId));
    openModal('modalListenerToken');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function closeTokenModal() {
  document.getElementById('tokenValue').value = '';
  closeModal('modalListenerToken');
}

function toggleTokenVisibility() {
  const input = document.getElementById('tokenValue');
  const show = input.type === 'password';
  input.type = show ? 'text' : 'password';
  document.getElementById('btnTokenReveal').textContent = show ? '🙈 Gizle' : '👁 Göster';
}

async function copyListenerToken() {
  const input = document.getElementById('tokenValue');
  let ok = false;
  try {
    await navigator.clipboard.writeText(input.value);
    ok = true;
  } catch (e) {   // navigator.clipboard only exists on HTTPS pages
    const type = input.type;
    input.type = 'text';
    input.select();
    ok = document.execCommand('copy');
    input.type = type;
  }
  showToast(ok ? 'Token panoya kopyalandı' : 'Kopyalanamadı: "Göster" ile açıp elle kopyalayın', ok ? 'success' : 'error');
}

async function rotateListenerToken() {
  const id = document.getElementById('tokenIntegrationId').value;
  const hadToken = Boolean(document.getElementById('tokenValue').value);
  const revoke = document.getElementById('tokenRevokePrevious').checked;
  const msg = !hadToken
    ? 'Token oluşturulsun mu? Token göndermeyen Logstash\'ler hemen reddedilmeye başlar.'
    : revoke
      ? 'Token yenilensin ve eski token HEMEN geçersiz olsun mu? Logstash\'ler yeni token\'ı alana kadar reddedilir.'
      : 'Token yenilensin mi? Eski token 24 saat daha geçerli kalır.';
  if (!confirm(msg)) return;
  try {
    showListenerToken(await requestListenerToken(id, {
      token: document.getElementById('tokenCustomValue').value.trim(),
      revoke_previous: revoke
    }));
    showToast('✓ Token kaydedildi', 'success');
    loadIngestionSettings();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function openEditIntegrationModal(integrationId) {
  const isAdmin = state.user && state.user.roles && state.user.roles.includes('admin');
  if (!isAdmin) {
    showToast('Entegrasyon düzenlemek için admin yetkisi gereklidir', 'warning');
    return;
  }

  const item = (state.integrations || []).find(i => i.id === integrationId);
  if (!item) {
    showToast('Entegrasyon bulunamadı: ' + integrationId, 'error');
    return;
  }

  document.getElementById('editIngestId').value = item.id;
  document.getElementById('editIngestType').value = item.type;
  document.getElementById('editIngestName').value = item.name || '';
  document.getElementById('editIngestEnabled').checked = !!item.enabled;

  const isKafka = item.type === 'kafka';
  const badgeEl = document.getElementById('editIngestTypeBadge');
  if (badgeEl) {
    badgeEl.innerHTML = isKafka
      ? '<span class="badge" style="background: rgba(245, 158, 11, 0.15); color: #f59e0b; font-weight:700; font-size: 12px; padding: 3px 8px;">⚡ Apache Kafka</span>'
      : '<span class="badge" style="background: rgba(59, 130, 246, 0.15); color: #3b82f6; font-weight:700; font-size: 12px; padding: 3px 8px;">📥 Logstash</span>';
  }

  const kFields = document.getElementById('editKafkaFields');
  const lsFields = document.getElementById('editLogstashFields');

  if (isKafka) {
    if (kFields) kFields.style.display = 'block';
    if (lsFields) lsFields.style.display = 'none';

    document.getElementById('editKafkaHost').value = item.broker_host || '127.0.0.1';
    document.getElementById('editKafkaPort').value = item.broker_port || 9093;
    document.getElementById('editKafkaTopic').value = item.topic || 'audit-events';
    document.getElementById('editKafkaGroupId').value = item.group_id || 'signap-integrity-sealer';
    document.getElementById('editKafkaSecurity').value = item.security_protocol || 'SSL';
    document.getElementById('editKafkaTimestampType').value = item.timestamp_type || 'LogAppendTime';
  } else {
    if (kFields) kFields.style.display = 'none';
    if (lsFields) lsFields.style.display = 'block';

    document.getElementById('editLogstashHost').value = item.listener_host || '0.0.0.0';
    document.getElementById('editLogstashPort').value = item.listener_port || 5044;
    document.getElementById('editLogstashProtocol').value = item.protocol || 'HTTP_JSON';
    document.getElementById('editLogstashEndpoint').value = item.endpoint_path || '/api/ingest/logstash';
    document.getElementById('editLogstashTls').checked = Boolean(item.tls_enabled);
  }

  openModal('modalEditIntegration');
}

async function handleEditIntegration(e) {
  if (e) e.preventDefault();
  const isAdmin = state.user && state.user.roles && state.user.roles.includes('admin');
  if (!isAdmin) {
    showToast('Bu işlemi yalnızca sistem yöneticisi (admin) yapabilir', 'warning');
    return;
  }

  const id = document.getElementById('editIngestId').value;
  const type = document.getElementById('editIngestType').value;
  const name = document.getElementById('editIngestName').value.trim();
  const enabled = document.getElementById('editIngestEnabled').checked;

  if (!name) {
    showToast('Lütfen entegrasyon adı giriniz', 'error');
    return;
  }

  const payload = {
    name,
    enabled
  };

  if (type === 'kafka') {
    payload.broker_host = document.getElementById('editKafkaHost').value.trim();
    payload.broker_port = parseInt(document.getElementById('editKafkaPort').value, 10) || 9093;
    payload.topic = document.getElementById('editKafkaTopic').value.trim();
    payload.group_id = document.getElementById('editKafkaGroupId').value.trim();
    payload.security_protocol = document.getElementById('editKafkaSecurity').value;
    payload.timestamp_type = document.getElementById('editKafkaTimestampType').value;
  } else {
    payload.listener_host = document.getElementById('editLogstashHost').value.trim();
    payload.listener_port = parseInt(document.getElementById('editLogstashPort').value, 10) || 5044;
    payload.protocol = document.getElementById('editLogstashProtocol').value;
    payload.endpoint_path = document.getElementById('editLogstashEndpoint').value.trim();
    payload.tls_enabled = document.getElementById('editLogstashTls').checked;
  }

  try {
    const res = await fetch(`/api/settings/ingestion/integrations/${encodeURIComponent(id)}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify(payload)
    });

    const data = await res.json();
    if (res.ok && data.success) {
      showToast(`✓ "${name}" ayarları başarıyla güncellendi`, 'success');
      closeModal('modalEditIntegration');
      loadIngestionSettings();
    } else {
      showToast(data.error || 'Ayarlar güncellenemedi', 'error');
    }
  } catch (err) {
    showToast('Hata: ' + err.message, 'error');
  }
}

function openDeleteIntegrationModal(integrationId) {
  const isAdmin = state.user && state.user.roles && state.user.roles.includes('admin');
  if (!isAdmin) {
    showToast('Entegrasyon silmek için admin yetkisi gereklidir', 'warning');
    return;
  }

  const item = (state.integrations || []).find(i => i.id === integrationId);
  if (!item) return;

  document.getElementById('deleteTargetIntegrationId').value = item.id;
  document.getElementById('deleteTargetIntegrationName').textContent = item.name || item.id;
  openModal('modalDeleteIntegration');
}

async function handleConfirmDeleteIntegration() {
  const id = document.getElementById('deleteTargetIntegrationId').value;
  if (!id) return;

  try {
    const res = await fetch(`/api/settings/ingestion/integrations/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: { 'Authorization': `Bearer ${state.token}` }
    });

    const data = await res.json();
    if (res.ok && data.success) {
      showToast('Entegrasyon başarıyla silindi', 'info');
      closeModal('modalDeleteIntegration');
      loadIngestionSettings();
    } else {
      showToast(data.error || 'Silme işlemi başarısız', 'error');
    }
  } catch (err) {
    showToast('Hata: ' + err.message, 'error');
  }
}

async function toggleIntegrationState(integrationId, enabled) {
  const isAdmin = state.user && state.user.roles && state.user.roles.includes('admin');
  if (!isAdmin) {
    showToast('Entegrasyon durumunu yalnızca admin değiştirebilir', 'warning');
    loadIngestionSettings();
    return;
  }

  try {
    const res = await fetch(`/api/settings/ingestion/integrations/${encodeURIComponent(integrationId)}/toggle`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify({ enabled })
    });

    const data = await res.json();
    if (res.ok && data.success) {
      showToast(`Entegrasyon durumu: ${enabled ? '🟢 Aktif Edildi' : '⚪ Pasif Yapıldı'}`, 'success');
      loadIngestionSettings();
    } else {
      showToast(data.error || 'Durum değiştirilemedi', 'error');
      loadIngestionSettings();
    }
  } catch (err) {
    showToast('Hata: ' + err.message, 'error');
    loadIngestionSettings();
  }
}

async function testSingleIntegration(integrationId) {
  const item = (state.integrations || []).find(i => i.id === integrationId);
  const name = item ? item.name : integrationId;

  showToast(`⏳ "${name}" bağlantısı sınanıyor...`, 'info');

  try {
    const res = await fetch(`/api/settings/ingestion/integrations/${encodeURIComponent(integrationId)}/test`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      }
    });

    const data = await res.json();
    if (res.ok && data.success) {
      const lat = data.latency_ms ? ` (${data.latency_ms} ms)` : '';
      showToast(`✓ "${name}" testi başarılı${lat}: ${data.message || 'Erişildi / Dinleniyor'}`, 'success');
      loadIngestionSettings();
    } else {
      showToast(`⚠️ "${name}" testi: ${data.error || data.message || 'Bağlantı kurulamadı'}`, 'warning');
      loadIngestionSettings();
    }
  } catch (err) {
    showToast('Hata: ' + err.message, 'error');
  }
}

// =============================================================================
// Audit Logs
// =============================================================================

async function loadAuditLogs() {
  try {
    const res = await fetch('/api/audit/logs', {
      headers: { 'Authorization': `Bearer ${state.token}` }
    });
    if (!res.ok) return;

    const entries = await res.json();
    const tbody = document.getElementById('auditTableBody');
    tbody.innerHTML = '';

    if (entries.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" style="text-align: center; color: var(--text-muted);">Henüz denetim kaydı bulunmuyor</td></tr>';
      return;
    }

    entries.slice().reverse().forEach(entry => {
      const tr = document.createElement('tr');

      let typeBadge = '';
      if (entry.event_type === 'VERIFICATION_COMPLETED') {
        typeBadge = '<span class="badge badge-success">Tamamlandı</span>';
      } else if (entry.event_type === 'VERIFICATION_CANCELLED') {
        typeBadge = '<span class="badge badge-warning">İptal Edildi</span>';
      } else if (entry.event_type === 'AUTHORIZED_ALTERATION_RECORDED') {
        typeBadge = '<span class="badge badge-info">Yetkili Değişiklik</span>';
      } else if (entry.event_type === 'LISTENER_TOKEN_VIEWED') {
        typeBadge = '<span class="badge badge-neutral">Token Görüntülendi</span>';
      } else if (entry.event_type === 'LISTENER_TOKEN_ROTATED') {
        typeBadge = '<span class="badge badge-warning">Token Yenilendi</span>';
      } else {
        typeBadge = `<span class="badge badge-neutral">${entry.event_type}</span>`;
      }

      const scopeText = entry.source ?
        `${entry.source} (p${entry.partition || 0})` :
        (entry.group_id ? `Grup: ${entry.group_id}` : escapeHtml(entry.integration_name || '-'));

      const artifactsText = (entry.downloaded_artifacts || []).join(', ') || '-';

      tr.innerHTML = `
        <td style="font-size: 11.5px;" class="mono">${trTime(entry.timestamp)}</td>
        <td>${typeBadge}</td>
        <td><strong>${entry.username}</strong></td>
        <td>${scopeText}</td>
        <td><strong>${entry.result_status || '-'}</strong></td>
        <td style="font-size: 11.5px;">${artifactsText}</td>
      `;
      tbody.appendChild(tr);
    });
  } catch (err) {
    console.error('Load audit logs error:', err);
  }
}

// =============================================================================
// Password Change
// =============================================================================

async function handleChangePassword(e) {
  e.preventDefault();
  const oldPassword = document.getElementById('oldPassword').value;
  const newPassword = document.getElementById('newPassword').value;
  const confirmPassword = document.getElementById('confirmPassword').value;
  const alertEl = document.getElementById('changePwAlert');
  alertEl.style.display = 'none';

  if (newPassword !== confirmPassword) {
    alertEl.textContent = 'Yeni parolalar uyuşmuyor.';
    alertEl.style.display = 'block';
    return;
  }

  if (newPassword.length < 4) {
    alertEl.textContent = 'Yeni parola çok kısa.';
    alertEl.style.display = 'block';
    return;
  }

  try {
    const res = await fetch('/api/auth/change-password', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify({ old_password: oldPassword, new_password: newPassword })
    });
    const data = await res.json();

    if (!res.ok || !data.success) {
      alertEl.textContent = data.error || 'Parola değiştirilemedi.';
      alertEl.style.display = 'block';
      return;
    }

    closeModal('modalChangePassword');
    document.getElementById('changePasswordForm').reset();
    showToast('Parolanız başarıyla güncellendi!', 'success');
  } catch (err) {
    alertEl.textContent = 'Hata: ' + err.message;
    alertEl.style.display = 'block';
  }
}

// =============================================================================
// Helper Functions: Modals, Toasts, ISO UTC
// =============================================================================

function openModal(modalId) {
  const modal = document.getElementById(modalId);
  if (modal) modal.classList.add('show');
}

function closeModal(modalId) {
  const modal = document.getElementById(modalId);
  if (modal) modal.classList.remove('show');
}

function showToast(message, type = 'info') {
  const container = document.getElementById('toastContainer');
  if (!container) return;

  const toast = document.createElement('div');
  toast.className = `toast toast-${type}`;

  const icon = type === 'success' ? '✓' : (type === 'error' ? '✕' : 'ℹ');
  toast.innerHTML = `<span>${icon}</span><span>${message}</span>`;

  container.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateY(10px)';
    toast.style.transition = 'all 0.3s ease';
    setTimeout(() => toast.remove(), 300);
  }, 4000);
}

// The UI shows and reads Türkiye time (UTC+3 all year); the API and the sealed records stay UTC.
// A fixed offset is used on purpose, so the browser's own time zone cannot shift a range.
const TR_OFFSET_MS = 3 * 60 * 60 * 1000;

function toIsoUtc(trInputVal) {
  const m = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})(:\d{2})?/.exec(trInputVal || '');
  if (!m) return null;
  const d = new Date(`${m[1]}T${m[2]}${m[3] || ':00'}+03:00`);
  return isNaN(d.getTime()) ? null : d.toISOString().slice(0, 19) + 'Z';
}

function toTrInput(date) {
  return new Date(date.getTime() + TR_OFFSET_MS).toISOString().slice(0, 16);
}

// Date fields: the browser's own picker follows the browser language (month first on English systems), so the field and
// the calendar are drawn here. The hidden input keeps "2026-12-30T14:20"; the user always sees "30.12.2026 14:20".
const TR_AYLAR = ['Ocak', 'Şubat', 'Mart', 'Nisan', 'Mayıs', 'Haziran', 'Temmuz', 'Ağustos', 'Eylül', 'Ekim', 'Kasım', 'Aralık'];
const TR_GUNLER = ['Pt', 'Sa', 'Ça', 'Pe', 'Cu', 'Ct', 'Pz'];
const ikiHane = (n) => String(n).padStart(2, '0');

function isoToTrText(iso) {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(iso || '');
  return m ? `${m[3]}.${m[2]}.${m[1]} ${m[4]}:${m[5]}` : '';
}

// "30.12.2026 14:20", "30/12/2026 14.20", "3.1.2026" -> "2026-12-30T14:20"; null if it is not a real date
function trTextToIso(text) {
  const m = /^\s*(\d{1,2})[./-](\d{1,2})[./-](\d{4})(?:[\sT]+(\d{1,2})[:.](\d{2}))?\s*$/.exec(text || '');
  if (!m) return null;
  const [gun, ay, yil, saat, dakika] = [m[1], m[2], m[3], m[4] || 0, m[5] || 0].map(Number);
  const d = new Date(Date.UTC(yil, ay - 1, gun, saat, dakika));
  if (d.getUTCMonth() !== ay - 1 || d.getUTCDate() !== gun || saat > 23 || dakika > 59) return null;
  return d.toISOString().slice(0, 16);
}

function initTrDateTimeInputs() {
  document.querySelectorAll('input[data-tr-datetime]').forEach((gizli) => {
    const kutu = document.createElement('div');
    kutu.className = 'tr-datetime';
    const metin = document.createElement('input');
    metin.type = 'text';
    metin.id = `${gizli.id}Text`;
    metin.className = 'form-input';
    metin.placeholder = 'gg.aa.yyyy ss:dd';
    metin.autocomplete = 'off';
    metin.inputMode = 'numeric';
    const dugme = document.createElement('button');
    dugme.type = 'button';
    dugme.className = 'tr-datetime-btn';
    dugme.textContent = '📅';
    dugme.setAttribute('aria-label', 'Takvimi aç');
    dugme.setAttribute('aria-expanded', 'false');
    const takvim = document.createElement('div');
    takvim.className = 'tr-datetime-pop';
    takvim.hidden = true;
    const etiket = document.querySelector(`label[for="${gizli.id}"]`);
    if (etiket) etiket.htmlFor = metin.id;
    gizli.after(kutu);
    kutu.append(metin, dugme, takvim);

    // Existing code reads and writes gizli.value; writes must show up in the visible field
    const asil = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
    Object.defineProperty(gizli, 'value', {
      get() { return asil.get.call(this); },
      set(v) { asil.set.call(this, v); metin.value = isoToTrText(v); }
    });

    let yil, ay;
    const kapat = () => { takvim.hidden = true; dugme.setAttribute('aria-expanded', 'false'); };
    const oku = () => {
      if (!metin.value.trim()) { gizli.value = ''; return true; }
      const iso = trTextToIso(metin.value);
      if (iso) { gizli.value = iso; return true; }
      showToast(`Geçersiz tarih: "${metin.value}". Örnek: 30.12.2026 14:20`, 'error');
      metin.value = isoToTrText(gizli.value);
      return false;
    };
    const el = (ad, sinif, yazi) => { const e = document.createElement(ad); if (sinif) e.className = sinif; if (yazi !== undefined) e.textContent = yazi; return e; };

    const ciz = () => {
      const deger = gizli.value || toTrInput(new Date());
      const bugun = toTrInput(new Date()).slice(0, 10);
      const ust = el('div', 'tr-datetime-head');
      const git = (fark, yazi, ad) => {
        const b = el('button', 'tr-datetime-nav', yazi);
        b.type = 'button';
        b.setAttribute('aria-label', ad);
        b.onclick = () => { const d = new Date(Date.UTC(yil, ay + fark, 1)); yil = d.getUTCFullYear(); ay = d.getUTCMonth(); ciz(); };
        return b;
      };
      ust.append(git(-1, '‹', 'Önceki ay'), el('strong', '', `${TR_AYLAR[ay]} ${yil}`), git(1, '›', 'Sonraki ay'));
      const izgara = el('div', 'tr-datetime-grid');
      TR_GUNLER.forEach((g) => izgara.append(el('span', 'tr-datetime-dow', g)));
      const bosluk = (new Date(Date.UTC(yil, ay, 1)).getUTCDay() + 6) % 7;     // the week starts on Monday
      for (let i = 0; i < bosluk; i++) izgara.append(el('span'));
      const son = new Date(Date.UTC(yil, ay + 1, 0)).getUTCDate();
      for (let g = 1; g <= son; g++) {
        const gunIso = `${yil}-${ikiHane(ay + 1)}-${ikiHane(g)}`;
        const b = el('button', 'tr-datetime-day', g);
        b.type = 'button';
        if (gunIso === bugun) b.classList.add('today');
        if (gunIso === deger.slice(0, 10) && gizli.value) { b.classList.add('selected'); b.setAttribute('aria-pressed', 'true'); }
        b.onclick = () => { gizli.value = `${gunIso}T${(gizli.value || deger).slice(11, 16)}`; ciz(); };
        izgara.append(b);
      }
      const alt = el('div', 'tr-datetime-time');
      const secim = (ust2, simdi, ad, yaz) => {
        const s = el('select', 'form-select');
        s.setAttribute('aria-label', ad);
        for (let i = 0; i < ust2; i++) s.append(new Option(ikiHane(i), ikiHane(i), false, ikiHane(i) === simdi));
        s.onchange = () => { gizli.value = yaz(s.value, gizli.value || deger); };
        return s;
      };
      const tamam = el('button', 'btn btn-primary', 'Tamam');
      tamam.type = 'button';
      tamam.onclick = () => { kapat(); dugme.focus(); };
      alt.append(secim(24, deger.slice(11, 13), 'Saat', (v, o) => `${o.slice(0, 11)}${v}:${o.slice(14, 16)}`), el('span', '', ':'),
        secim(60, deger.slice(14, 16), 'Dakika', (v, o) => `${o.slice(0, 14)}${v}`), tamam);
      takvim.replaceChildren(ust, izgara, alt);
    };

    dugme.onclick = () => {
      if (!takvim.hidden) { kapat(); return; }
      oku();
      const d = gizli.value || toTrInput(new Date());
      yil = Number(d.slice(0, 4));
      ay = Number(d.slice(5, 7)) - 1;
      ciz();
      takvim.hidden = false;
      dugme.setAttribute('aria-expanded', 'true');
    };
    metin.addEventListener('change', oku);
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !takvim.hidden) { kapat(); dugme.focus(); } });
    // composedPath: the clicked day button is already replaced when this runs
    document.addEventListener('mousedown', (e) => { if (!takvim.hidden && !e.composedPath().includes(kutu)) kapat(); });
  });
}

// "2026-12-24T10:00:00Z" / "2026-12-24 10:00:00 UTC" -> "24.12.2026 13:00:00"; anything else is returned as is
function trTime(value) {
  const m = /^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(\.\d+)?(?:Z|\+00:00| UTC)$/.exec(String(value ?? ''));
  if (!m) return value;
  const t = new Date(`${m[1]}T${m[2]}Z`);
  if (isNaN(t.getTime())) return value;
  const iso = new Date(t.getTime() + TR_OFFSET_MS).toISOString();
  return `${iso.slice(8, 10)}.${iso.slice(5, 7)}.${iso.slice(0, 4)} ${iso.slice(11, 19)}${(m[3] || '').slice(0, 4)}`;
}

function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

// =============================================================================
// Proxy Settings Handlers
// =============================================================================

async function loadProxySettings() {
  try {
    const res = await fetch('/api/settings/proxy', {
      headers: { 'Authorization': `Bearer ${state.token}` }
    });
    if (!res.ok) return;
    const data = await res.json();
    const config = data.config || {};

    const chk = document.getElementById('chkProxyEnabled');
    if (chk) chk.checked = Boolean(config.enabled);

    const selProto = document.getElementById('selProxyProtocol');
    if (selProto && config.protocol) selProto.value = config.protocol;

    const host = document.getElementById('txtProxyHost');
    if (host && config.host !== undefined) host.value = config.host;

    const port = document.getElementById('txtProxyPort');
    if (port && config.port !== undefined) port.value = config.port;

    const user = document.getElementById('txtProxyUsername');
    if (user && config.username !== undefined) user.value = config.username;

    const pass = document.getElementById('txtProxyPassword');
    if (pass && config.password !== undefined) pass.value = config.password;

    updateProxyStatusBadge(config.enabled);
  } catch (err) {
    console.error('Failed to load proxy settings:', err);
  }
}

function updateProxyStatusBadge(enabled) {
  const badge = document.getElementById('proxyStatusBadge');
  if (!badge) return;
  if (enabled) {
    badge.className = 'badge badge-success';
    badge.textContent = '🟢 Aktif (Yönlendiriliyor)';
  } else {
    badge.className = 'badge badge-neutral';
    badge.textContent = '⚪ Devre Dışı';
  }
}

async function handleSaveProxySettings(e) {
  if (e) e.preventDefault();
  const alertEl = document.getElementById('proxyAlertBox');
  if (alertEl) alertEl.style.display = 'none';

  const chk = document.getElementById('chkProxyEnabled');
  const selProto = document.getElementById('selProxyProtocol');
  const host = document.getElementById('txtProxyHost');
  const port = document.getElementById('txtProxyPort');
  const user = document.getElementById('txtProxyUsername');
  const pass = document.getElementById('txtProxyPassword');

  const payload = {
    enabled: chk ? chk.checked : false,
    protocol: selProto ? selProto.value : 'http',
    host: host ? host.value.trim() : '',
    port: port ? parseInt(port.value, 10) || 8080 : 8080,
    username: user ? user.value.trim() : '',
    password: pass ? pass.value : ''
  };

  try {
    const res = await fetch('/api/settings/proxy', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (!res.ok || !data.success) {
      if (alertEl) {
        alertEl.textContent = 'Hata: ' + (data.error || 'Proxy ayarları kaydedilemedi');
        alertEl.style.display = 'block';
      }
      showToast('Proxy ayarları kaydedilemedi', 'error');
      return;
    }

    updateProxyStatusBadge(payload.enabled);
    showToast('Proxy ayarları başarıyla kaydedildi!', 'success');
  } catch (err) {
    if (alertEl) {
      alertEl.textContent = 'Hata: ' + err.message;
      alertEl.style.display = 'block';
    }
    showToast('Proxy ayarları kaydedilirken hata oluştu', 'error');
  }
}

async function handleTestProxy() {
  const alertEl = document.getElementById('proxyAlertBox');
  if (alertEl) alertEl.style.display = 'none';

  const btn = document.getElementById('btnTestProxy');
  const originalText = btn ? btn.innerHTML : '';
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = '⏳ Test Ediliyor...';
  }

  const selProto = document.getElementById('selProxyProtocol');
  const host = document.getElementById('txtProxyHost');
  const port = document.getElementById('txtProxyPort');
  const user = document.getElementById('txtProxyUsername');
  const pass = document.getElementById('txtProxyPassword');

  const payload = {
    protocol: selProto ? selProto.value : 'http',
    host: host ? host.value.trim() : '',
    port: port ? parseInt(port.value, 10) || 8080 : 8080,
    username: user ? user.value.trim() : '',
    password: pass ? pass.value : ''
  };

  try {
    const res = await fetch('/api/settings/proxy/test', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (data.success) {
      showToast('Proxy bağlantı testi başarılı! ' + (data.message || ''), 'success');
    } else {
      if (alertEl) {
        alertEl.textContent = 'Bağlantı Başarısız: ' + (data.error || 'Proxy erişilemedi');
        alertEl.style.display = 'block';
      }
      showToast('Proxy testi başarısız: ' + (data.error || 'Bilinmeyen hata'), 'error');
    }
  } catch (err) {
    if (alertEl) {
      alertEl.textContent = 'Hata: ' + err.message;
      alertEl.style.display = 'block';
    }
    showToast('Proxy testi gerçekleştirilemedi', 'error');
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = originalText;
    }
  }
}

// =============================================================================
// Kamu SM Qualified Timestamp Service Handlers
// =============================================================================

function renderEpochStamping(st, enabled) {
  const box = document.getElementById('kamuSmStampingInfo');
  if (!box) return;
  if (!enabled) {
    box.innerHTML = 'Dönem (epoch) mühürleri <strong>zaman damgası almıyor</strong>. Etkinleştirildiğinde, etkinleştirme anından sonra kapanan her saatlik dönem otomatik olarak damgalanır.';
    return;
  }
  const parts = [`<strong>Dönem damgalama:</strong> etkin${st.enabled_at ? ' (' + escapeHtml(trTime(st.enabled_at)) + ' itibarıyla)' : ''}`];
  if (st.last_stamped) parts.push(`Son damgalanan: ${escapeHtml(st.last_stamped)} · ${escapeHtml(trTime(st.last_stamped_at) || '')}`);
  else parts.push('Henüz damgalanan dönem yok (ilk dönem saat sonunda kapanır).');
  if (st.last_error) parts.push(`<span style="color: var(--danger, #ef4444);">Son hata: ${escapeHtml(st.last_error)} — sonraki denemede tekrar denenecek</span>`);
  box.innerHTML = parts.join('<br>');
}

async function loadKamuSmSettings() {
  try {
    const res = await fetch('/api/settings/kamusm', {
      headers: { 'Authorization': `Bearer ${state.token}` }
    });
    if (!res.ok) return;
    const data = await res.json();
    const config = data.config || {};

    const chk = document.getElementById('chkKamuSmEnabled');
    if (chk) chk.checked = Boolean(config.enabled);

    const url = document.getElementById('txtKamuSmUrl');
    if (url && config.url !== undefined) url.value = config.url;

    const port = document.getElementById('txtKamuSmPort');
    if (port && config.port !== undefined) port.value = config.port;

    const custNo = document.getElementById('txtKamuSmCustomerNo');
    if (custNo && config.customer_no !== undefined) custNo.value = config.customer_no;

    const custPass = document.getElementById('txtKamuSmCustomerPass');
    if (custPass && config.password !== undefined) custPass.value = config.password;

    const hashAlgo = document.getElementById('selKamuSmHashAlgo');
    if (hashAlgo && config.digest_alg) hashAlgo.value = config.digest_alg;

    const jarPath = document.getElementById('txtKamuSmLibJar');
    if (jarPath && config.jar_path) jarPath.value = config.jar_path;

    updateKamuSmStatusBadge(config.enabled);
    renderEpochStamping(data.epoch_stamping || {}, config.enabled);
    updateKamuSmTelemetry(data);
    updateKamuSmHeaderBadge(config.enabled, data.remaining_credit);
  } catch (err) {
    console.error('Failed to load Kamu SM settings:', err);
  }
}

function updateKamuSmStatusBadge(enabled) {
  const badge = document.getElementById('kamuSmStatusBadge');
  if (!badge) return;
  if (enabled) {
    badge.className = 'badge badge-success';
    badge.textContent = '🟢 Aktif (Zaman Damgası Mühürlüyor)';
  } else {
    badge.className = 'badge badge-neutral';
    badge.textContent = '⚪ Devre Dışı';
  }
}

function updateKamuSmTelemetry(data) {
  const creditEl = document.getElementById('kamuSmTelemetryCredit');
  const lastCheckEl = document.getElementById('kamuSmTelemetryLastCheck');

  if (creditEl) {
    const credit = data.remaining_credit;
    if (credit !== null && credit !== undefined && credit !== -1) {
      creditEl.textContent = Number(credit).toLocaleString('tr-TR');
    } else {
      creditEl.textContent = '-';
    }
  }

  if (lastCheckEl) {
    if (data.last_checked) {
      lastCheckEl.textContent = data.last_checked;
    } else {
      lastCheckEl.textContent = 'Henüz sorgulanmadı';
    }
  }
}

function updateKamuSmHeaderBadge(enabled, credit) {
  const badgeWrapper = document.getElementById('kamuSmHeaderBadgeWrapper');
  const creditVal = document.getElementById('kamuSmHeaderCreditCount') || document.getElementById('kamuSmCreditVal');
  if (!badgeWrapper) return;

  if (enabled) {
    badgeWrapper.style.display = 'inline-flex';
    if (creditVal) {
      const activeCredit = (credit !== null && credit !== undefined && credit !== -1)
        ? credit
        : (state.kamusm_credit !== null && state.kamusm_credit !== undefined && state.kamusm_credit !== -1 ? state.kamusm_credit : null);
      if (activeCredit !== null) {
        creditVal.textContent = Number(activeCredit).toLocaleString('tr-TR');
      } else {
        creditVal.textContent = '...';
      }
    }
  } else {
    badgeWrapper.style.display = 'none';
  }
}

async function refreshKamuSmCredit() {
  const btn = document.getElementById('btnRefreshKamuSmCredit');
  const refreshIcon = document.getElementById('kamuSmRefreshIcon') || (btn ? btn.querySelector('svg') : null);
  if (btn) btn.classList.add('spinning');
  if (refreshIcon) refreshIcon.classList.add('spinning');

  try {
    const res = await fetch('/api/kamusm/refresh-credit', {
      method: 'POST',
      headers: { 'Authorization': `Bearer ${state.token}` }
    });
    if (!res.ok) {
      showToast('Kontör sorgulanamadı', 'error');
      return;
    }
    const data = await res.json();
    state.kamusm_credit = data.remaining_credit;
    state.kamusm_enabled = Boolean(data.enabled);
    updateKamuSmHeaderBadge(data.enabled, data.remaining_credit);
    updateKamuSmTelemetry(data);
    const formatted = (data.remaining_credit !== null && data.remaining_credit !== undefined)
      ? Number(data.remaining_credit).toLocaleString('tr-TR')
      : 'Sorgulandı';
    showToast(`Kamu SM Kalan Kontör: ${formatted}`, 'success');
  } catch (err) {
    console.error('Refresh credit error:', err);
    showToast('Kontör güncellenirken hata oluştu: ' + err.message, 'error');
  } finally {
    setTimeout(() => {
      if (btn) btn.classList.remove('spinning');
      if (refreshIcon) refreshIcon.classList.remove('spinning');
    }, 600);
  }
}

async function handleSaveKamuSmSettings(e) {
  if (e) e.preventDefault();
  const alertEl = document.getElementById('kamuSmAlertBox');
  if (alertEl) alertEl.style.display = 'none';

  const chk = document.getElementById('chkKamuSmEnabled');
  const url = document.getElementById('txtKamuSmUrl');
  const port = document.getElementById('txtKamuSmPort');
  const custNo = document.getElementById('txtKamuSmCustomerNo');
  const custPass = document.getElementById('txtKamuSmCustomerPass');
  const hashAlgo = document.getElementById('selKamuSmHashAlgo');
  const jarPath = document.getElementById('txtKamuSmLibJar');

  const payload = {
    enabled: chk ? chk.checked : false,
    url: url ? url.value.trim() : 'http://zd.kamusm.gov.tr',
    port: port ? parseInt(port.value, 10) || 80 : 80,
    customer_no: custNo ? custNo.value.trim() : '',
    password: custPass ? custPass.value : '',
    digest_alg: hashAlgo ? hashAlgo.value : 'sha-256',
    jar_path: jarPath ? jarPath.value.trim() : '/root/kamusm/lib/tss-client-console-2.0.2.jar'
  };

  try {
    const res = await fetch('/api/settings/kamusm', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (!res.ok || !data.success) {
      if (alertEl) {
        alertEl.textContent = 'Hata: ' + (data.error || 'Kamu SM ayarları kaydedilemedi');
        alertEl.style.display = 'block';
      }
      showToast('Kamu SM ayarları kaydedilemedi', 'error');
      return;
    }

    state.kamusm_enabled = payload.enabled;
    state.kamusm_credit = data.remaining_credit !== undefined ? data.remaining_credit : null;
    updateKamuSmStatusBadge(payload.enabled);
    updateKamuSmHeaderBadge(payload.enabled, state.kamusm_credit);
    updateKamuSmTelemetry(data);
    showToast('Kamu SM ayarları başarıyla kaydedildi!', 'success');
  } catch (err) {
    if (alertEl) {
      alertEl.textContent = 'Hata: ' + err.message;
      alertEl.style.display = 'block';
    }
    showToast('Kamu SM ayarları kaydedilirken hata oluştu', 'error');
  }
}

async function handleTestKamuSm() {
  const alertEl = document.getElementById('kamuSmAlertBox');
  if (alertEl) alertEl.style.display = 'none';

  const btn = document.getElementById('btnTestKamuSm');
  const originalText = btn ? btn.innerHTML : '';
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = '⏳ Kontör ve Bağlantı Sorgulanıyor...';
  }

  const url = document.getElementById('txtKamuSmUrl');
  const port = document.getElementById('txtKamuSmPort');
  const custNo = document.getElementById('txtKamuSmCustomerNo');
  const custPass = document.getElementById('txtKamuSmCustomerPass');
  const hashAlgo = document.getElementById('selKamuSmHashAlgo');
  const jarPath = document.getElementById('txtKamuSmLibJar');

  const payload = {
    url: url ? url.value.trim() : 'http://zd.kamusm.gov.tr',
    port: port ? parseInt(port.value, 10) || 80 : 80,
    customer_no: custNo ? custNo.value.trim() : '',
    password: custPass ? custPass.value : '',
    digest_alg: hashAlgo ? hashAlgo.value : 'sha-256',
    jar_path: jarPath ? jarPath.value.trim() : '/root/kamusm/lib/tss-client-console-2.0.2.jar'
  };

  try {
    const res = await fetch('/api/settings/kamusm/test', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${state.token}`
      },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (data.success) {
      const credit = data.remaining_credit;
      const creditStr = (credit !== null && credit !== undefined && credit !== -1) ? Number(credit).toLocaleString('tr-TR') : 'Bilinmiyor';
      showToast(`Kamu SM bağlantısı başarılı! Kalan kontör: ${creditStr}`, 'success');
      state.kamusm_credit = credit;
      updateKamuSmHeaderBadge(true, credit);
      updateKamuSmTelemetry({ remaining_credit: credit, last_checked: new Date().toLocaleTimeString('tr-TR') });
    } else {
      if (alertEl) {
        alertEl.textContent = 'Bağlantı Başarısız: ' + (data.error || 'Kamu SM sunucusuna erişilemedi');
        alertEl.style.display = 'block';
      }
      showToast('Kamu SM testi başarısız: ' + (data.error || 'Bilinmeyen hata'), 'error');
    }
  } catch (err) {
    if (alertEl) {
      alertEl.textContent = 'Hata: ' + err.message;
      alertEl.style.display = 'block';
    }
    showToast('Kamu SM testi gerçekleştirilemedi', 'error');
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = originalText;
    }
  }
}

// =============================================================================
// Elasticsearch Detection Rules Quick Copy
// =============================================================================
window.copyRuleCode = function(textareaId, btnElement) {
  const el = document.getElementById(textareaId);
  if (!el) return;
  const text = el.value;

  const finishCopy = () => {
    if (btnElement) {
      const origText = btnElement.innerHTML;
      btnElement.classList.add('copied');
      btnElement.innerHTML = '✓ Kopyalandı!';
      setTimeout(() => {
        btnElement.classList.remove('copied');
        btnElement.innerHTML = origText;
      }, 2000);
    }
    if (typeof showToast === 'function') {
      showToast('Kural panoya kopyalandı!', 'success');
    }
  };

  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(finishCopy).catch(() => {
      el.select();
      document.execCommand('copy');
      finishCopy();
    });
  } else {
    el.select();
    document.execCommand('copy');
    finishCopy();
  }
};


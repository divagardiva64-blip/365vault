(() => {
  "use strict";

  const TOTAL_DAYS = 365;
  const DEFAULT_TARGET_TOTAL = 66795;
  const MAX_STRIKE_AMOUNT = 10_000_000;
  const THEME_STORAGE_KEY = "365vault_theme";
  const NAME_STORAGE_KEY = "vault_display_name";
  const VALID_TABS = ["calendar", "reports", "transactions", "badges", "backup", "notifications"];
  const SVG_NS = "http://www.w3.org/2000/svg";

  const MONTH_SHORT = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const MONTH_LONG = [
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
  ];

  const intFormatter = new Intl.NumberFormat("en-IN", {
    style: "currency",
    currency: "INR",
    minimumFractionDigits: 0,
    maximumFractionDigits: 0,
  });

  const decFormatter = new Intl.NumberFormat("en-IN", {
    style: "currency",
    currency: "INR",
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  });

  const dateFormatter = new Intl.DateTimeFormat(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });

  const state = {
    theme: "dark",
    displayName: "",
    challenge: null,
    clockOffsetMs: 0,
    countdownTimer: null,
    countdownZeroRefetched: false,
    dashboard: null,
    days: [],
    daysByNumber: new Map(),
    transactions: [],
    monthlyReports: [],
    badges: [],
    activeTab: "calendar",
    filter: "all",
    monthFilter: "all",
    txSearch: "",
    txTypeFilter: "all",
    activeDayNumber: null,
    strikeTargetDay: null,
    inFlight: null,
    lastTriggerEl: null,
    highlightTimer: null,
    pendingBackupJson: null,
    notifPrefs: null,
    notifSubscriptions: [],
    notifHistory: [],
  };

  const dom = {};

  function cacheDom() {
    const ids = [
      // Entry screen
      "entry-view", "entry-countdown-label", "entry-countdown-tz",
      "entry-countdown-grid", "entry-cd-days", "entry-cd-hours", "entry-cd-mins", "entry-cd-secs",
      "entry-countdown-note", "entry-error", "name-entry-form", "name-entry-input", "name-entry-submit",
      // App Shell & Header
      "app-view", "header-welcome-text", "header-total-saved", "notif-bell-btn", "notif-bell-badge",
      "theme-toggle-btn", "refresh-btn", "change-name-btn", "exit-btn",
      "load-error-banner", "load-error-message", "retry-load-btn",
      "sync-status", "sync-label", "nav-notif-dot",
      // Challenge Banner
      "challenge-phase-pill", "challenge-start-label", "challenge-end-label",
      "challenge-banner-text", "challenge-countdown-wrap",
      "cd-days", "cd-hours", "cd-mins", "cd-secs",
      // Dashboard
      "stat-total-savings", "stat-progress-percent", "stat-progress-bar-wrap", "stat-progress-bar",
      "stat-target-total", "stat-remaining-target",
      "stat-completed-days", "stat-completed-meta",
      "stat-remaining-days", "stat-remaining-meta",
      "stat-start-date", "stat-streak-meta",
      "stat-strike-status", "stat-strike-status-meta",
      "stat-strike-amount-card", "stat-strike-day-badge", "stat-strike-amount", "stat-strike-amount-meta",
      // Calendar
      "count-all", "count-pending", "count-unlocked", "count-locked", "count-missed", "count-completed", "count-strike-out",
      "month-select", "jump-form", "jump-input",
      "global-strike-notice", "global-strike-notice-text",
      "calendar-loading", "calendar-empty", "calendar-empty-text", "clear-filter-btn", "calendar-grid",
      "tx-count-badge", "transactions-empty", "transactions-list",
      // Reports
      "export-pdf-btn", "export-xlsx-btn",
      "chart-monthly-bars", "chart-cumulative-line", "chart-status-donut", "monthly-reports-tbody",
      // Transactions tab
      "tx-search-input", "tx-table-empty", "tx-table-wrap", "tx-table-tbody",
      // Badges
      "badges-summary-pill", "badges-grid",
      // Backup & Restore
      "download-backup-btn", "restore-dropzone", "restore-file-input",
      "restore-preview", "restore-file-name", "restore-file-days", "restore-file-checksum",
      "restore-confirm-btn", "restore-cancel-btn", "restore-result",
      // Notifications
      "notif-overall-pill", "notif-browser-perm", "notif-push-status", "notif-active-subs",
      "notif-permission-warning", "notif-permission-warning-text",
      "notif-master-btn", "notif-prefs-form", "notif-time-input",
      "pref-daily", "pref-missed", "pref-weekly", "pref-monthly", "pref-achievement",
      "notif-save-btn", "notif-test-btn",
      "notif-devices-empty", "notif-devices-list",
      "notif-history-count", "notif-history-empty", "notif-history-list",
      // Change Name modal
      "name-modal-backdrop", "name-modal", "name-modal-close", "change-name-form",
      "change-name-input", "change-name-error", "name-modal-cancel", "name-modal-save",
      // Day modal
      "day-modal-backdrop", "day-modal", "day-modal-kicker", "day-modal-title", "day-modal-date",
      "day-modal-close", "day-modal-footer-close", "day-modal-scheduled", "day-modal-target", "day-modal-status",
      "day-modal-pending-actions", "day-modal-lock-notice", "day-modal-actions-helper",
      "day-modal-normal-btn", "day-modal-normal-sub", "day-modal-normal-amount",
      "day-modal-strike-btn", "day-modal-strike-sub", "day-modal-strike-badge", "day-modal-strike-hint",
      "day-modal-completed-summary", "day-modal-completed-banner", "day-modal-completed-type-label",
      "day-modal-completed-saved", "day-modal-save-type", "day-modal-orig-target",
      "day-modal-actual-saved", "day-modal-completed-at",
      // Strike modal
      "strike-modal-backdrop", "strike-modal", "strike-modal-title", "strike-modal-close",
      "strike-form", "strike-amount-input", "strike-amount-error",
      "strike-preview-target", "strike-preview-amount", "strike-cancel-btn", "strike-confirm-btn",
      // Toast
      "toast-container",
    ];
    for (const id of ids) {
      dom[id] = document.getElementById(id);
    }
    dom.navTabs = Array.from(document.querySelectorAll(".nav-tab"));
    dom.filterButtons = Array.from(document.querySelectorAll(".filter-btn"));
    dom.txFilterButtons = Array.from(document.querySelectorAll(".tx-filter-btn"));
  }

  /* Helpers */
  function createEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  function createSvgEl(tag, attrs = {}) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      el.setAttribute(k, String(v));
    }
    return el;
  }

  function formatINR(value) {
    const num = Number(value);
    if (!Number.isFinite(num)) return "₹0";
    if (Math.abs(num - Math.round(num)) < 1e-9) {
      return intFormatter.format(Math.round(num));
    }
    return decFormatter.format(num);
  }

  function formatShortDate(isoDate) {
    if (!isoDate || typeof isoDate !== "string") return "";
    const parts = isoDate.split("-");
    if (parts.length !== 3) return isoDate;
    const m = Number(parts[1]) - 1;
    const d = Number(parts[2]);
    if (m < 0 || m > 11 || !Number.isFinite(d)) return isoDate;
    return `${MONTH_SHORT[m]} ${d}`;
  }

  function formatLongDate(isoDate) {
    if (!isoDate || typeof isoDate !== "string") return "";
    const parts = isoDate.split("-");
    if (parts.length !== 3) return isoDate;
    const y = Number(parts[0]);
    const m = Number(parts[1]) - 1;
    const d = Number(parts[2]);
    if (m < 0 || m > 11 || !Number.isFinite(d)) return isoDate;
    return `${MONTH_LONG[m]} ${d}, ${y}`;
  }

  function formatTimestamp(isoString) {
    if (!isoString) return "—";
    const parsed = new Date(isoString);
    if (Number.isNaN(parsed.getTime())) return String(isoString);
    return dateFormatter.format(parsed);
  }

  function generateIdempotencyKey() {
    if (window.crypto && typeof window.crypto.randomUUID === "function") {
      return window.crypto.randomUUID();
    }
    if (window.crypto && typeof window.crypto.getRandomValues === "function") {
      const bytes = new Uint8Array(16);
      window.crypto.getRandomValues(bytes);
      bytes[6] = (bytes[6] & 0x0f) | 0x40;
      bytes[8] = (bytes[8] & 0x3f) | 0x80;
      const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
      return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
    }
    return `idemp-${Date.now()}-${Math.random().toString(36).slice(2, 12)}`;
  }

  function urlBase64ToUint8Array(base64String) {
    const padding = "=".repeat((4 - (base64String.length % 4)) % 4);
    const base64 = (base64String + padding).replace(/-/g, "+").replace(/_/g, "/");
    const rawData = window.atob(base64);
    const outputArray = new Uint8Array(rawData.length);
    for (let i = 0; i < rawData.length; i += 1) {
      outputArray[i] = rawData.charCodeAt(i);
    }
    return outputArray;
  }

  function setSyncStatus(mode, label) {
    const el = dom["sync-status"];
    if (!el) return;
    el.classList.remove("is-synced", "is-error", "is-busy");
    if (mode === "synced") el.classList.add("is-synced");
    if (mode === "error") el.classList.add("is-error");
    if (mode === "busy") el.classList.add("is-busy");
    dom["sync-label"].textContent = label;
  }

  function showToast(message, type = "success") {
    const toast = createEl("div", `toast toast--${type}`);
    toast.setAttribute("role", type === "error" ? "alert" : "status");
    const text = createEl("span", "", message);
    const closeBtn = createEl("button", "toast-close", "×");
    closeBtn.type = "button";
    closeBtn.setAttribute("aria-label", "Dismiss notification");

    let timer = null;
    const dismiss = () => {
      if (timer) window.clearTimeout(timer);
      toast.remove();
    };
    closeBtn.addEventListener("click", dismiss);
    toast.appendChild(text);
    toast.appendChild(closeBtn);
    dom["toast-container"].appendChild(toast);
    timer = window.setTimeout(dismiss, type === "error" ? 6500 : 4200);
  }

  /* Theme */
  function initTheme() {
    let saved = "dark";
    try {
      const stored = window.localStorage.getItem(THEME_STORAGE_KEY);
      if (stored === "light" || stored === "dark") saved = stored;
    } catch (_err) {
      // ignore storage errors
    }
    applyTheme(saved);
  }

  function applyTheme(theme) {
    state.theme = theme === "light" ? "light" : "dark";
    document.documentElement.dataset.theme = state.theme;
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, state.theme);
    } catch (_err) {
      // ignore storage errors
    }
    if (state.monthlyReports.length > 0 && state.activeTab === "reports") {
      renderReports();
    }
  }

  function toggleTheme() {
    applyTheme(state.theme === "dark" ? "light" : "dark");
  }

  /* Name-Only Persistence */
  function getStoredDisplayName() {
    try {
      return (window.localStorage.getItem(NAME_STORAGE_KEY) || "").trim();
    } catch (_err) {
      return "";
    }
  }

  function setStoredDisplayName(name) {
    const clean = String(name || "").trim().slice(0, 60);
    state.displayName = clean;
    try {
      if (clean) window.localStorage.setItem(NAME_STORAGE_KEY, clean);
      else window.localStorage.removeItem(NAME_STORAGE_KEY);
    } catch (_err) {
      // ignore storage errors
    }
    renderWelcomeGreeting();
  }

  function renderWelcomeGreeting() {
    const label = state.displayName ? `Welcome, ${state.displayName}!` : "Welcome!";
    dom["header-welcome-text"].textContent = label;
  }

  function isNetworkError(err) {
    if (!err) return false;
    if (err instanceof TypeError) return true;
    const msg = String(err.message || "");
    return /failed to fetch|networkerror|load failed|network request failed/i.test(msg);
  }

  function networkErrorMessage() {
    const origin = (window.location && window.location.origin) ? window.location.origin : "the server";
    return `Unable to reach the 365Vault server (${origin}). Please check your connection and try again.`;
  }

  function formatApiError(response, payload = null) {
    const status = response ? response.status : 0;
    const serverMsg = payload && typeof payload.error === "string" && payload.error.trim()
      ? payload.error.trim()
      : "";
    if (status === 401) {
      return `Authentication error (HTTP 401): ${serverMsg || "Your session could not be verified. Please refresh the page and try again."}`;
    }
    if (status === 403) {
      return serverMsg || "Action is currently locked by server rules (HTTP 403).";
    }
    if (status >= 500) {
      return `Server error (HTTP ${status}): ${serverMsg || "Please check server logs and retry."}`;
    }
    return serverMsg || `Server returned HTTP ${status}.`;
  }

  async function syncDisplayNameToServer(name) {
    try {
      const res = await apiFetch("/api/profile/name", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ display_name: name }),
      });
      const payload = await res.json().catch(() => ({}));
      if (!res.ok || payload.ok === false) {
        return { ok: false, status: res.status, error: formatApiError(res, payload) };
      }
      return { ok: true, user: payload.user || null };
    } catch (err) {
      return {
        ok: false,
        status: 0,
        error: isNetworkError(err) ? networkErrorMessage() : (err && err.message ? err.message : "Could not update name."),
      };
    }
  }

  function showEntryView() {
    dom["app-view"].hidden = true;
    dom["entry-view"].hidden = false;
    dom["entry-error"].hidden = true;
    dom["name-entry-input"].value = "";
    if (state.challenge) renderChallengeUI();
    window.setTimeout(() => dom["name-entry-input"].focus(), 20);
  }

  function showAppView() {
    dom["entry-view"].hidden = true;
    dom["app-view"].hidden = false;
    renderWelcomeGreeting();
  }

  async function handleNameEntrySubmit(event) {
    event.preventDefault();
    const raw = dom["name-entry-input"].value.trim();
    if (!raw) {
      dom["entry-error"].textContent = "Please enter your name to continue.";
      dom["entry-error"].hidden = false;
      dom["name-entry-input"].focus();
      return;
    }
    dom["entry-error"].hidden = true;
    const btn = dom["name-entry-submit"];
    btn.disabled = true;
    btn.textContent = "Opening vault…";
    try {
      const prevName = state.displayName;
      state.displayName = raw;
      const syncResult = await syncDisplayNameToServer(raw);
      if (!syncResult.ok) {
        state.displayName = prevName;
        dom["entry-error"].textContent = syncResult.error;
        dom["entry-error"].hidden = false;
        dom["name-entry-input"].focus();
        return;
      }
      setStoredDisplayName(raw);
      showAppView();
      await loadVaultData({ skipNameSync: true });
      showToast(`Welcome, ${state.displayName}!`, "success");
    } finally {
      btn.disabled = false;
      btn.textContent = "Login";
    }
  }

  function openChangeNameModal() {
    dom["change-name-input"].value = state.displayName || "";
    dom["change-name-error"].hidden = true;
    dom["name-modal-backdrop"].hidden = false;
    window.setTimeout(() => {
      dom["change-name-input"].focus();
      dom["change-name-input"].select();
    }, 10);
  }

  function closeChangeNameModal() {
    dom["name-modal-backdrop"].hidden = true;
    dom["change-name-error"].hidden = true;
  }

  async function handleChangeNameSubmit(event) {
    event.preventDefault();
    const raw = dom["change-name-input"].value.trim();
    if (!raw) {
      dom["change-name-error"].textContent = "Name cannot be empty.";
      dom["change-name-error"].hidden = false;
      dom["change-name-input"].focus();
      return;
    }
    dom["change-name-error"].hidden = true;
    const saveBtn = dom["name-modal-save"];
    saveBtn.disabled = true;
    const prevName = state.displayName;
    try {
      state.displayName = raw;
      const syncResult = await syncDisplayNameToServer(raw);
      if (!syncResult.ok) {
        state.displayName = prevName;
        dom["change-name-error"].textContent = syncResult.error;
        dom["change-name-error"].hidden = false;
        dom["change-name-input"].focus();
        return;
      }
      setStoredDisplayName(raw);
      closeChangeNameModal();
      showToast(`Name updated to ${state.displayName}.`, "success");
    } finally {
      saveBtn.disabled = false;
    }
  }

  function handleExitToEntry() {
    if (state.inFlight) return;
    setStoredDisplayName("");
    showEntryView();
  }

  /* HTTP Helper */
  async function apiFetch(url, options = {}) {
    const headers = Object.assign({ Accept: "application/json" }, options.headers || {});
    if (state.displayName && state.displayName.trim()) {
      const cleanName = state.displayName.replace(/[\r\n\x00-\x1f\x7f]/g, "").trim().slice(0, 64);
      if (cleanName) {
        headers["X-Vault-User"] = encodeURIComponent(cleanName);
      }
    }
    return fetch(url, Object.assign({}, options, {
      headers,
      cache: options.cache || "no-store",
    }));
  }

  /* Challenge & Live Countdown */
  function applyChallenge(challenge) {
    if (!challenge) return;
    state.challenge = challenge;
    state.countdownZeroRefetched = false;
    if (challenge.server_now) {
      const serverMs = Date.parse(challenge.server_now);
      if (Number.isFinite(serverMs)) {
        state.clockOffsetMs = serverMs - Date.now();
      }
    }
    renderChallengeUI();
    startCountdownTimer();
  }

  async function fetchChallenge() {
    try {
      const res = await apiFetch("/api/challenge");
      if (res.ok) {
        applyChallenge(await res.json());
      }
    } catch (_err) {
      // silent fallback
    }
  }

  function startCountdownTimer() {
    if (state.countdownTimer) {
      window.clearInterval(state.countdownTimer);
      state.countdownTimer = null;
    }
    renderCountdownTick();
    state.countdownTimer = window.setInterval(renderCountdownTick, 1000);
  }

  function renderCountdownTick() {
    const c = state.challenge;
    if (!c || !c.start_iso) return;

    const nowMs = Date.now() + state.clockOffsetMs;
    const startMs = Date.parse(c.start_iso);
    if (!Number.isFinite(startMs)) return;

    const diffSec = Math.max(0, Math.floor((startMs - nowMs) / 1000));
    const days = Math.floor(diffSec / 86400);
    const hours = Math.floor((diffSec % 86400) / 3600);
    const mins = Math.floor((diffSec % 3600) / 60);
    const secs = diffSec % 60;
    const pad = (n) => String(n).padStart(2, "0");

    dom["entry-cd-days"].textContent = pad(days);
    dom["entry-cd-hours"].textContent = pad(hours);
    dom["entry-cd-mins"].textContent = pad(mins);
    dom["entry-cd-secs"].textContent = pad(secs);

    dom["cd-days"].textContent = pad(days);
    dom["cd-hours"].textContent = pad(hours);
    dom["cd-mins"].textContent = pad(mins);
    dom["cd-secs"].textContent = pad(secs);

    if (c.phase === "pre_challenge" && diffSec === 0 && !state.countdownZeroRefetched) {
      state.countdownZeroRefetched = true;
      fetchChallenge();
      if (state.displayName) fetchState({ silent: true });
    }
  }

  function renderChallengeUI() {
    const c = state.challenge;
    if (!c) return;

    const startLabel = c.start_label || formatLongDate(c.start_date) || "January 1, 2027";
    const endLabel = c.end_label || formatLongDate(c.end_date) || "December 31, 2027";

    dom["challenge-start-label"].textContent = startLabel;
    dom["challenge-end-label"].textContent = endLabel;
    dom["entry-countdown-tz"].textContent = c.timezone === "Asia/Kolkata" ? "IST" : (c.timezone || "IST");
    dom["stat-start-date"].textContent = formatShortDate(c.start_date)
      ? `${formatShortDate(c.start_date)}, ${String(c.start_date).slice(0, 4)}`
      : "Jan 1, 2027";

    const pill = dom["challenge-phase-pill"];
    pill.className = "status-pill";

    if (c.phase === "active") {
      pill.classList.add("status-pill--available");
      const dayNum = c.active_day_number || "—";
      pill.textContent = `Challenge Active · Day ${dayNum} of 365`;
      dom["challenge-banner-text"].textContent =
        "All 365 days are open to save anytime. Once saved, a day is completed and locked against duplicates.";
      dom["challenge-countdown-wrap"].hidden = true;
      dom["entry-countdown-label"].textContent = `Challenge Active · Day ${dayNum} of 365`;
      dom["entry-countdown-grid"].hidden = true;
      dom["entry-countdown-note"].textContent = `Running ${startLabel} – ${endLabel}. Enter your name to record today's saving.`;
    } else if (c.phase === "completed") {
      pill.classList.add("status-pill--completed");
      pill.textContent = "Challenge Ended";
      dom["challenge-banner-text"].textContent =
        `Official window (${startLabel} – ${endLabel}) has ended. Review reports, export PDF/Excel, and back up your vault.`;
      dom["challenge-countdown-wrap"].hidden = true;
      dom["entry-countdown-label"].textContent = "Challenge Window Ended";
      dom["entry-countdown-grid"].hidden = true;
      dom["entry-countdown-note"].textContent = "Enter your name to view your completed 2027 vault and reports.";
    } else {
      pill.classList.add("status-pill--amber");
      pill.textContent = "Upcoming · Starts Jan 1, 2027";
      dom["challenge-banner-text"].textContent =
        `All 365 days are open to save anytime (${c.timezone || "Asia/Kolkata"}). Set up reminders now!`;
      dom["challenge-countdown-wrap"].hidden = false;
      dom["entry-countdown-label"].textContent = `Challenge Starts · ${startLabel}`;
      dom["entry-countdown-grid"].hidden = false;
      dom["entry-countdown-note"].textContent = `Official schedule: ${startLabel} – ${endLabel}. All 365 days are open to save anytime.`;
    }
  }

  /* Tab Deep Linking */
  function resolveRequestedTab() {
    const params = new URLSearchParams(window.location.search);
    const fromQuery = (params.get("tab") || "").trim().toLowerCase();
    if (VALID_TABS.includes(fromQuery)) return fromQuery;
    const rawHash = (window.location.hash || "").replace(/^#/, "").split("?")[0].trim().toLowerCase();
    if (VALID_TABS.includes(rawHash)) return rawHash;
    return null;
  }

  /* State Loading & Reconciliation */
  async function loadVaultData({ skipNameSync = false } = {}) {
    const tasks = [
      fetchState(),
      loadNotificationData({ silent: true }),
    ];
    if (!skipNameSync && state.displayName) {
      tasks.push(syncDisplayNameToServer(state.displayName));
    }
    await Promise.all(tasks);
    const requestedTab = resolveRequestedTab();
    if (requestedTab) switchTab(requestedTab);
  }

  function applyVaultState(data) {
    if (!data || !data.dashboard || !Array.isArray(data.days)) {
      throw new Error("Invalid state payload from server.");
    }
    if (data.challenge) applyChallenge(data.challenge);
    state.dashboard = data.dashboard;
    state.days = data.days;
    state.daysByNumber = new Map();
    for (const day of data.days) {
      state.daysByNumber.set(day.day_number, day);
    }
    state.transactions = Array.isArray(data.transactions) ? data.transactions : [];
    state.monthlyReports = Array.isArray(data.monthly_reports) ? data.monthly_reports : [];
    state.badges = Array.isArray(data.badges) ? data.badges : [];
  }

  function applyMutationResponse(payload) {
    if (!payload || !payload.dashboard || !payload.day) return;
    state.dashboard = payload.dashboard;
    const idx = state.days.findIndex((d) => d.day_number === payload.day.day_number);
    if (idx !== -1) state.days[idx] = payload.day;
    state.daysByNumber.set(payload.day.day_number, payload.day);
    if (payload.transaction && !state.transactions.some((tx) => tx.id === payload.transaction.id)) {
      state.transactions = [payload.transaction, ...state.transactions];
    }
  }

  async function fetchState({ silent = false } = {}) {
    if (!silent) {
      setSyncStatus("busy", "Syncing…");
      dom["refresh-btn"].disabled = true;
    }
    try {
      const response = await apiFetch("/api/state");
      if (!response.ok) {
        const errPayload = await response.json().catch(() => null);
        throw new Error(formatApiError(response, errPayload));
      }
      const data = await response.json();
      applyVaultState(data);
      dom["load-error-banner"].hidden = true;
      dom["calendar-loading"].hidden = true;
      renderAll();
      setSyncStatus("synced", "Vault synced");
    } catch (err) {
      const message = isNetworkError(err)
        ? networkErrorMessage()
        : (err && err.message ? err.message : "Network error");
      setSyncStatus("error", "Sync failed");
      if (!state.dashboard) {
        dom["calendar-loading"].hidden = true;
        dom["load-error-message"].textContent = message;
        dom["load-error-banner"].hidden = false;
      } else if (!silent) {
        showToast(`Could not refresh vault: ${message}`, "error");
      }
    } finally {
      dom["refresh-btn"].disabled = Boolean(state.inFlight);
    }
  }

  /* Navigation Tabs */
  function switchTab(tabName) {
    state.activeTab = tabName;
    for (const tab of dom.navTabs) {
      const active = tab.dataset.tab === tabName;
      tab.classList.toggle("is-active", active);
      tab.setAttribute("aria-selected", active ? "true" : "false");
    }
    for (const name of VALID_TABS) {
      const panel = document.getElementById(`tab-panel-${name}`);
      if (panel) panel.hidden = name !== tabName;
    }
    if (tabName === "reports") renderReports();
    if (tabName === "transactions") renderTransactionsTable();
    if (tabName === "badges") renderBadges();
    if (tabName === "notifications") loadNotificationData({ silent: true });
  }

  /* Master Render */
  function renderAll() {
    if (!state.dashboard) return;
    renderDashboard();
    renderFilterCounts();
    renderGlobalStrikeNotice();
    renderCalendarGrid();
    renderRecentTransactions();
    if (state.activeTab === "reports") renderReports();
    if (state.activeTab === "transactions") renderTransactionsTable();
    if (state.activeTab === "badges") renderBadges();
    if (state.activeDayNumber !== null && !dom["day-modal-backdrop"].hidden) {
      renderDayModal(state.activeDayNumber);
    }
    if (state.strikeTargetDay !== null && !dom["strike-modal-backdrop"].hidden) {
      updateStrikeModalControls();
    }
  }

  function renderDashboard() {
    const d = state.dashboard;
    const targetTotal = Number.isFinite(Number(d.target_total)) ? Number(d.target_total) : DEFAULT_TARGET_TOTAL;
    const totalSavings = Number.isFinite(Number(d.total_savings)) ? Number(d.total_savings) : 0;
    const completedDays = Number(d.completed_days || 0);
    const remainingDays = Number(d.remaining_days ?? TOTAL_DAYS - completedDays);
    const progressRaw = Number.isFinite(Number(d.progress_percent))
      ? Number(d.progress_percent)
      : targetTotal > 0 ? (totalSavings / targetTotal) * 100 : 0;
    const progressClamped = Math.max(0, Math.min(100, progressRaw));
    const progressLabel = progressRaw >= 100
      ? "100%"
      : progressRaw > 0 && progressRaw < 1
        ? `${progressRaw.toFixed(2)}%`
        : `${progressRaw.toFixed(1)}%`;

    dom["header-total-saved"].textContent = formatINR(totalSavings);
    dom["stat-total-savings"].textContent = formatINR(totalSavings);
    dom["stat-target-total"].textContent = formatINR(targetTotal);
    dom["stat-progress-percent"].textContent = progressLabel;
    dom["stat-progress-bar"].style.width = `${progressClamped}%`;
    dom["stat-progress-bar-wrap"].setAttribute("aria-valuenow", String(Math.round(progressClamped * 100) / 100));

    const remainingTarget = Math.max(0, Math.round((targetTotal - totalSavings) * 100) / 100);
    dom["stat-remaining-target"].textContent = remainingTarget > 0
      ? `${formatINR(remainingTarget)} to go`
      : "Target reached";

    const normalCount = Number(d.normal_days ?? state.days.filter((x) => x.status === "completed" && x.save_type === "normal").length);
    const strikeCount = Number(d.strike_out_days ?? state.days.filter((x) => x.status === "completed" && x.save_type === "strike_out").length);
    const missedCount = Number(d.missed_days ?? 0);
    const lockedCount = Number(d.locked_days ?? 0);
    const longestStreak = Number(d.longest_streak ?? 0);

    dom["stat-completed-days"].textContent = String(completedDays);
    if (completedDays === 0) {
      dom["stat-completed-meta"].textContent = "No days saved yet";
    } else if (strikeCount > 0) {
      dom["stat-completed-meta"].textContent = `${normalCount} normal · ${strikeCount} strike out`;
    } else {
      dom["stat-completed-meta"].textContent = `${normalCount} normal save${normalCount === 1 ? "" : "s"}`;
    }

    dom["stat-remaining-days"].textContent = String(remainingDays);
    if (remainingDays === 0) {
      dom["stat-remaining-meta"].textContent = "Challenge complete!";
    } else if (missedCount > 0) {
      dom["stat-remaining-meta"].textContent = `${missedCount} missed · ${lockedCount} locked`;
    } else {
      dom["stat-remaining-meta"].textContent = `${lockedCount} future day${lockedCount === 1 ? "" : "s"} locked`;
    }

    dom["stat-streak-meta"].textContent = `Longest streak: ${longestStreak} day${longestStreak === 1 ? "" : "s"}`;

    const isUsed = Boolean(d.strike_out_used);
    dom["stat-strike-status"].textContent = isUsed ? "Used" : (d.strike_out_status || "Available");
    dom["stat-strike-status"].classList.toggle("status-pill--available", !isUsed);
    dom["stat-strike-status"].classList.toggle("status-pill--used", isUsed);
    dom["stat-strike-status-meta"].textContent = isUsed
      ? (d.strike_out_day ? `Used on Day ${d.strike_out_day} · Permanent` : "Permanently used")
      : "One-time use across 365 days";

    dom["stat-strike-amount-card"].classList.toggle("stat-card--strike-used", isUsed);
    if (isUsed && d.strike_out_amount !== null && d.strike_out_amount !== undefined) {
      dom["stat-strike-amount"].textContent = formatINR(d.strike_out_amount);
      dom["stat-strike-amount"].classList.remove("stat-value--muted");
      dom["stat-strike-amount"].classList.add("stat-value--strike");
      if (d.strike_out_day) {
        dom["stat-strike-day-badge"].textContent = `Day ${d.strike_out_day}`;
        dom["stat-strike-day-badge"].hidden = false;
      } else {
        dom["stat-strike-day-badge"].hidden = true;
      }
      dom["stat-strike-amount-meta"].textContent = d.strike_out_at
        ? `Saved ${formatTimestamp(d.strike_out_at)}`
        : "Permanent strike out save";
    } else {
      dom["stat-strike-amount"].textContent = "—";
      dom["stat-strike-amount"].classList.add("stat-value--muted");
      dom["stat-strike-amount"].classList.remove("stat-value--strike");
      dom["stat-strike-day-badge"].hidden = true;
      dom["stat-strike-amount-meta"].textContent = "Not used";
    }
  }

  /* Calendar & Filters */
  function getStrikeDisabledReason() {
    const dash = state.dashboard;
    if (!dash || !dash.strike_out_used) return null;
    if (dash.strike_out_day) return `Strike Out already used on Day ${dash.strike_out_day}`;
    return "Strike Out already used";
  }

  function isDayLocked(day) {
    return day.status === "pending" && (Boolean(day.is_future) || day.can_save === false);
  }

  function getDayLockReason(day) {
    if (!isDayLocked(day)) return null;
    const label = day.scheduled_date ? formatLongDate(day.scheduled_date) : `Day ${day.day_number}`;
    return `Scheduled for ${label} (Asia/Kolkata). Future days cannot be saved early.`;
  }

  function renderFilterCounts() {
    const days = state.days;
    dom["count-all"].textContent = String(days.length);
    dom["count-pending"].textContent = String(days.filter((d) => d.status === "pending").length);
    dom["count-unlocked"].textContent = String(days.filter((d) => d.status === "pending" && !isDayLocked(d)).length);
    dom["count-locked"].textContent = String(days.filter((d) => isDayLocked(d)).length);
    dom["count-missed"].textContent = String(days.filter((d) => d.status === "pending" && d.is_missed).length);
    dom["count-completed"].textContent = String(days.filter((d) => d.status === "completed").length);
    dom["count-strike-out"].textContent = String(days.filter((d) => d.save_type === "strike_out").length);

    for (const btn of dom.filterButtons) {
      const active = btn.dataset.filter === state.filter;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    }
  }

  function renderGlobalStrikeNotice() {
    const d = state.dashboard;
    if (d && d.strike_out_used) {
      const dayLabel = d.strike_out_day ? ` on Day ${d.strike_out_day}` : "";
      const amtLabel = d.strike_out_amount != null ? ` (${formatINR(d.strike_out_amount)})` : "";
      dom["global-strike-notice-text"].textContent =
        `Strike Out was permanently used${dayLabel}${amtLabel} and is disabled on all other days. Normal Save remains available for unlocked pending days.`;
      dom["global-strike-notice"].hidden = false;
    } else {
      dom["global-strike-notice"].hidden = true;
    }
  }

  function getFilteredDays() {
    let list = state.days;
    if (state.monthFilter !== "all") {
      list = list.filter((d) => String(d.scheduled_date || "").startsWith(String(state.monthFilter)));
    }
    switch (state.filter) {
      case "pending":
        return list.filter((d) => d.status === "pending");
      case "unlocked":
        return list.filter((d) => d.status === "pending" && !isDayLocked(d));
      case "locked":
        return list.filter((d) => isDayLocked(d));
      case "missed":
        return list.filter((d) => d.status === "pending" && d.is_missed);
      case "completed":
        return list.filter((d) => d.status === "completed");
      case "strike_out":
        return list.filter((d) => d.save_type === "strike_out");
      case "all":
      default:
        return list;
    }
  }

  function renderCalendarGrid() {
    const filtered = getFilteredDays();
    const grid = dom["calendar-grid"];

    if (filtered.length === 0) {
      grid.hidden = true;
      dom["calendar-empty"].hidden = false;
      const labels = {
        pending: "All matching days are completed!",
        unlocked: "No unlocked pending days right now.",
        locked: "No future locked days remaining.",
        missed: "Zero missed days — great consistency!",
        completed: "No completed days in this selection yet.",
        strike_out: "Strike Out has not been used in this selection.",
        all: "No days available.",
      };
      dom["calendar-empty-text"].textContent = labels[state.filter] || "No days match this filter.";
      return;
    }

    dom["calendar-empty"].hidden = true;
    grid.hidden = false;

    const strikeUsedReason = getStrikeDisabledReason();
    const busy = Boolean(state.inFlight);
    const fragment = document.createDocumentFragment();
    for (const day of filtered) {
      fragment.appendChild(buildDayCard(day, strikeUsedReason, busy));
    }
    grid.textContent = "";
    grid.appendChild(fragment);
  }

  function buildDayCard(day, strikeUsedReason, busy) {
    const isCompleted = day.status === "completed";
    const isStrike = isCompleted && day.save_type === "strike_out";
    const isNormal = isCompleted && day.save_type === "normal";
    const locked = isDayLocked(day);
    const lockReason = getDayLockReason(day);
    const isMissed = !isCompleted && Boolean(day.is_missed);
    const isToday = Boolean(day.is_today);
    const isThisInFlight = Boolean(state.inFlight && state.inFlight.dayNumber === day.day_number);

    const card = createEl("article", "day-card");
    card.dataset.day = String(day.day_number);
    card.setAttribute("role", "listitem");
    card.tabIndex = 0;

    if (isStrike) card.classList.add("day-card--strike");
    else if (isNormal) card.classList.add("day-card--normal");
    else if (locked) card.classList.add("day-card--locked");
    else if (isMissed) card.classList.add("day-card--missed");
    if (isToday && !isCompleted) card.classList.add("day-card--today");

    const openDay = () => {
      state.lastTriggerEl = card;
      openDayModal(day.day_number);
    };
    card.addEventListener("click", (event) => {
      if (event.target.closest("button")) return;
      openDay();
    });
    card.addEventListener("keydown", (event) => {
      if (event.target !== card) return;
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        openDay();
      }
    });

    const top = createEl("div", "day-card-top");
    const titleStack = createEl("div", "day-title-stack");
    titleStack.appendChild(createEl("span", "day-number", `Day ${day.day_number}`));
    if (day.scheduled_date) {
      titleStack.appendChild(createEl("span", "day-date", formatShortDate(day.scheduled_date)));
    }
    top.appendChild(titleStack);

    if (isStrike) {
      top.appendChild(createEl("span", "day-state-badge day-state-badge--strike", "Struck Out"));
    } else if (isNormal) {
      top.appendChild(createEl("span", "day-state-badge day-state-badge--normal", "✓ Saved"));
    } else if (locked) {
      top.appendChild(createEl("span", "day-state-badge day-state-badge--locked", formatShortDate(day.scheduled_date) || "Upcoming"));
    } else if (isToday) {
      top.appendChild(createEl("span", "day-state-badge day-state-badge--today", "Today"));
    } else if (isMissed) {
      top.appendChild(createEl("span", "day-state-badge day-state-badge--missed", "Missed"));
    } else {
      top.appendChild(createEl("span", "day-state-badge day-state-badge--pending", "Pending"));
    }
    card.appendChild(top);

    const body = createEl("div", "day-card-body");
    if (isStrike) {
      body.appendChild(createEl("div", "day-strike-target", formatINR(day.target_amount)));
      body.appendChild(createEl("div", "day-strike-saved", formatINR(day.saved_amount)));
      body.appendChild(createEl("div", "day-amount-caption", "Custom saved amount"));
    } else if (isNormal) {
      body.appendChild(createEl("div", "day-amount", formatINR(day.saved_amount)));
      body.appendChild(createEl("div", "day-amount-caption", "Normal Save"));
    } else {
      body.appendChild(createEl("div", "day-amount", formatINR(day.target_amount)));
      body.appendChild(createEl("div", "day-amount-caption", "Target saving"));
    }
    card.appendChild(body);

    if (!isCompleted) {
      const actions = createEl("div", "day-card-actions");

      const normalBtn = createEl("button", "card-btn card-btn--normal");
      normalBtn.type = "button";
      normalBtn.dataset.action = "normal-save";
      normalBtn.disabled = busy || locked;
      normalBtn.title = locked ? lockReason : `Normal Save ${formatINR(day.target_amount)} for Day ${day.day_number}`;
      if (isThisInFlight && state.inFlight.type === "normal") {
        normalBtn.appendChild(createEl("span", "spinner"));
        normalBtn.appendChild(createEl("span", "", "Saving…"));
      } else {
        normalBtn.textContent = "Normal Save";
      }
      normalBtn.addEventListener("click", (event) => {
        event.stopPropagation();
        if (locked || state.inFlight) return;
        performNormalSave(day.day_number);
      });

      const strikeBtn = createEl("button", "card-btn card-btn--strike");
      strikeBtn.type = "button";
      strikeBtn.dataset.action = "strike-out";
      const strikeDisabled = busy || locked || Boolean(strikeUsedReason);
      strikeBtn.disabled = strikeDisabled;
      strikeBtn.setAttribute("aria-disabled", strikeDisabled ? "true" : "false");
      strikeBtn.textContent = "Strike Out";
      strikeBtn.title = locked
        ? lockReason
        : strikeUsedReason
          ? strikeUsedReason
          : `Use one-time Strike Out on Day ${day.day_number}`;
      strikeBtn.addEventListener("click", (event) => {
        event.stopPropagation();
        if (locked || strikeUsedReason || state.inFlight) return;
        state.lastTriggerEl = strikeBtn;
        openStrikeModal(day.day_number);
      });

      actions.appendChild(normalBtn);
      actions.appendChild(strikeBtn);
      card.appendChild(actions);
    } else {
      const footer = createEl("div", "day-card-footer");
      footer.appendChild(createEl("span", "", isStrike ? "Struck out · View details" : "Saved · View details"));
      footer.appendChild(createEl("span", "", "Details ›"));
      card.appendChild(footer);
    }

    return card;
  }

  function renderRecentTransactions() {
    const txs = state.transactions;
    dom["tx-count-badge"].textContent = String(txs.length);
    if (txs.length === 0) {
      dom["transactions-empty"].hidden = false;
      dom["transactions-list"].hidden = true;
      dom["transactions-list"].textContent = "";
      return;
    }
    dom["transactions-empty"].hidden = true;
    dom["transactions-list"].hidden = false;
    const fragment = document.createDocumentFragment();
    for (const tx of txs.slice(0, 40)) {
      const isStrike = tx.save_type === "strike_out";
      const li = createEl("li", `tx-item${isStrike ? " tx-item--strike" : ""}`);
      const top = createEl("div", "tx-top");
      const dayBtn = createEl("button", "tx-day-btn", `Day ${tx.day_number}`);
      dayBtn.type = "button";
      dayBtn.addEventListener("click", () => jumpToDay(tx.day_number, { openModal: true }));
      const badge = createEl(
        "span",
        `tx-badge ${isStrike ? "tx-badge--strike" : "tx-badge--normal"}`,
        isStrike ? "Strike Out" : "Normal Save"
      );
      top.appendChild(dayBtn);
      top.appendChild(badge);
      li.appendChild(top);
      li.appendChild(createEl("span", "tx-amount", formatINR(tx.amount)));
      li.appendChild(createEl("span", "tx-time", formatTimestamp(tx.created_at)));
      fragment.appendChild(li);
    }
    dom["transactions-list"].textContent = "";
    dom["transactions-list"].appendChild(fragment);
  }

  /* Reports & Inline SVG Charts */
  function getThemeColors() {
    const cs = getComputedStyle(document.documentElement);
    return {
      textMuted: cs.getPropertyValue("--text-muted").trim() || "#72869f",
      textPrimary: cs.getPropertyValue("--text-primary").trim() || "#f1f5f9",
      borderSubtle: cs.getPropertyValue("--border-subtle").trim() || "#1d2c3c",
      borderStrong: cs.getPropertyValue("--border-strong").trim() || "#39516c",
      emerald: cs.getPropertyValue("--emerald").trim() || "#10b981",
      amber: cs.getPropertyValue("--amber").trim() || "#f59e0b",
      rose: cs.getPropertyValue("--strike-rose").trim() || "#f43f5e",
      slate: cs.getPropertyValue("--bg-surface-3").trim() || "#1b2837",
    };
  }

  function renderReports() {
    const reports = state.monthlyReports;
    const tbody = dom["monthly-reports-tbody"];
    tbody.textContent = "";

    for (const row of reports) {
      const tr = createEl("tr");
      tr.appendChild(createEl("td", "", row.label || row.month));
      tr.appendChild(createEl("td", "num", row.days_count));
      tr.appendChild(createEl("td", "num", row.completed_days));
      tr.appendChild(createEl("td", "num", row.missed_days));
      tr.appendChild(createEl("td", "num", row.locked_days));
      tr.appendChild(createEl("td", "num", formatINR(row.target_total)));
      tr.appendChild(createEl("td", "num", formatINR(row.saved_total)));
      tr.appendChild(createEl("td", "num", `${Number(row.progress_percent || 0).toFixed(1)}%`));
      tbody.appendChild(tr);
    }

    renderMonthlyBarsChart(reports);
    renderCumulativeLineChart(reports);
    renderStatusDonutChart();
  }

  function renderMonthlyBarsChart(reports) {
    const container = dom["chart-monthly-bars"];
    container.textContent = "";
    if (!reports.length) return;

    const colors = getThemeColors();
    const w = 520;
    const h = 220;
    const pad = { top: 14, right: 12, bottom: 28, left: 46 };
    const plotW = w - pad.left - pad.right;
    const plotH = h - pad.top - pad.bottom;

    const maxVal = Math.max(
      100,
      ...reports.map((r) => Math.max(Number(r.target_total || 0), Number(r.saved_total || 0)))
    );
    const svg = createSvgEl("svg", { viewBox: `0 0 ${w} ${h}`, class: "chart-svg" });

    for (let i = 0; i <= 4; i += 1) {
      const y = pad.top + (plotH * i) / 4;
      const val = Math.round(maxVal * (1 - i / 4));
      svg.appendChild(createSvgEl("line", { x1: pad.left, y1: y, x2: w - pad.right, y2: y, stroke: colors.borderSubtle, "stroke-width": 1 }));
      const label = createSvgEl("text", { x: pad.left - 6, y: y + 4, "text-anchor": "end", fill: colors.textMuted, "font-size": 10 });
      label.textContent = val >= 1000 ? `${(val / 1000).toFixed(1)}k` : String(val);
      svg.appendChild(label);
    }

    const slot = plotW / reports.length;
    const barW = Math.max(5, (slot - 8) / 2);

    reports.forEach((r, idx) => {
      const gx = pad.left + idx * slot + 4;
      const tVal = Number(r.target_total || 0);
      const sVal = Number(r.saved_total || 0);
      const tH = (tVal / maxVal) * plotH;
      const sH = (sVal / maxVal) * plotH;

      svg.appendChild(createSvgEl("rect", {
        x: gx, y: pad.top + plotH - tH, width: barW, height: Math.max(0, tH),
        rx: 2, fill: colors.borderStrong,
      }));
      svg.appendChild(createSvgEl("rect", {
        x: gx + barW + 2, y: pad.top + plotH - sH, width: barW, height: Math.max(sVal > 0 ? 2 : 0, sH),
        rx: 2, fill: colors.emerald,
      }));

      const xLabel = createSvgEl("text", {
        x: gx + barW + 1, y: h - 10, "text-anchor": "middle", fill: colors.textMuted, "font-size": 10,
      });
      xLabel.textContent = MONTH_SHORT[idx] || String(idx + 1);
      svg.appendChild(xLabel);
    });

    container.appendChild(svg);
  }

  function renderCumulativeLineChart(reports) {
    const container = dom["chart-cumulative-line"];
    container.textContent = "";
    if (!reports.length) return;

    const colors = getThemeColors();
    const w = 520;
    const h = 220;
    const pad = { top: 14, right: 14, bottom: 28, left: 48 };
    const plotW = w - pad.left - pad.right;
    const plotH = h - pad.top - pad.bottom;

    let cumTarget = 0;
    let cumSaved = 0;
    const targetPts = [];
    const savedPts = [];
    reports.forEach((r) => {
      cumTarget += Number(r.target_total || 0);
      cumSaved += Number(r.saved_total || 0);
      targetPts.push(cumTarget);
      savedPts.push(cumSaved);
    });

    const maxVal = Math.max(100, cumTarget, cumSaved);
    const svg = createSvgEl("svg", { viewBox: `0 0 ${w} ${h}`, class: "chart-svg" });

    for (let i = 0; i <= 4; i += 1) {
      const y = pad.top + (plotH * i) / 4;
      const val = Math.round(maxVal * (1 - i / 4));
      svg.appendChild(createSvgEl("line", { x1: pad.left, y1: y, x2: w - pad.right, y2: y, stroke: colors.borderSubtle, "stroke-width": 1 }));
      const label = createSvgEl("text", { x: pad.left - 6, y: y + 4, "text-anchor": "end", fill: colors.textMuted, "font-size": 10 });
      label.textContent = val >= 1000 ? `${Math.round(val / 1000)}k` : String(val);
      svg.appendChild(label);
    }

    const xAt = (i) => pad.left + (reports.length > 1 ? (plotW * i) / (reports.length - 1) : plotW / 2);
    const yAt = (v) => pad.top + plotH - (v / maxVal) * plotH;

    const targetPath = targetPts.map((v, i) => `${i === 0 ? "M" : "L"} ${xAt(i).toFixed(1)} ${yAt(v).toFixed(1)}`).join(" ");
    svg.appendChild(createSvgEl("path", {
      d: targetPath, fill: "none", stroke: colors.borderStrong, "stroke-width": 2, "stroke-dasharray": "5 4",
    }));

    const savedLinePath = savedPts.map((v, i) => `${i === 0 ? "M" : "L"} ${xAt(i).toFixed(1)} ${yAt(v).toFixed(1)}`).join(" ");
    const savedAreaPath = `${savedLinePath} L ${xAt(reports.length - 1).toFixed(1)} ${(pad.top + plotH).toFixed(1)} L ${xAt(0).toFixed(1)} ${(pad.top + plotH).toFixed(1)} Z`;
    svg.appendChild(createSvgEl("path", {
      d: savedAreaPath, fill: colors.emerald, "fill-opacity": 0.14,
    }));
    svg.appendChild(createSvgEl("path", {
      d: savedLinePath, fill: "none", stroke: colors.emerald, "stroke-width": 2.5, "stroke-linecap": "round",
    }));

    savedPts.forEach((v, i) => {
      svg.appendChild(createSvgEl("circle", { cx: xAt(i), cy: yAt(v), r: 3, fill: colors.emerald }));
      const xl = createSvgEl("text", { x: xAt(i), y: h - 10, "text-anchor": "middle", fill: colors.textMuted, "font-size": 10 });
      xl.textContent = MONTH_SHORT[i] || String(i + 1);
      svg.appendChild(xl);
    });

    container.appendChild(svg);
  }

  function renderStatusDonutChart() {
    const container = dom["chart-status-donut"];
    container.textContent = "";
    const d = state.dashboard;
    if (!d) return;

    const colors = getThemeColors();
    const normal = Number(d.normal_days || 0);
    const struck = Number(d.strike_out_days || 0);
    const missed = Number(d.missed_days || 0);
    const locked = Number(d.locked_days || 0);
    const unlocked = Math.max(0, TOTAL_DAYS - normal - struck - missed - locked);

    const segments = [
      { label: "Normal", value: normal, color: colors.emerald },
      { label: "Struck Out", value: struck, color: colors.rose },
      { label: "Missed", value: missed, color: colors.amber },
      { label: "Unlocked", value: unlocked, color: "#38bdf8" },
      { label: "Upcoming", value: locked, color: colors.borderStrong },
    ];

    const size = 160;
    const r = 56;
    const circ = 2 * Math.PI * r;
    const svg = createSvgEl("svg", { viewBox: `0 0 ${size} ${size}`, width: 156, height: 156 });
    svg.appendChild(createSvgEl("circle", { cx: 80, cy: 80, r, fill: "none", stroke: colors.slate, "stroke-width": 18 }));

    let offset = 0;
    for (const seg of segments) {
      if (seg.value <= 0) continue;
      const len = (seg.value / TOTAL_DAYS) * circ;
      svg.appendChild(createSvgEl("circle", {
        cx: 80, cy: 80, r, fill: "none",
        stroke: seg.color, "stroke-width": 18,
        "stroke-dasharray": `${len.toFixed(2)} ${(circ - len).toFixed(2)}`,
        "stroke-dashoffset": (-offset).toFixed(2),
        transform: "rotate(-90 80 80)",
      }));
      offset += len;
    }

    const centerVal = createSvgEl("text", {
      x: 80, y: 78, "text-anchor": "middle", fill: colors.textPrimary, "font-size": 22, "font-weight": 800,
    });
    centerVal.textContent = String(normal + struck);
    svg.appendChild(centerVal);
    const centerSub = createSvgEl("text", {
      x: 80, y: 96, "text-anchor": "middle", fill: colors.textMuted, "font-size": 10,
    });
    centerSub.textContent = "of 365 saved";
    svg.appendChild(centerSub);
    container.appendChild(svg);

    const legend = createEl("div", "donut-legend");
    for (const seg of segments) {
      const item = createEl("div", "donut-legend-item");
      const left = createEl("span", "donut-legend-left");
      const dot = createEl("i", "swatch");
      dot.style.backgroundColor = seg.color;
      left.appendChild(dot);
      left.appendChild(createEl("span", "", seg.label));
      item.appendChild(left);
      item.appendChild(createEl("strong", "", seg.value));
      legend.appendChild(item);
    }
    container.appendChild(legend);
  }

  /* Transactions Full Table */
  function renderTransactionsTable() {
    const query = state.txSearch.trim().toLowerCase();
    const filtered = state.transactions.filter((tx) => {
      if (state.txTypeFilter !== "all" && tx.save_type !== state.txTypeFilter) return false;
      if (!query) return true;
      const hay = `day ${tx.day_number} ${tx.scheduled_date || ""} ${tx.save_type} ${tx.amount}`.toLowerCase();
      return hay.includes(query);
    });

    if (filtered.length === 0) {
      dom["tx-table-empty"].hidden = false;
      dom["tx-table-wrap"].hidden = true;
      return;
    }

    dom["tx-table-empty"].hidden = true;
    dom["tx-table-wrap"].hidden = false;
    const tbody = dom["tx-table-tbody"];
    tbody.textContent = "";

    for (const tx of filtered) {
      const isStrike = tx.save_type === "strike_out";
      const tr = createEl("tr");
      const dayTd = createEl("td");
      const btn = createEl("button", "tx-day-btn", `Day ${tx.day_number}`);
      btn.type = "button";
      btn.addEventListener("click", () => {
        switchTab("calendar");
        jumpToDay(tx.day_number, { openModal: true });
      });
      dayTd.appendChild(btn);
      tr.appendChild(dayTd);
      tr.appendChild(createEl("td", "", tx.scheduled_date ? formatLongDate(tx.scheduled_date) : "—"));
      const typeTd = createEl("td");
      typeTd.appendChild(createEl(
        "span",
        `tx-badge ${isStrike ? "tx-badge--strike" : "tx-badge--normal"}`,
        isStrike ? "Strike Out" : "Normal Save"
      ));
      tr.appendChild(typeTd);
      tr.appendChild(createEl("td", "num", formatINR(tx.amount)));
      tr.appendChild(createEl("td", "detail-value--mono", formatTimestamp(tx.created_at)));
      tbody.appendChild(tr);
    }
  }

  /* Badges */
  function renderBadges() {
    const grid = dom["badges-grid"];
    grid.textContent = "";
    const badges = state.badges;
    const unlockedCount = badges.filter((b) => b.unlocked).length;
    dom["badges-summary-pill"].textContent = `${unlockedCount} / ${badges.length} unlocked`;

    for (const badge of badges) {
      const card = createEl("article", `badge-card${badge.unlocked ? " is-unlocked" : ""}`);
      const top = createEl("div", "badge-top");
      top.appendChild(createEl("div", "badge-icon", badge.icon || "🏅"));
      top.appendChild(createEl(
        "span",
        `status-pill ${badge.unlocked ? "status-pill--completed" : "status-pill--pending"}`,
        badge.unlocked ? "Unlocked" : "Locked"
      ));
      card.appendChild(top);
      card.appendChild(createEl("h3", "badge-title", badge.title));
      card.appendChild(createEl("p", "badge-desc", badge.description));

      const target = Math.max(1, Number(badge.target || 1));
      const current = Math.min(target, Math.max(0, Number(badge.current || 0)));
      const pct = (current / target) * 100;
      const track = createEl("div", "progress-track progress-track--sm");
      const fill = createEl("div", "progress-fill");
      fill.style.width = `${pct}%`;
      track.appendChild(fill);
      card.appendChild(track);

      const meta = createEl("div", "badge-progress-meta");
      meta.appendChild(createEl("span", "", `${current} / ${target}`));
      meta.appendChild(createEl("span", "", `${Math.round(pct)}%`));
      card.appendChild(meta);

      grid.appendChild(card);
    }
  }

  /* Exports & Backup / Restore */
  async function downloadFile(url, fallbackFilename, buttonEl) {
    if (buttonEl) buttonEl.disabled = true;
    try {
      const res = await apiFetch(url);
      if (!res.ok) {
        const errPayload = await res.json().catch(() => null);
        showToast(formatApiError(res, errPayload), "error");
        return;
      }
      const disp = res.headers.get("Content-Disposition") || "";
      const match = disp.match(/filename="?([^";]+)"?/i);
      const filename = match ? match[1] : fallbackFilename;
      const blob = await res.blob();
      const objUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = objUrl;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.setTimeout(() => URL.revokeObjectURL(objUrl), 2000);
      showToast(`Downloaded ${filename}`, "success");
    } catch (err) {
      showToast(isNetworkError(err) ? networkErrorMessage() : "Network error while downloading file.", "error");
    } finally {
      if (buttonEl) buttonEl.disabled = false;
    }
  }

  function clearRestoreSelection() {
    state.pendingBackupJson = null;
    dom["restore-file-input"].value = "";
    dom["restore-preview"].hidden = true;
  }

  async function handleRestoreFileSelected(file) {
    dom["restore-result"].hidden = true;
    if (!file) return;
    if (file.size > 1024 * 1024) {
      showRestoreResult("Backup file exceeds the 1 MB limit.", true);
      return;
    }
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      if (!parsed || typeof parsed !== "object") {
        showRestoreResult("Invalid backup JSON structure.", true);
        return;
      }
      state.pendingBackupJson = parsed;
      const completedDays = Array.isArray(parsed.days)
        ? parsed.days.filter((d) => d.status === "completed").length
        : Array.isArray(parsed.transactions)
          ? parsed.transactions.length
          : 0;
      dom["restore-file-name"].textContent = file.name;
      dom["restore-file-days"].textContent = String(completedDays);
      dom["restore-file-checksum"].textContent = parsed.checksum ? "Yes (SHA-256)" : "Missing";
      dom["restore-preview"].hidden = false;
    } catch (_err) {
      clearRestoreSelection();
      showRestoreResult("Could not parse JSON file. Select a valid 365Vault backup.", true);
    }
  }

  function showRestoreResult(message, isError = false) {
    const el = dom["restore-result"];
    el.textContent = message;
    el.classList.toggle("inline-result--error", isError);
    el.hidden = false;
  }

  async function confirmRestore() {
    if (!state.pendingBackupJson) return;
    const btn = dom["restore-confirm-btn"];
    btn.disabled = true;
    btn.textContent = "Restoring…";
    try {
      const res = await apiFetch("/api/restore", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(state.pendingBackupJson),
      });
      const payload = await res.json().catch(() => ({}));
      if (!res.ok || payload.ok === false) {
        showRestoreResult(formatApiError(res, payload), true);
        return;
      }
      const msg = `Restore complete: ${payload.restored_days ?? 0} day(s) restored, ${payload.skipped_days ?? 0} skipped.`;
      showRestoreResult(msg, false);
      showToast(msg, "success");
      clearRestoreSelection();
      await fetchState({ silent: true });
    } catch (err) {
      showRestoreResult(isNetworkError(err) ? networkErrorMessage() : "Network error while restoring backup.", true);
    } finally {
      btn.disabled = false;
      btn.textContent = "Confirm Restore";
    }
  }

  /* Web Push Notifications */
  function isPushSupported() {
    return (
      typeof window !== "undefined" &&
      "Notification" in window &&
      "serviceWorker" in navigator &&
      "PushManager" in window
    );
  }

  function getBrowserPermission() {
    if (typeof window === "undefined" || !("Notification" in window)) return "unsupported";
    return Notification.permission;
  }

  async function loadNotificationData({ silent = false } = {}) {
    try {
      const [prefRes, subRes, histRes] = await Promise.all([
        apiFetch("/api/notifications/preferences"),
        apiFetch("/api/notifications/subscriptions"),
        apiFetch("/api/notifications/history"),
      ]);
      if (prefRes.ok) {
        const data = await prefRes.json();
        state.notifPrefs = data.preferences || null;
      }
      if (subRes.ok) {
        const data = await subRes.json();
        state.notifSubscriptions = Array.isArray(data.subscriptions) ? data.subscriptions : [];
      }
      if (histRes.ok) {
        const data = await histRes.json();
        state.notifHistory = Array.isArray(data.notifications) ? data.notifications : [];
      }
      renderNotificationsUI();
    } catch (_err) {
      if (!silent) showToast("Could not load notification settings.", "error");
    }
  }

  function renderNotificationsUI() {
    const prefs = state.notifPrefs || {
      enabled: false,
      effectively_enabled: false,
      reminder_time: "08:00",
      daily_reminder_enabled: true,
      missed_reminder_enabled: true,
      weekly_summary_enabled: true,
      monthly_report_enabled: true,
      achievement_enabled: true,
      browser_permission: getBrowserPermission(),
      active_subscriptions: 0,
    };

    const browserPerm = getBrowserPermission();
    const pushSupported = isPushSupported();
    const activeSubs = Number(prefs.active_subscriptions || state.notifSubscriptions.filter((s) => s.active !== false).length || 0);
    const trulyEnabled = Boolean(prefs.enabled && browserPerm === "granted" && activeSubs > 0 && prefs.effectively_enabled !== false);

    const overall = dom["notif-overall-pill"];
    overall.className = "status-pill";
    if (trulyEnabled) {
      overall.classList.add("status-pill--available");
      overall.textContent = "Enabled";
    } else if (browserPerm === "denied") {
      overall.classList.add("status-pill--denied");
      overall.textContent = "Blocked by Browser";
    } else {
      overall.classList.add("status-pill--pending");
      overall.textContent = "Disabled";
    }

    const permEl = dom["notif-browser-perm"];
    permEl.className = "status-pill";
    if (browserPerm === "granted") {
      permEl.classList.add("status-pill--available");
      permEl.textContent = "Granted";
    } else if (browserPerm === "denied") {
      permEl.classList.add("status-pill--denied");
      permEl.textContent = "Denied";
    } else if (browserPerm === "unsupported") {
      permEl.classList.add("status-pill--pending");
      permEl.textContent = "Unsupported";
    } else {
      permEl.classList.add("status-pill--amber");
      permEl.textContent = "Default";
    }

    const pushEl = dom["notif-push-status"];
    pushEl.className = "status-pill";
    if (!pushSupported) {
      pushEl.classList.add("status-pill--pending");
      pushEl.textContent = "Unsupported";
    } else if (activeSubs > 0) {
      pushEl.classList.add("status-pill--available");
      pushEl.textContent = "Active";
    } else {
      pushEl.classList.add("status-pill--pending");
      pushEl.textContent = "Inactive";
    }

    dom["notif-active-subs"].textContent = String(activeSubs);

    const warnBox = dom["notif-permission-warning"];
    const warnText = dom["notif-permission-warning-text"];
    if (!pushSupported) {
      warnText.textContent = "This browser does not support Service Worker Web Push notifications. You can still view reminders in Notification History below.";
      warnBox.hidden = false;
    } else if (browserPerm === "denied") {
      warnText.textContent = "Notifications are blocked in your browser settings. Allow Notifications for this site, then click Enable Notifications again.";
      warnBox.hidden = false;
    } else if (prefs.enabled && activeSubs === 0) {
      warnText.textContent = "Preferences are saved, but no active push subscription is registered on this browser. Click Enable Notifications to subscribe.";
      warnBox.hidden = false;
    } else {
      warnBox.hidden = true;
    }

    const masterBtn = dom["notif-master-btn"];
    masterBtn.disabled = !pushSupported && !trulyEnabled;
    if (trulyEnabled) {
      masterBtn.className = "btn btn-secondary";
      masterBtn.textContent = "Disable Notifications";
    } else {
      masterBtn.className = "btn btn-primary";
      masterBtn.textContent = "Enable Notifications";
    }

    const histCount = state.notifHistory.length;
    dom["notif-bell-badge"].textContent = histCount > 99 ? "99+" : String(histCount);
    dom["notif-bell-badge"].hidden = histCount === 0;
    dom["nav-notif-dot"].hidden = trulyEnabled || browserPerm === "denied";

    dom["notif-time-input"].value = prefs.reminder_time || "08:00";
    dom["pref-daily"].checked = Boolean(prefs.daily_reminder_enabled);
    dom["pref-missed"].checked = Boolean(prefs.missed_reminder_enabled);
    dom["pref-weekly"].checked = Boolean(prefs.weekly_summary_enabled);
    dom["pref-monthly"].checked = Boolean(prefs.monthly_report_enabled);
    dom["pref-achievement"].checked = Boolean(prefs.achievement_enabled);

    const devs = state.notifSubscriptions.filter((s) => s.active !== false);
    if (devs.length === 0) {
      dom["notif-devices-empty"].hidden = false;
      dom["notif-devices-list"].hidden = true;
      dom["notif-devices-list"].textContent = "";
    } else {
      dom["notif-devices-empty"].hidden = true;
      dom["notif-devices-list"].hidden = false;
      const ul = dom["notif-devices-list"];
      ul.textContent = "";
      for (const sub of devs) {
        const li = createEl("li", "device-item");
        const meta = createEl("div", "device-meta");
        let host = sub.endpoint || "Push Endpoint";
        try {
          host = new URL(sub.endpoint).host;
        } catch (_err) {
          // fallback raw
        }
        meta.appendChild(createEl("span", "device-host", host));
        const subText = sub.last_success_at
          ? `Last delivered ${formatTimestamp(sub.last_success_at)}`
          : `Added ${formatTimestamp(sub.created_at)}`;
        meta.appendChild(createEl("span", "device-sub", subText));
        const removeBtn = createEl("button", "btn btn-danger-ghost btn-sm", "Remove");
        removeBtn.type = "button";
        removeBtn.addEventListener("click", () => unsubscribeEndpoint(sub.endpoint));
        li.appendChild(meta);
        li.appendChild(removeBtn);
        ul.appendChild(li);
      }
    }

    dom["notif-history-count"].textContent = String(histCount);
    if (histCount === 0) {
      dom["notif-history-empty"].hidden = false;
      dom["notif-history-list"].hidden = true;
      dom["notif-history-list"].textContent = "";
    } else {
      dom["notif-history-empty"].hidden = true;
      dom["notif-history-list"].hidden = false;
      const ul = dom["notif-history-list"];
      ul.textContent = "";
      for (const item of state.notifHistory) {
        const li = createEl("li", "notif-hist-item");
        const top = createEl("div", "notif-hist-top");
        top.appendChild(createEl("span", "notif-hist-title", item.title || "365Vault"));
        const statusClass = item.status === "sent" ? "tx-badge--normal" : "tx-badge--strike";
        top.appendChild(createEl("span", `tx-badge ${statusClass}`, item.status || "logged"));
        li.appendChild(top);
        li.appendChild(createEl("p", "notif-hist-body", item.body || ""));
        li.appendChild(createEl("span", "notif-hist-time", formatTimestamp(item.created_at)));
        ul.appendChild(li);
      }
    }
  }

  function gatherPrefToggleValues() {
    return {
      reminder_time: dom["notif-time-input"].value || "08:00",
      timezone: "Asia/Kolkata",
      daily_reminder_enabled: dom["pref-daily"].checked,
      missed_reminder_enabled: dom["pref-missed"].checked,
      weekly_summary_enabled: dom["pref-weekly"].checked,
      monthly_report_enabled: dom["pref-monthly"].checked,
      achievement_enabled: dom["pref-achievement"].checked,
    };
  }

  async function handleEnableNotifications() {
    const btn = dom["notif-master-btn"];
    const currentlyEnabled = Boolean(
      state.notifPrefs &&
      state.notifPrefs.enabled &&
      getBrowserPermission() === "granted" &&
      Number(state.notifPrefs.active_subscriptions || 0) > 0
    );

    btn.disabled = true;
    try {
      if (currentlyEnabled) {
        const res = await apiFetch("/api/notifications/preferences", {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(Object.assign(gatherPrefToggleValues(), {
            enabled: false,
            browser_permission: getBrowserPermission(),
          })),
        });
        if (!res.ok) {
          const payload = await res.json().catch(() => ({}));
          showToast(payload.error || "Could not disable notifications.", "error");
        } else {
          showToast("Notifications disabled.", "success");
        }
        await loadNotificationData({ silent: true });
        return;
      }

      if (!isPushSupported()) {
        await apiFetch("/api/notifications/preferences", {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(Object.assign(gatherPrefToggleValues(), {
            enabled: false,
            browser_permission: "unsupported",
          })),
        });
        showToast("Web Push is not supported in this browser.", "warning");
        await loadNotificationData({ silent: true });
        return;
      }

      btn.textContent = "Requesting permission…";
      const permission = await Notification.requestPermission();
      if (permission !== "granted") {
        await apiFetch("/api/notifications/preferences", {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(Object.assign(gatherPrefToggleValues(), {
            enabled: false,
            browser_permission: permission,
          })),
        });
        showToast(
          permission === "denied"
            ? "Permission denied. Enable notifications in your browser's site settings."
            : "Notification permission was dismissed.",
          "warning"
        );
        await loadNotificationData({ silent: true });
        return;
      }

      btn.textContent = "Registering push service…";
      await navigator.serviceWorker.register("/sw.js", { scope: "/" });
      const readyReg = await navigator.serviceWorker.ready;

      const keyRes = await apiFetch("/api/notifications/vapid-public-key");
      const keyData = await keyRes.json().catch(() => ({}));
      if (!keyRes.ok || !keyData.public_key) {
        throw new Error(keyData.error || "Server VAPID public key is unavailable.");
      }

      let subscription = await readyReg.pushManager.getSubscription();
      if (!subscription) {
        subscription = await readyReg.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey: urlBase64ToUint8Array(keyData.public_key),
        });
      }

      const subJson = subscription.toJSON();
      const subSaveRes = await apiFetch("/api/notifications/subscribe", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          endpoint: subJson.endpoint,
          keys: subJson.keys,
          user_agent: navigator.userAgent,
        }),
      });
      if (!subSaveRes.ok) {
        const subErr = await subSaveRes.json().catch(() => ({}));
        throw new Error(subErr.error || "Failed to save push subscription on server.");
      }

      const prefRes = await apiFetch("/api/notifications/preferences", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(Object.assign(gatherPrefToggleValues(), {
          enabled: true,
          browser_permission: "granted",
        })),
      });
      if (!prefRes.ok) {
        const prefErr = await prefRes.json().catch(() => ({}));
        throw new Error(prefErr.error || "Failed to save notification preferences.");
      }

      showToast("Web Push notifications enabled!", "success");
      await loadNotificationData({ silent: true });
    } catch (err) {
      showToast(err && err.message ? err.message : "Could not enable Web Push notifications.", "error");
      await loadNotificationData({ silent: true });
    } finally {
      btn.disabled = false;
      renderNotificationsUI();
    }
  }

  async function handleSaveNotifPrefs(event) {
    event.preventDefault();
    const btn = dom["notif-save-btn"];
    btn.disabled = true;
    const browserPerm = getBrowserPermission();
    const keepEnabled = Boolean(state.notifPrefs && state.notifPrefs.enabled && browserPerm === "granted");
    try {
      const res = await apiFetch("/api/notifications/preferences", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(Object.assign(gatherPrefToggleValues(), {
          enabled: keepEnabled,
          browser_permission: browserPerm,
        })),
      });
      const payload = await res.json().catch(() => ({}));
      if (!res.ok || payload.ok === false) {
        showToast(payload.error || "Failed to save preferences.", "error");
        return;
      }
      showToast("Notification preferences saved.", "success");
      await loadNotificationData({ silent: true });
    } catch (_err) {
      showToast("Network error saving preferences.", "error");
    } finally {
      btn.disabled = false;
    }
  }

  async function handleSendTestNotification() {
    const btn = dom["notif-test-btn"];
    btn.disabled = true;
    try {
      const res = await apiFetch("/api/notifications/test", { method: "POST" });
      const payload = await res.json().catch(() => ({}));
      if (!res.ok || payload.ok === false) {
        showToast(payload.error || "Could not send test notification.", "error");
        return;
      }
      const status = payload.result && payload.result.status ? payload.result.status : "logged";
      if (status === "sent" || status === "partial") {
        showToast("Test notification sent to your subscribed device(s)!", "success");
      } else {
        showToast("Test notification logged (no active push subscription delivered).", "warning");
      }
      await loadNotificationData({ silent: true });
    } catch (_err) {
      showToast("Network error sending test notification.", "error");
    } finally {
      btn.disabled = false;
    }
  }

  async function unsubscribeEndpoint(endpoint) {
    try {
      const res = await apiFetch("/api/notifications/unsubscribe", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ endpoint }),
      });
      if (!res.ok) {
        showToast("Could not remove device subscription.", "error");
        return;
      }
      if (isPushSupported()) {
        const reg = await navigator.serviceWorker.getRegistration("/");
        if (reg) {
          const currentSub = await reg.pushManager.getSubscription();
          if (currentSub && currentSub.endpoint === endpoint) {
            await currentSub.unsubscribe();
          }
        }
      }
      showToast("Device unsubscribed from Web Push.", "success");
      await loadNotificationData({ silent: true });
    } catch (_err) {
      showToast("Error unsubscribing device.", "error");
    }
  }

  /* Day Action Modal & Strike Out Modal */
  function openDayModal(dayNumber) {
    const day = state.daysByNumber.get(dayNumber);
    if (!day) return;
    state.activeDayNumber = dayNumber;
    renderDayModal(dayNumber);
    dom["day-modal-backdrop"].hidden = false;
    dom["day-modal-close"].focus();
  }

  function renderDayModal(dayNumber) {
    const day = state.daysByNumber.get(dayNumber);
    if (!day) return;

    const isCompleted = day.status === "completed";
    const isStrike = isCompleted && day.save_type === "strike_out";
    const locked = isDayLocked(day);
    const lockReason = getDayLockReason(day);
    const busy = Boolean(state.inFlight);
    const isNormalInFlight = Boolean(state.inFlight && state.inFlight.dayNumber === dayNumber && state.inFlight.type === "normal");
    const strikeUsedReason = getStrikeDisabledReason();

    dom["day-modal-kicker"].textContent = isStrike ? "Strike Out Day" : isCompleted ? "Completed Day" : locked ? "Scheduled Day" : "Vault Day";
    dom["day-modal-title"].textContent = `Day ${day.day_number}`;
    dom["day-modal-date"].textContent = day.scheduled_date ? formatLongDate(day.scheduled_date) : "";
    dom["day-modal-scheduled"].textContent = day.scheduled_date || "—";
    dom["day-modal-target"].textContent = formatINR(day.target_amount);

    const statusEl = dom["day-modal-status"];
    statusEl.className = "status-pill";
    if (isStrike) {
      statusEl.classList.add("status-pill--completed");
      statusEl.textContent = "Struck Out";
    } else if (isCompleted) {
      statusEl.classList.add("status-pill--completed");
      statusEl.textContent = "Saved";
    } else if (locked) {
      statusEl.classList.add("status-pill--pending");
      statusEl.textContent = `Scheduled · ${formatShortDate(day.scheduled_date)}`;
    } else if (day.is_missed) {
      statusEl.classList.add("status-pill--amber");
      statusEl.textContent = "Missed · Pending";
    } else {
      statusEl.classList.add("status-pill--pending");
      statusEl.textContent = day.is_today ? "Today · Pending" : "Pending";
    }

    dom["day-modal-close"].disabled = busy;
    dom["day-modal-footer-close"].disabled = busy;

    if (!isCompleted) {
      dom["day-modal-pending-actions"].hidden = false;
      dom["day-modal-completed-summary"].hidden = true;

      if (locked) {
        dom["day-modal-lock-notice"].textContent = lockReason;
        dom["day-modal-lock-notice"].hidden = false;
        dom["day-modal-actions-helper"].hidden = true;
      } else {
        dom["day-modal-lock-notice"].hidden = true;
        dom["day-modal-actions-helper"].hidden = false;
      }

      dom["day-modal-normal-sub"].textContent = isNormalInFlight
        ? "Recording your Normal Save…"
        : locked ? lockReason : `Save exact target amount ${formatINR(day.target_amount)}`;
      dom["day-modal-normal-amount"].textContent = isNormalInFlight ? "Saving…" : formatINR(day.target_amount);
      dom["day-modal-normal-btn"].disabled = busy || locked;

      const strikeBtn = dom["day-modal-strike-btn"];
      strikeBtn.disabled = busy || locked || Boolean(strikeUsedReason);
      strikeBtn.setAttribute("aria-disabled", strikeBtn.disabled ? "true" : "false");

      if (strikeUsedReason) {
        dom["day-modal-strike-sub"].textContent = "Unavailable — one-time limit reached";
        dom["day-modal-strike-badge"].textContent = "Used";
        strikeBtn.title = strikeUsedReason;
        dom["day-modal-strike-hint"].textContent = `${strikeUsedReason}. Normal Save still works on unlocked pending days.`;
        dom["day-modal-strike-hint"].hidden = false;
      } else {
        dom["day-modal-strike-sub"].textContent = locked ? lockReason : "One-time custom amount save for this day";
        dom["day-modal-strike-badge"].textContent = locked ? "Upcoming" : "1× Power";
        strikeBtn.title = locked ? lockReason : `Open Strike Out confirmation for Day ${day.day_number}`;
        dom["day-modal-strike-hint"].hidden = true;
      }
    } else {
      dom["day-modal-pending-actions"].hidden = true;
      dom["day-modal-completed-summary"].hidden = false;
      dom["day-modal-completed-banner"].classList.toggle("completed-banner--strike", isStrike);
      dom["day-modal-completed-type-label"].textContent = isStrike ? "Struck Out" : "Normal Save";
      dom["day-modal-completed-saved"].textContent = formatINR(day.saved_amount);
      dom["day-modal-save-type"].textContent = isStrike ? "Strike Out" : "Normal Save";
      dom["day-modal-orig-target"].textContent = formatINR(day.target_amount);
      dom["day-modal-orig-target"].classList.toggle("detail-value--struck", isStrike);
      dom["day-modal-actual-saved"].textContent = formatINR(day.saved_amount);
      dom["day-modal-actual-saved"].classList.toggle("detail-value--accent", !isStrike);
      dom["day-modal-actual-saved"].classList.toggle("detail-value--strike", isStrike);
      dom["day-modal-completed-at"].textContent = formatTimestamp(day.completed_at);
    }
  }

  function closeDayModal({ restoreFocus = true } = {}) {
    if (state.inFlight) return;
    dom["day-modal-backdrop"].hidden = true;
    state.activeDayNumber = null;
    if (restoreFocus && state.lastTriggerEl && document.contains(state.lastTriggerEl)) {
      state.lastTriggerEl.focus();
    }
  }

  function validateStrikeAmount(rawValue) {
    const trimmed = String(rawValue ?? "").trim();
    if (!trimmed) return { valid: false, error: "Please enter a custom saving amount." };
    if (!/^\d+(?:\.\d+)?$/.test(trimmed)) return { valid: false, error: "Enter a valid positive number." };
    const parts = trimmed.split(".");
    if (parts.length === 2 && parts[1].length > 2) return { valid: false, error: "Amount can have at most 2 decimal places." };
    const amount = Number(trimmed);
    if (!Number.isFinite(amount) || amount <= 0) return { valid: false, error: "Amount must be greater than ₹0." };
    if (amount > MAX_STRIKE_AMOUNT) return { valid: false, error: `Amount cannot exceed ${formatINR(MAX_STRIKE_AMOUNT)}.` };
    return { valid: true, amount: Math.round(amount * 100) / 100 };
  }

  function openStrikeModal(dayNumber) {
    const day = state.daysByNumber.get(dayNumber);
    if (!day) return;
    if (day.status !== "pending") {
      showToast(`Day ${dayNumber} is already completed.`, "warning");
      return;
    }
    if (isDayLocked(day)) {
      showToast(getDayLockReason(day), "warning");
      return;
    }
    const disabledReason = getStrikeDisabledReason();
    if (disabledReason) {
      showToast(disabledReason, "warning");
      return;
    }

    state.strikeTargetDay = dayNumber;
    dom["strike-modal-title"].textContent = `Confirm Strike Out · Day ${dayNumber}`;
    dom["strike-preview-target"].textContent = formatINR(day.target_amount);
    dom["strike-amount-input"].value = "";
    dom["strike-preview-amount"].textContent = "—";
    setStrikeAmountError(null);
    updateStrikeModalControls();
    dom["strike-modal-backdrop"].hidden = false;
    window.setTimeout(() => dom["strike-amount-input"].focus(), 10);
  }

  function setStrikeAmountError(message) {
    const wrap = dom["strike-amount-input"].closest(".currency-input-wrap");
    if (message) {
      dom["strike-amount-error"].textContent = message;
      dom["strike-amount-error"].hidden = false;
      dom["strike-amount-input"].setAttribute("aria-invalid", "true");
      wrap.classList.add("is-invalid");
    } else {
      dom["strike-amount-error"].textContent = "";
      dom["strike-amount-error"].hidden = true;
      dom["strike-amount-input"].removeAttribute("aria-invalid");
      wrap.classList.remove("is-invalid");
    }
  }

  function updateStrikePreview() {
    const raw = dom["strike-amount-input"].value;
    if (!raw.trim()) {
      dom["strike-preview-amount"].textContent = "—";
      setStrikeAmountError(null);
      return;
    }
    const result = validateStrikeAmount(raw);
    if (result.valid) {
      dom["strike-preview-amount"].textContent = formatINR(result.amount);
      setStrikeAmountError(null);
    } else {
      dom["strike-preview-amount"].textContent = "—";
      setStrikeAmountError(result.error);
    }
  }

  function updateStrikeModalControls() {
    const busy = Boolean(state.inFlight && state.inFlight.type === "strike_out");
    const anyBusy = Boolean(state.inFlight);
    const usedReason = getStrikeDisabledReason();
    dom["strike-amount-input"].disabled = anyBusy || Boolean(usedReason);
    dom["strike-cancel-btn"].disabled = anyBusy;
    dom["strike-modal-close"].disabled = anyBusy;
    const confirmBtn = dom["strike-confirm-btn"];
    confirmBtn.disabled = anyBusy || Boolean(usedReason);
    confirmBtn.textContent = "";
    if (busy) {
      confirmBtn.appendChild(createEl("span", "spinner"));
      confirmBtn.appendChild(createEl("span", "", "Confirming…"));
    } else {
      confirmBtn.appendChild(createEl("span", "btn-label", "Confirm Strike Out"));
    }
    if (usedReason && !busy) setStrikeAmountError(usedReason);
  }

  function closeStrikeModal({ restoreFocus = true } = {}) {
    if (state.inFlight) return;
    dom["strike-modal-backdrop"].hidden = true;
    state.strikeTargetDay = null;
    setStrikeAmountError(null);
    if (restoreFocus && dom["day-modal-backdrop"].hidden && state.lastTriggerEl && document.contains(state.lastTriggerEl)) {
      state.lastTriggerEl.focus();
    }
  }

  /* Save Mutations */
  async function performNormalSave(dayNumber) {
    if (state.inFlight) return;
    const day = state.daysByNumber.get(dayNumber);
    if (!day || day.status !== "pending") return;
    if (isDayLocked(day)) {
      showToast(getDayLockReason(day), "warning");
      return;
    }

    const idempotencyKey = generateIdempotencyKey();
    state.inFlight = { dayNumber, type: "normal" };
    dom["refresh-btn"].disabled = true;
    setSyncStatus("busy", `Saving Day ${dayNumber}…`);
    renderAll();

    try {
      const response = await apiFetch(`/api/days/${dayNumber}/normal-save`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ idempotency_key: idempotencyKey }),
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok || payload.ok === false) {
        const msg = formatApiError(response, payload);
        showToast(msg, response.status === 409 || response.status === 403 ? "warning" : "error");
        if (response.status === 409 || response.status === 403) {
          await fetchState({ silent: true });
        }
        return;
      }

      applyMutationResponse(payload);
      showToast(
        `Day ${dayNumber} completed with Normal Save (${formatINR(payload.day ? payload.day.saved_amount : day.target_amount)}).`,
        "success"
      );
      state.inFlight = null;
      renderAll();
      await fetchState({ silent: true });
      await loadNotificationData({ silent: true });
      return;
    } catch (err) {
      showToast(
        isNetworkError(err) ? networkErrorMessage() : `Network error while saving Day ${dayNumber}. Please retry.`,
        "error"
      );
      setSyncStatus("error", "Request failed");
    } finally {
      state.inFlight = null;
      dom["refresh-btn"].disabled = false;
      renderAll();
      if (!dom["sync-status"].classList.contains("is-error")) {
        setSyncStatus("synced", "Vault synced");
      }
    }
  }

  async function performStrikeOut(dayNumber, amount) {
    if (state.inFlight) return;
    const idempotencyKey = generateIdempotencyKey();
    state.inFlight = { dayNumber, type: "strike_out" };
    dom["refresh-btn"].disabled = true;
    setSyncStatus("busy", `Striking out Day ${dayNumber}…`);
    updateStrikeModalControls();
    renderCalendarGrid();

    try {
      const response = await apiFetch(`/api/days/${dayNumber}/strike-out`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ amount, idempotency_key: idempotencyKey }),
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok || payload.ok === false) {
        const msg = formatApiError(response, payload);
        setStrikeAmountError(msg);
        showToast(msg, response.status === 409 || response.status === 403 ? "warning" : "error");
        if (response.status === 409 || response.status === 403) {
          await fetchState({ silent: true });
        }
        return;
      }

      applyMutationResponse(payload);
      const savedAmt = payload.day ? payload.day.saved_amount : amount;
      showToast(`Day ${dayNumber} struck out permanently with ${formatINR(savedAmt)}. Strike Out is now used.`, "success");
      state.inFlight = null;
      closeStrikeModal({ restoreFocus: false });
      renderAll();
      await fetchState({ silent: true });
      await loadNotificationData({ silent: true });
      return;
    } catch (err) {
      const msg = isNetworkError(err) ? networkErrorMessage() : `Network error during Strike Out for Day ${dayNumber}.`;
      setStrikeAmountError(msg);
      showToast(msg, "error");
      setSyncStatus("error", "Request failed");
    } finally {
      state.inFlight = null;
      dom["refresh-btn"].disabled = false;
      renderAll();
      if (!dom["sync-status"].classList.contains("is-error")) {
        setSyncStatus("synced", "Vault synced");
      }
    }
  }

  function jumpToDay(dayNumber, { openModal = false } = {}) {
    if (!Number.isInteger(dayNumber) || dayNumber < 1 || dayNumber > TOTAL_DAYS) {
      showToast("Enter a valid day number between 1 and 365.", "warning");
      return;
    }
    if (state.activeTab !== "calendar") switchTab("calendar");
    const filtered = getFilteredDays();
    if (!filtered.some((d) => d.day_number === dayNumber)) {
      state.filter = "all";
      state.monthFilter = "all";
      dom["month-select"].value = "all";
      renderFilterCounts();
      renderCalendarGrid();
    }
    const card = dom["calendar-grid"].querySelector(`.day-card[data-day="${dayNumber}"]`);
    if (card) {
      card.scrollIntoView({ behavior: "smooth", block: "center" });
      card.classList.remove("is-highlighted");
      void card.offsetWidth;
      card.classList.add("is-highlighted");
      if (state.highlightTimer) window.clearTimeout(state.highlightTimer);
      state.highlightTimer = window.setTimeout(() => card.classList.remove("is-highlighted"), 2000);
      if (openModal) {
        state.lastTriggerEl = card;
        openDayModal(dayNumber);
      } else {
        card.focus({ preventScroll: true });
      }
    }
  }

  /* Event Bindings */
  function bindEvents() {
    dom["theme-toggle-btn"].addEventListener("click", toggleTheme);

    // Name-Only Entry & Name Change
    dom["name-entry-form"].addEventListener("submit", handleNameEntrySubmit);
    dom["change-name-btn"].addEventListener("click", openChangeNameModal);
    dom["exit-btn"].addEventListener("click", handleExitToEntry);
    dom["name-modal-close"].addEventListener("click", closeChangeNameModal);
    dom["name-modal-cancel"].addEventListener("click", closeChangeNameModal);
    dom["name-modal-backdrop"].addEventListener("click", (e) => {
      if (e.target === dom["name-modal-backdrop"]) closeChangeNameModal();
    });
    dom["change-name-form"].addEventListener("submit", handleChangeNameSubmit);

    // Header
    dom["refresh-btn"].addEventListener("click", () => {
      if (state.inFlight) return;
      fetchState();
      loadNotificationData({ silent: true });
    });
    dom["notif-bell-btn"].addEventListener("click", () => switchTab("notifications"));
    dom["retry-load-btn"].addEventListener("click", () => {
      dom["load-error-banner"].hidden = true;
      dom["calendar-loading"].hidden = false;
      fetchState();
    });

    // Tabs
    for (const tab of dom.navTabs) {
      tab.addEventListener("click", () => {
        if (tab.dataset.tab) switchTab(tab.dataset.tab);
      });
    }

    // Calendar Filters
    for (const btn of dom.filterButtons) {
      btn.addEventListener("click", () => {
        const nextFilter = btn.dataset.filter;
        if (!nextFilter || nextFilter === state.filter) return;
        state.filter = nextFilter;
        renderFilterCounts();
        renderCalendarGrid();
      });
    }
    dom["month-select"].addEventListener("change", () => {
      state.monthFilter = dom["month-select"].value || "all";
      renderCalendarGrid();
    });
    dom["clear-filter-btn"].addEventListener("click", () => {
      state.filter = "all";
      state.monthFilter = "all";
      dom["month-select"].value = "all";
      renderFilterCounts();
      renderCalendarGrid();
    });
    dom["jump-form"].addEventListener("submit", (event) => {
      event.preventDefault();
      const raw = dom["jump-input"].value.trim();
      const num = Number(raw);
      if (!raw || !Number.isInteger(num) || num < 1 || num > TOTAL_DAYS) {
        showToast("Please enter a whole day number between 1 and 365.", "warning");
        dom["jump-input"].focus();
        return;
      }
      jumpToDay(num, { openModal: false });
    });

    // Reports & Exports
    dom["export-pdf-btn"].addEventListener("click", () => {
      downloadFile("/api/reports/export/pdf", "365vault-report.pdf", dom["export-pdf-btn"]);
    });
    dom["export-xlsx-btn"].addEventListener("click", () => {
      downloadFile("/api/reports/export/xlsx", "365vault-report.xlsx", dom["export-xlsx-btn"]);
    });

    // Transactions filters
    dom["tx-search-input"].addEventListener("input", () => {
      state.txSearch = dom["tx-search-input"].value;
      renderTransactionsTable();
    });
    for (const btn of dom.txFilterButtons) {
      btn.addEventListener("click", () => {
        state.txTypeFilter = btn.dataset.txFilter || "all";
        for (const b of dom.txFilterButtons) {
          const active = b === btn;
          b.classList.toggle("is-active", active);
          b.setAttribute("aria-selected", active ? "true" : "false");
        }
        renderTransactionsTable();
      });
    }

    // Backup & Restore
    dom["download-backup-btn"].addEventListener("click", () => {
      downloadFile("/api/backup", "365vault-backup.json", dom["download-backup-btn"]);
    });
    const dropzone = dom["restore-dropzone"];
    dropzone.addEventListener("click", () => dom["restore-file-input"].click());
    dropzone.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        dom["restore-file-input"].click();
      }
    });
    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.classList.add("is-dragover");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("is-dragover"));
    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("is-dragover");
      const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (file) handleRestoreFileSelected(file);
    });
    dom["restore-file-input"].addEventListener("change", () => {
      const file = dom["restore-file-input"].files && dom["restore-file-input"].files[0];
      if (file) handleRestoreFileSelected(file);
    });
    dom["restore-confirm-btn"].addEventListener("click", confirmRestore);
    dom["restore-cancel-btn"].addEventListener("click", clearRestoreSelection);

    // Notifications
    dom["notif-master-btn"].addEventListener("click", handleEnableNotifications);
    dom["notif-prefs-form"].addEventListener("submit", handleSaveNotifPrefs);
    dom["notif-test-btn"].addEventListener("click", handleSendTestNotification);

    // Modals
    dom["day-modal-close"].addEventListener("click", () => closeDayModal());
    dom["day-modal-footer-close"].addEventListener("click", () => closeDayModal());
    dom["day-modal-backdrop"].addEventListener("click", (e) => {
      if (e.target === dom["day-modal-backdrop"]) closeDayModal();
    });
    dom["day-modal-normal-btn"].addEventListener("click", () => {
      if (state.activeDayNumber !== null) performNormalSave(state.activeDayNumber);
    });
    dom["day-modal-strike-btn"].addEventListener("click", () => {
      if (state.activeDayNumber === null) return;
      const day = state.daysByNumber.get(state.activeDayNumber);
      if (!day || isDayLocked(day) || getStrikeDisabledReason()) return;
      openStrikeModal(state.activeDayNumber);
    });

    dom["strike-modal-close"].addEventListener("click", () => closeStrikeModal());
    dom["strike-cancel-btn"].addEventListener("click", () => closeStrikeModal());
    dom["strike-modal-backdrop"].addEventListener("click", (e) => {
      if (e.target === dom["strike-modal-backdrop"]) closeStrikeModal();
    });
    dom["strike-amount-input"].addEventListener("input", updateStrikePreview);
    dom["strike-form"].addEventListener("submit", (event) => {
      event.preventDefault();
      if (state.strikeTargetDay === null || state.inFlight) return;
      const disabledReason = getStrikeDisabledReason();
      if (disabledReason) {
        setStrikeAmountError(disabledReason);
        return;
      }
      const validation = validateStrikeAmount(dom["strike-amount-input"].value);
      if (!validation.valid) {
        setStrikeAmountError(validation.error);
        dom["strike-amount-input"].focus();
        return;
      }
      performStrikeOut(state.strikeTargetDay, validation.amount);
    });

    // Global Escape
    document.addEventListener("keydown", (event) => {
      if (event.key !== "Escape" || state.inFlight) return;
      if (!dom["strike-modal-backdrop"].hidden) {
        event.preventDefault();
        closeStrikeModal();
      } else if (!dom["name-modal-backdrop"].hidden) {
        event.preventDefault();
        closeChangeNameModal();
      } else if (!dom["day-modal-backdrop"].hidden) {
        event.preventDefault();
        closeDayModal();
      }
    });

    // Deep-link hash navigation from Web Push notification clicks (#notifications, #badges, #reports)
    window.addEventListener("hashchange", () => {
      if (!state.displayName) return;
      const hashTab = (window.location.hash || "").replace(/^#/, "").split("?")[0].trim().toLowerCase();
      if (VALID_TABS.includes(hashTab)) {
        switchTab(hashTab);
      }
    });
  }

  /* Bootstrap */
  async function init() {
    initTheme();
    cacheDom();
    bindEvents();

    await fetchChallenge();

    const storedName = getStoredDisplayName();
    if (storedName) {
      state.displayName = storedName;
      showAppView();
      await loadVaultData();
    } else {
      showEntryView();
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();


// SPDX-License-Identifier: MIT
  const BOOT = __STUDY_BOOTSTRAP_JSON__;
  const DAY = 86400;
  const PREFS_CACHE_KEY = "studyledger_ui_prefs_v1";
  const DEFAULT_UI_PREFS = {
    theme: "light",
    font_scale: "normal",
    density: "comfortable",
    reduce_motion: false,
    swipe_nav: true,
    show_fab: true,
    compact_banner: false,
    pass_threshold: 0.60,
    auto_confirm_on_pass: false,
    search_limit: 10,
    default_source_type: "ocr_board",
    default_lecture: "",
    device_name: "local-web",
    markdown_permanent_only: true,
    keep_ocr_thumbnail: true,
  };
  const THUMB_DATA_URL_RE = /^data:image\/(?:jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/;
  function isSafeThumbnailUrl(u) {
    return typeof u === "string" && u.length > 0 && u.length <= 131072 && THUMB_DATA_URL_RE.test(u);
  }
  const THEME_META_COLOR = {
    light: "#FFFFFF",
    dark: "#0F172A",
    sepia: "#FBF6EC",
    high_contrast: "#003380",
  };

  function esc(v) {
    return String(v == null ? "" : v)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function fmtDay(ts) {
    return "D+" + (ts / DAY).toFixed(1);
  }

  function mergePrefs(src) {
    const out = Object.assign({}, DEFAULT_UI_PREFS);
    if (src && typeof src === "object") {
      Object.keys(DEFAULT_UI_PREFS).forEach((k) => {
        if (src[k] !== undefined && src[k] !== null) out[k] = src[k];
      });
    }
    return out;
  }

  function loadCachedPrefs() {
    try {
      const raw = window.localStorage.getItem(PREFS_CACHE_KEY);
      if (raw) return mergePrefs(JSON.parse(raw));
    } catch (_e) {}
    return mergePrefs(DEFAULT_UI_PREFS);
  }

  function saveCachedPrefs(prefs) {
    try { window.localStorage.setItem(PREFS_CACHE_KEY, JSON.stringify(mergePrefs(prefs))); } catch (_e) {}
  }

  function applyPrefs(prefs) {
    const p = mergePrefs(prefs);
    const root = document.documentElement;
    root.setAttribute("data-theme", p.theme);
    root.setAttribute("data-font", p.font_scale);
    root.setAttribute("data-density", p.density);
    root.setAttribute("data-motion", p.reduce_motion ? "reduce" : "normal");
    const metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) metaTheme.setAttribute("content", THEME_META_COLOR[p.theme] || "#1B365D");
    const banner = document.getElementById("honesty-banner");
    if (banner) {
      banner.classList.toggle("compact", Boolean(p.compact_banner));
      if (!p.compact_banner) banner.classList.remove("expanded");
    }
    const fabCap = document.getElementById("fab-capture");
    if (fabCap) fabCap.hidden = !p.show_fab || StudyStore.route === "capture" || StudyStore.route === "settings";
  }

  function syncNavChrome() {
    document.querySelectorAll("[data-route]").forEach((btn) => {
      const isActive = btn.getAttribute("data-route") === StudyStore.route;
      btn.classList.toggle("active", isActive);
      if (isActive) btn.setAttribute("aria-current", "page");
      else btn.removeAttribute("aria-current");
    });
    const fabCap = document.getElementById("fab-capture");
    if (fabCap) fabCap.hidden = !StudyStore.prefs.show_fab || StudyStore.route === "capture" || StudyStore.route === "settings";
  }

  function runWithButtonLock(btn, fn) {
    if (btn && btn.dataset && btn.dataset.busy === "1") return Promise.resolve();
    if (btn) {
      if (btn.dataset) btn.dataset.busy = "1";
      btn.disabled = true;
    }
    return Promise.resolve()
      .then(fn)
      .finally(() => {
        if (btn && btn.isConnected) {
          if (btn.dataset) delete btn.dataset.busy;
          btn.disabled = false;
        }
      });
  }

  function guardFormSubmit(form, handler) {
    if (!form) return;
    form.onsubmit = async (ev) => {
      ev.preventDefault();
      if (form.dataset && form.dataset.submitting === "1") return;
      const submitBtn = form.querySelector('button[type="submit"]');
      if (form.dataset) form.dataset.submitting = "1";
      if (submitBtn) submitBtn.disabled = true;
      try {
        await handler(ev);
      } finally {
        if (form.isConnected) {
          if (form.dataset) delete form.dataset.submitting;
          if (submitBtn) submitBtn.disabled = false;
        }
      }
    };
  }

  let toastTimer = null;
  function showToast(msg, kind = "ok") {
    const el = document.getElementById("toast");
    if (!el) return;
    const tone = kind === "error" ? "error" : (kind === "warn" ? "warn" : "ok");
    el.textContent = msg;
    el.className = "toast " + tone;
    el.setAttribute("aria-live", tone === "error" ? "assertive" : "polite");
    el.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.hidden = true; }, 3200);
  }

  // --- StudyApi: centralized authenticated client ---
  const StudyApi = {
    headers() {
      return {
        "Content-Type": "application/json",
        "X-LM-Operator-Token": BOOT.operator_token,
      };
    },
    async fetchJson(url, opts, timeoutMs = 15000) {
      const hasAbort = typeof AbortController === "function";
      const ctrl = hasAbort ? new AbortController() : null;
      const timer = ctrl ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
      try {
        const res = await fetch(url, ctrl ? Object.assign({}, opts, { signal: ctrl.signal }) : opts);
        const data = await res.json();
        if (!res.ok || !data.ok) throw new Error(data.error || ("HTTP " + res.status));
        return data;
      } catch (err) {
        if (err && err.name === "AbortError") {
          throw new Error("请求超时（" + Math.round(timeoutMs / 1000) + "s），请检查网络或本地服务状态");
        }
        throw err;
      } finally {
        if (timer) clearTimeout(timer);
      }
    },
    async getState(course, lecture) {
      const qs = new URLSearchParams();
      if (course) qs.set("course", course);
      if (lecture) qs.set("lecture", lecture);
      return this.fetchJson("/api/study/state?" + qs.toString(), { headers: this.headers() }, 15000);
    },
    async post(path, body = {}) {
      const payload = Object.assign({
        course: StudyStore.course,
        lecture: StudyStore.lecture,
      }, body);
      const timeoutMs = path.endsWith("/smoke") ? 45000 : 15000;
      return this.fetchJson(path, {
        method: "POST",
        headers: this.headers(),
        body: JSON.stringify(payload),
      }, timeoutMs);
    },
  };

  // --- StudyStore: minimal reactive state ---
  const StudyStore = {
    route: "capture",
    course: BOOT.default_course,
    lecture: BOOT.default_lecture,
    prefs: BOOT.preferences ? mergePrefs(BOOT.preferences) : loadCachedPrefs(),
    state: null,
    selectedCardId: null,
    activeQuiz: null,
    lastQuizResult: null,
    ticketState: null,
    ticketTimer: null,
    lastSearchResult: null,
    lastGroundingResult: null,
    groundingClaimDraft: "",
    groundingBusy: false,
    lastErrataResult: null,
    relayExportText: "",
    syncBundleText: "",
    syncImportDraft: "",
    lastSyncExport: null,
    lastSyncPreview: null,
    lastSyncApply: null,
    syncConflictPolicy: "skip",
    syncBusy: false,
    syncPreviewFingerprint: "",
    evalSmokeResult: null,
    benchResult: null,
    benchPreset: "50,200",
    lastDraftResult: null,
    pendingThumbnailDataUrl: "",
    activeHints: [],
    pilotSmokeResult: null,
    lastPilotEnroll: null,
    armedEraseId: null,
    advancedToolsOpen: false,
    captureFormOpen: false,
    syncingOffline: false,
    showNewCourse: false,
    cardFilter: "all",
    cardSearch: "",
    editingTerm: null,
    reviewSession: { active: false, queue: [], missed: [], cursor: 0, completed: 0, passed: 0, newlyConfirmable: [], round: 1, gradedKey: "" },
    analytics: null,
    analyticsCourse: "",
    analyticsError: false,
    analyticsSeq: 0,
    refreshSeq: 0,
    ticketReqSeq: 0,
    prefPatchSeq: 0,
    thumbSeq: 0,
    listeners: [],
    subscribe(fn) { this.listeners.push(fn); },
    notify() { this.listeners.forEach((fn) => fn()); },
    resetReviewSession() {
      this.reviewSession = { active: false, queue: [], missed: [], cursor: 0, completed: 0, passed: 0, newlyConfirmable: [], round: 1, gradedKey: "" };
    },
    clearAnalyticsState() {
      this.analytics = null;
      this.analyticsCourse = "";
      this.analyticsError = false;
      this.analyticsSeq += 1;
    },
    async loadAnalytics(days = 84) {
      const seq = ++this.analyticsSeq;
      const courseAtStart = this.course;
      try {
        const qs = new URLSearchParams();
        if (courseAtStart) qs.set("course", courseAtStart);
        qs.set("days", String(days));
        const r = await StudyApi.fetchJson("/api/study/analytics?" + qs.toString(), { headers: StudyApi.headers() }, 15000);
        if (seq !== this.analyticsSeq || this.course !== courseAtStart) return null;
        this.analytics = r.result || null;
        this.analyticsCourse = courseAtStart;
        this.analyticsError = false;
        if (typeof refreshAnalyticsSlots === "function") refreshAnalyticsSlots();
        return this.analytics;
      } catch (_e) {
        if (seq === this.analyticsSeq && this.course === courseAtStart) {
          this.analyticsError = true;
          if (typeof refreshAnalyticsSlots === "function") refreshAnalyticsSlots();
        }
        return null;
      }
    },
    async refresh() {
      const seq = ++this.refreshSeq;
      const reqCourse = this.course;
      const reqLecture = this.lecture;
      this.armedEraseId = null;
      const nextState = await StudyApi.getState(reqCourse, reqLecture);
      if (seq !== this.refreshSeq || this.course !== reqCourse || this.lecture !== reqLecture) return;
      this.state = nextState;
      if (this.state.preferences) {
        this.prefs = mergePrefs(this.state.preferences);
        saveCachedPrefs(this.prefs);
      }
      applyPrefs(this.prefs);
      const alive = this.state.cards.filter((c) => !c.forgotten);
      if (!this.selectedCardId || !alive.some((c) => c.memory_id === this.selectedCardId)) {
        this.selectedCardId = alive.length ? alive[0].memory_id : null;
      }
      const isCurrent = (quiz) => alive.some((c) => c.memory_id === quiz.memory_id && c.version === quiz.version);
      if (this.lastQuizResult && !isCurrent(this.lastQuizResult)) this.lastQuizResult = null;
      if (this.activeQuiz && !isCurrent(this.activeQuiz)) {
        this.activeQuiz = null;
        this.activeHints = [];
      }
      if (this.ticketState && this.ticketState.memory_id && !alive.some((c) => c.memory_id === this.ticketState.memory_id)) {
        this.clearTicket();
      }
      this.notify();
      if (this.route === "ledger" || this.route === "review") {
        this.loadAnalytics(84);
      }
    },
    clearTicket() {
      this.ticketReqSeq += 1;
      if (this.ticketTimer) clearInterval(this.ticketTimer);
      this.ticketTimer = null;
      this.ticketState = null;
    },
  };

  async function savePrefPatch(patch, { rerender = true, toastMsg = null } = {}) {
    const seq = ++StudyStore.prefPatchSeq;
    const prev = Object.assign({}, StudyStore.prefs);
    StudyStore.prefs = mergePrefs(Object.assign({}, prev, patch));
    applyPrefs(StudyStore.prefs);
    saveCachedPrefs(StudyStore.prefs);
    try {
      const r = await StudyApi.post("/api/study/preferences", { preferences: patch });
      if (seq !== StudyStore.prefPatchSeq) return true;
      StudyStore.prefs = mergePrefs(r.result);
      applyPrefs(StudyStore.prefs);
      saveCachedPrefs(StudyStore.prefs);
      if (StudyStore.state) StudyStore.state.preferences = StudyStore.prefs;
      if (toastMsg) showToast(toastMsg);
      if (rerender) render();
      return true;
    } catch (e) {
      if (seq === StudyStore.prefPatchSeq) {
        StudyStore.prefs = prev;
        applyPrefs(prev);
        saveCachedPrefs(prev);
      }
      showToast("保存设置失败：" + e.message, "error");
      if (rerender && seq === StudyStore.prefPatchSeq) render();
      return false;
    }
  }

  // --- StudyRouter ---
  const ROUTES = ["capture", "correct", "review", "search", "ledger", "settings"];
  function parseRouteHash(hash) {
    const r = String(hash || "#capture").replace(/^#/, "");
    return ROUTES.includes(r) ? r : "";
  }
  const StudyRouter = {
    go(route) {
      if (!ROUTES.includes(route)) route = "capture";
      const changed = StudyStore.route !== route;
      StudyStore.route = route;
      StudyStore.armedEraseId = null;
      StudyStore.showNewCourse = false;
      if (window.location.hash !== "#" + route) {
        window.location.hash = "#" + route;
      }
      syncNavChrome();
      if (changed && typeof window.scrollTo === "function") {
        window.scrollTo({ top: 0, behavior: "auto" });
      }
      StudyStore.notify();
      if (StudyStore.state && (route === "ledger" || route === "review")) {
        StudyStore.loadAnalytics(84);
      }
    },
    init() {
      StudyStore.route = parseRouteHash(window.location.hash) || "capture";
      syncNavChrome();
      window.addEventListener("hashchange", () => {
        const r = parseRouteHash(window.location.hash);
        if (r && r !== StudyStore.route) {
          StudyStore.route = r;
          StudyStore.armedEraseId = null;
          StudyStore.showNewCourse = false;
          syncNavChrome();
          if (typeof window.scrollTo === "function") {
            window.scrollTo({ top: 0, behavior: "auto" });
          }
          StudyStore.notify();
          if (StudyStore.state && (r === "ledger" || r === "review")) {
            StudyStore.loadAnalytics(84);
          }
        }
      });
    },
  };

  // --- OfflineQueue: local draft-only queue (never stores tokens or ticket secrets) ---
  const OfflineQueue = {
    key(course) { return "studyledger_offline_queue_v1:" + (course || "default"); },
    list(course) {
      try {
        const raw = window.localStorage.getItem(this.key(course));
        const arr = raw ? JSON.parse(raw) : [];
        return Array.isArray(arr) ? arr : [];
      } catch (_e) { return []; }
    },
    save(course, items) {
      try { window.localStorage.setItem(this.key(course), JSON.stringify(items)); } catch (_e) {}
    },
    add(course, draft) {
      const items = this.list(course);
      items.push(Object.assign({}, draft, { queued_at: new Date().toISOString() }));
      this.save(course, items);
      return items.length;
    },
    clear(course) { this.save(course, []); },
  };


  // StudyNet: live online/offline status indicator for mobile use
  const StudyNet = {
    online: typeof navigator !== "undefined" ? navigator.onLine !== false : true,
    paint() {
      const el = document.getElementById("tb-net");
      if (!el) return;
      el.textContent = this.online ? "在线" : "离线模式 · 草稿暂存本机";
      el.className = "pill " + (this.online ? "ok" : "demo");
    },
    init() {
      window.addEventListener("online", () => { this.online = true; this.paint(); showToast("网络已恢复，可同步离线队列"); });
      window.addEventListener("offline", () => { this.online = false; this.paint(); showToast("当前处于离线状态，采集可暂存至本地队列", "warn"); });
      this.paint();
    },
  };

  function bindGlobalEvents() {

  // Global bindings
  const honestyBanner = document.getElementById("honesty-banner");
  if (honestyBanner) honestyBanner.addEventListener("click", () => {
    if (honestyBanner.classList.contains("compact") || window.innerWidth <= 768) {
      honestyBanner.classList.toggle("expanded");
    }
  });

  const fabCaptureBtn = document.getElementById("fab-capture");
  if (fabCaptureBtn) fabCaptureBtn.addEventListener("click", () => {
    StudyStore.captureFormOpen = true;
    StudyRouter.go("capture");
    setTimeout(() => {
      const el = document.getElementById("ingest-raw-text");
      if (el && el.focus) el.focus();
    }, 40);
  });

  // Passive horizontal touch-swipe navigation between main tabs (respects prefs.swipe_nav)
  let swipeStartX = 0;
  let swipeStartY = 0;
  let swipeValid = false;
  document.addEventListener("touchstart", (ev) => {
    if (!StudyStore.prefs.swipe_nav || !ev.touches || ev.touches.length !== 1) { swipeValid = false; return; }
    const tgt = ev.target;
    if (tgt && tgt.closest && tgt.closest(".table-wrap, input, textarea, select, button, pre, code, summary")) {
      swipeValid = false;
      return;
    }
    swipeValid = true;
    swipeStartX = ev.touches[0].clientX;
    swipeStartY = ev.touches[0].clientY;
  }, { passive: true });
  document.addEventListener("touchend", (ev) => {
    if (!swipeValid || !StudyStore.prefs.swipe_nav || !ev.changedTouches || !ev.changedTouches.length) return;
    swipeValid = false;
    const dx = ev.changedTouches[0].clientX - swipeStartX;
    const dy = ev.changedTouches[0].clientY - swipeStartY;
    if (Math.abs(dx) < 72 || Math.abs(dx) < Math.abs(dy) * 1.8) return;
    const curIdx = ROUTES.indexOf(StudyStore.route);
    if (curIdx < 0) return;
    const nextIdx = dx < 0 ? curIdx + 1 : curIdx - 1;
    if (nextIdx >= 0 && nextIdx < ROUTES.length) StudyRouter.go(ROUTES[nextIdx]);
  }, { passive: true });

  function clearGroundingState() {
    StudyStore.lastGroundingResult = null;
    StudyStore.groundingClaimDraft = "";
    StudyStore.groundingBusy = false;
  }

  function setGroundingBusy(busy) {
    StudyStore.groundingBusy = Boolean(busy);
    const btn = document.getElementById("btn-ground-claim");
    if (btn) btn.disabled = StudyStore.groundingBusy;
  }

  function normalizeGroundingClaim(raw) {
    const claim = String(raw || "").trim();
    if (!claim) throw new Error("请输入要核验的声明");
    if (claim.length > 2000) throw new Error("声明超过 2000 字上限");
    return claim;
  }

  function switchCourse(nextCourse) {
    const clean = String(nextCourse || "").trim();
    if (!clean) return;
    StudyStore.clearTicket();
    StudyStore.course = clean;
    StudyStore.selectedCardId = null;
    StudyStore.activeQuiz = null;
    StudyStore.lastQuizResult = null;
    StudyStore.activeHints = [];
    StudyStore.lastErrataResult = null;
    StudyStore.lastSearchResult = null;
    StudyStore.lastDraftResult = null;
    StudyStore.pendingThumbnailDataUrl = "";
    StudyStore.lastPilotEnroll = null;
    StudyStore.evalSmokeResult = null;
    StudyStore.cardSearch = "";
    StudyStore.editingTerm = null;
    StudyStore.relayExportText = "";
    StudyStore.pilotSmokeResult = null;
    StudyStore.armedEraseId = null;
    StudyStore.captureFormOpen = false;
    StudyStore.showNewCourse = false;
    StudyStore.thumbSeq += 1;
    StudyStore.resetReviewSession();
    StudyStore.clearAnalyticsState();
    clearGroundingState();
    clearSyncState();
    StudyStore.refresh().then(() => showToast("已切换课程作用域：" + clean)).catch((e) => showToast(e.message, "error"));
  }
  const selCourseGlobal = document.getElementById("sel-course");
  if (selCourseGlobal) selCourseGlobal.addEventListener("change", () => switchCourse(selCourseGlobal.value));
  const btnNewCourse = document.getElementById("btn-new-course");
  if (btnNewCourse) btnNewCourse.addEventListener("click", () => {
    StudyStore.showNewCourse = !StudyStore.showNewCourse;
    const ncBox = document.getElementById("new-course-box");
    if (ncBox) {
      ncBox.hidden = !StudyStore.showNewCourse;
      ncBox.style.display = StudyStore.showNewCourse ? "inline-flex" : "none";
      if (StudyStore.showNewCourse) {
        const inp = document.getElementById("input-new-course");
        if (inp) inp.focus();
      }
    }
  });
  const btnConfirmCourse = document.getElementById("btn-confirm-course");
  if (btnConfirmCourse) btnConfirmCourse.addEventListener("click", () => {
    const inp = document.getElementById("input-new-course");
    const val = inp ? inp.value.trim() : "";
    if (!val) { showToast("请输入课程编号（如 CS-NET-2026Fall）", "error"); return; }
    if (inp) inp.value = "";
    switchCourse(val);
  });
  const inpNewCourse = document.getElementById("input-new-course");
  if (inpNewCourse) inpNewCourse.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      if (btnConfirmCourse) btnConfirmCourse.click();
    } else if (ev.key === "Escape") {
      ev.preventDefault();
      StudyStore.showNewCourse = false;
      const ncBox = document.getElementById("new-course-box");
      if (ncBox) { ncBox.hidden = true; ncBox.style.display = "none"; }
    }
  });

  document.querySelectorAll("[data-route]").forEach((btn) => {
    btn.addEventListener("click", () => StudyRouter.go(btn.getAttribute("data-route")));
  });
  document.getElementById("btn-refresh").addEventListener("click", () => StudyStore.refresh().catch((e) => showToast(e.message, "error")));
  const btnSeedDemo = document.getElementById("btn-seed-demo");
  btnSeedDemo.addEventListener("click", () => runWithButtonLock(btnSeedDemo, async () => {
    try {
      const r = await StudyApi.post("/api/study/seed-demo", {});
      if (r.course && r.course !== StudyStore.course) {
        StudyStore.clearTicket();
        StudyStore.course = r.course;
        clearGroundingState();
        clearSyncState();
      }
      showToast(r.already_seeded ? "演示课程已在当前会话中加载" : "已加载《操作系统》演示数据（已显式标注）");
      await StudyStore.refresh();
    } catch (e) { showToast(e.message, "error"); }
  }));

  }

// SPDX-License-Identifier: MIT
  // --- Partial UI Helpers ---
  function renderDraftFeedbackHtml(draft) {
    if (!draft) return "";
    const matchedKeys = Array.isArray(draft.matched_glossary_keys) ? draft.matched_glossary_keys : [];
    const suspectSpans = Array.isArray(draft.suspect_ocr_spans) ? draft.suspect_ocr_spans : [];
    const redactionCount = draft.desensitization ? draft.desensitization.redaction_count : 0;
    const hasFixes = suspectSpans.some((sp) => sp.suggested);
    return `
      <div class="ticket-box" id="draft-feedback" style="margin-top:10px;">
        <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
          <span class="pill ok">来源：${esc(draft.draft_origin)}（无状态抽取）</span>
          <span class="pill ${redactionCount > 0 ? "demo" : "ok"}">已脱敏 ${esc(redactionCount)} 处敏感片段</span>
          ${matchedKeys.length ? `<span class="pill info">命中术语：${matchedKeys.map(esc).join("、")}</span>` : ""}
        </div>
        ${suspectSpans.length ? `
          <div class="banner-inline">
            <strong>疑似 OCR 错字/乱码提醒：</strong>
            ${suspectSpans.map((sp) => `<code>${esc(sp.span)}</code>${sp.suggested ? " → 建议核对为 <strong>" + esc(sp.suggested) + "</strong>" : ""}`).join("；")}
            ${hasFixes ? `<div class="btn-row" style="margin-top:8px;"><button type="button" class="btn teal sm" id="btn-apply-ocr-fix">一键应用 OCR 纠错建议</button></div>` : ""}
          </div>` : ""}
      </div>`;
  }

  function renderCardListItems(s) {
    const filterMode = StudyStore.cardFilter || "all";
    const kw = (StudyStore.cardSearch || "").trim().toLowerCase();
    const filteredCards = s.cards.filter((c) => {
      if (filterMode === "pending" && (c.forgotten || c.permanent)) return false;
      if (filterMode === "permanent" && (c.forgotten || !c.permanent)) return false;
      if (filterMode === "demo" && !c.is_demo) return false;
      if (kw) {
        const hay = [
          c.canonical_key, c.lecture_id, c.summary || "",
          c.source_ref || "", (c.key_concepts || []).join(" "),
        ].join(" ").toLowerCase();
        if (!hay.includes(kw)) return false;
      }
      return true;
    });
    if (!filteredCards.length) {
      return '<div class="raw-box muted" style="text-align:center;">当前筛选条件下暂无知识卡。可切换标签、清空搜索词，或点击顶部「演示课」载入样例。</div>';
    }
    return filteredCards.map((c) => {
      const stateCls = c.forgotten
        ? "is-forgotten"
        : (c.permanent ? "is-permanent" : (c.is_demo ? "is-demo" : "is-pending"));
      const badges = [];
      if (c.is_demo) badges.push('<span class="pill demo">演示数据</span>');
      if (c.forgotten) {
        badges.push(c.text_erased ? '<span class="pill danger">已物理擦除</span>' : '<span class="pill danger">已逻辑遗忘</span>');
      } else if (c.permanent) {
        badges.push('<span class="pill ok">已确认永久</span>');
      } else {
        badges.push('<span class="pill info">待巩固</span>');
      }
      if (c.source_type === "errata") badges.push('<span class="pill ok">勘误证据</span>');
      const conceptsHtml = (c.key_concepts && c.key_concepts.length && !c.text_erased)
        ? `<div class="concept-tags">${c.key_concepts.map((k) => `<span class="concept-tag">${esc(k)}</span>`).join("")}</div>`
        : "";
      return `
        <div class="note-item ${stateCls}">
          <div class="note-head">
            <span class="note-title">${esc(c.canonical_key)} <span class="muted" style="font-weight:500;">· ${esc(c.lecture_id)}</span></span>
            <div style="display:flex;gap:4px;flex-wrap:wrap;">${badges.join("")}</div>
          </div>
          <div class="note-body">${esc(c.summary || (c.text_erased ? "[原文与摘要已擦除]" : "[摘要已清空/衰减]"))}</div>
          ${conceptsHtml}
          <div class="note-sub" style="margin-top:6px;">
            来源：${esc(c.source_type)}${c.source_ref ? " (" + esc(c.source_ref) + ")" : ""} ·
            v${esc(c.version)} / srev=${esc(c.summary_revision)}
            ${c.has_sensitive_reflection ? " · 含敏感反思字段（需5秒票据）" : ""}
          </div>
          ${!c.forgotten ? `
            <div class="btn-row" style="margin-top:9px;justify-content:flex-end;">
              <button type="button" class="btn secondary sm" data-action="pick-correct" data-id="${esc(c.memory_id)}">双栏纠错</button>
              <button type="button" class="btn teal sm" data-action="pick-quiz" data-id="${esc(c.memory_id)}">护栏复习</button>
            </div>` : ""}
        </div>`;
    }).join("");
  }

  function bindCardActionButtons(scopeEl) {
    (scopeEl || document).querySelectorAll("[data-action='pick-correct'], [data-action='pick-quiz']").forEach((btn) => {
      btn.onclick = () => runWithButtonLock(btn, async () => {
        const act = btn.getAttribute("data-action");
        const id = btn.getAttribute("data-id");
        const courseAtStart = StudyStore.course;
        try {
          if (act === "pick-correct") {
            StudyStore.selectedCardId = id;
            StudyRouter.go("correct");
          } else if (act === "pick-quiz") {
            const r = await StudyApi.post("/api/study/quiz/start", { memory_id: id });
            if (StudyStore.course !== courseAtStart) return;
            StudyStore.resetReviewSession();
            StudyStore.activeQuiz = r.result;
            StudyStore.lastQuizResult = null;
            StudyStore.activeHints = [];
            StudyRouter.go("review");
            scrollQuizIntoViewMobile();
          }
        } catch (e) { showToast(e.message, "error"); }
      });
    });
  }

  function scrollQuizIntoViewMobile() {
    if (window.innerWidth <= 768) {
      setTimeout(() => {
        const ws = document.getElementById("quiz-workspace");
        if (ws && ws.scrollIntoView) ws.scrollIntoView({ behavior: StudyStore.prefs.reduce_motion ? "auto" : "smooth", block: "start" });
      }, 40);
    }
  }

  function bindApplyOcrFixButton() {
    const btn = document.getElementById("btn-apply-ocr-fix");
    if (!btn) return;
    btn.onclick = () => {
      const draft = StudyStore.lastDraftResult;
      const form = document.getElementById("form-capture");
      if (!draft || !form) return;
      const sumEl = form.querySelector('[name="summary"]');
      if (!sumEl) return;
      let val = sumEl.value;
      let fixed = 0;
      (draft.suspect_ocr_spans || []).forEach((sp) => {
        if (sp.span && sp.suggested && val.includes(sp.span)) {
          val = val.split(sp.span).join(sp.suggested);
          fixed += 1;
        }
      });
      sumEl.value = val;
      showToast(fixed > 0 ? `已应用 ${fixed} 处 OCR 纠错建议至摘要草稿` : "当前摘要中未检测到需替换的错字");
    };
  }

  // --- Views ---
  function renderCapture(s) {
    const activeCards = s.cards.filter((c) => !c.forgotten);
    const permanentCount = activeCards.filter((c) => c.permanent).length;
    const dueCount = s.due_reviews.length;
    const queued = OfflineQueue.list(StudyStore.course);
    const defaultLec = StudyStore.prefs.default_lecture || StudyStore.lecture;
    const defaultSrc = StudyStore.prefs.default_source_type || "ocr_board";
    const openForm = (typeof window === "undefined" || window.innerWidth > 768)
      || Boolean(StudyStore.captureFormOpen)
      || Boolean(StudyStore.lastDraftResult)
      || isSafeThumbnailUrl(StudyStore.pendingThumbnailDataUrl);

    const queueHtml = `
      <details class="card m-fold"${queued.length ? " open" : ""}>
        <summary>手机离线暂存队列（${queued.length} 条）</summary>
        <p class="muted" style="margin:0 0 6px;">仅缓存待同步笔记草稿至本机浏览器 <code>localStorage</code>，绝不存储操作者令牌或 5 秒票据内容。</p>
        ${queued.length ? `<div class="note-sub" style="margin:6px 0;">${queued.map((q, i) => `${i + 1}. ${esc(q.canonical_key || "未命名")} — ${esc(String(q.question || "").slice(0, 28))}`).join("<br>")}</div>` : ""}
        <div class="btn-row" style="margin-top:8px;">
          <button type="button" class="btn teal sm" id="btn-sync-offline" ${queued.length ? "" : "disabled"}>一键同步全部</button>
          <button type="button" class="btn secondary sm" id="btn-clear-offline" ${queued.length ? "" : "disabled"}>清空队列</button>
        </div>
      </details>`;

    const filterMode = StudyStore.cardFilter || "all";
    const cntAll = s.cards.length;
    const cntPending = s.cards.filter((c) => !c.forgotten && !c.permanent).length;
    const cntPerm = s.cards.filter((c) => !c.forgotten && c.permanent).length;
    const cntDemo = s.cards.filter((c) => c.is_demo).length;

    return `
      <div class="kpi-strip">
        <div class="kpi-card kpi-active">
          <div class="kpi-num">${activeCards.length}</div>
          <div class="kpi-label">有效知识卡</div>
        </div>
        <button type="button" class="kpi-card kpi-due is-link" data-jump-route="review" title="前往护栏复习台">
          <div class="kpi-num">${dueCount}</div>
          <div class="kpi-label">待复习 ›</div>
        </button>
        <div class="kpi-card kpi-perm">
          <div class="kpi-num">${permanentCount}</div>
          <div class="kpi-label">已钉永久</div>
        </div>
      </div>
      <div class="capture-grid">
        <div>
          <div class="card">
            <div class="card-head">
              <h2>快速采集工作台</h2>
              <span class="pill ok">零外部 API</span>
            </div>
            <p class="muted" style="margin:0;">拍照/语音或粘贴片段后自动本地脱敏（手机号、学号、密钥等）并标记疑似 OCR 错字。</p>
            <div class="quick-capture-grid" id="native-multimodal-bar">
              <button type="button" class="tile-btn" id="btn-native-camera-ocr">
                <span class="tile-ico"><svg viewBox="0 0 24 24"><path d="M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z"/><circle cx="12" cy="13" r="4"/></svg></span>
                <span>拍照 OCR</span>
              </button>
              <button type="button" class="tile-btn tile-teal" id="btn-native-gallery-ocr">
                <span class="tile-ico"><svg viewBox="0 0 24 24"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><path d="M21 15l-5-5L5 21"/></svg></span>
                <span>相册 OCR</span>
              </button>
              <button type="button" class="tile-btn tile-amber" id="btn-native-voice-asr">
                <span class="tile-ico"><svg viewBox="0 0 24 24"><path d="M12 1a3 3 0 0 0-3 3v8a3 3 0 0 0 6 0V4a3 3 0 0 0-3-3z"/><path d="M19 10v2a7 7 0 0 1-14 0v-2M12 19v4M8 23h8"/></svg></span>
                <span>语音转写</span>
              </button>
            </div>
            <label for="ingest-raw-text" style="margin-top:4px;">原始 OCR / 语音转写片段</label>
            <textarea id="ingest-raw-text" placeholder="例如：缺页中段发生时从磁盘调入页面；联系 13800138000"></textarea>
            <div class="btn-row" style="margin-top:9px;">
              <select id="ingest-source-type" style="width:auto;min-width:136px;flex:1;">
                <option value="ocr_board" ${defaultSrc === "ocr_board" ? "selected" : ""}>板书/PPT OCR</option>
                <option value="asr_voice" ${defaultSrc === "asr_voice" ? "selected" : ""}>课堂语音转写</option>
                <option value="manual_note" ${defaultSrc === "manual_note" ? "selected" : ""}>手写/文字批注</option>
              </select>
              <button type="button" class="btn teal" id="btn-extract-draft">脱敏抽取并回填</button>
            </div>
            <div id="draft-feedback-slot">${renderDraftFeedbackHtml(StudyStore.lastDraftResult)}</div>
          </div>

          <details id="capture-form-fold" class="card m-fold"${openForm ? " open" : ""}>
            <summary>结构化知识卡入库表单</summary>
            <p class="muted" style="margin:0 0 6px;">原文先落 <code>points</code>（防重放），再生成课程作用域内知识卡草稿。</p>
            <form id="form-capture">
              <div class="grid-2" style="gap:10px;">
                <div>
                  <label>课次 / 会话</label>
                  <input type="text" name="lecture" value="${esc(defaultLec)}" required>
                </div>
                <div>
                  <label>规范键 canonical_key</label>
                  <input type="text" name="canonical_key" placeholder="如：paging-thrashing" required>
                </div>
              </div>
              <label>提问 / 复习线索（护栏模式可见）</label>
              <input type="text" name="question" placeholder="如：什么是页面抖动？" required>
              <label>原始 OCR / 语音转写文本（留存溯源）</label>
              <textarea name="raw_transcript" placeholder="板书 OCR 或课堂转写原文…" required></textarea>
              <label>知识卡摘要草稿</label>
              <textarea name="summary" placeholder="提炼后的可检索摘要…" required></textarea>
              <label>核心得分要点（逗号分隔，用于主动回忆检验）</label>
              <input type="text" name="key_concepts" placeholder="如：工作集, 频繁换页, CPU利用率下降">
              <div class="grid-2" style="gap:10px;">
                <div>
                  <label>来源类型</label>
                  <select name="source_type">
                    <option value="ocr_board" ${defaultSrc === "ocr_board" ? "selected" : ""}>板书/PPT OCR</option>
                    <option value="asr_voice" ${defaultSrc === "asr_voice" ? "selected" : ""}>课堂语音转写</option>
                    <option value="manual_note" ${defaultSrc === "manual_note" ? "selected" : ""}>手写/文字批注</option>
                  </select>
                </div>
                <div>
                  <label>出处引用</label>
                  <input type="text" name="source_ref" placeholder="如：第9周 PPT P12">
                </div>
              </div>
              <div class="opt-box">
                <label style="margin-top:2px;">敏感个人反思（可选 · 查看时需 5 秒内存票据）</label>
                <input type="text" name="reflection" placeholder="如：上次作业这里常漏写边界条件">
                <label for="input-board-thumb">板书 / PPT 原图缩略图（可选 · 仅存本地旁路库；擦除同步销毁）</label>
                <input type="file" id="input-board-thumb" accept="image/jpeg,image/png,image/webp">
                <div id="capture-thumb-preview-slot">${isSafeThumbnailUrl(StudyStore.pendingThumbnailDataUrl) ? `<img class="thumb-preview" src="${esc(StudyStore.pendingThumbnailDataUrl)}" alt="待入库板书缩略图"><button type="button" class="btn secondary sm" id="btn-clear-board-thumb">移除缩略图</button>` : ""}</div>
              </div>
              <div class="btn-row">
                <button type="submit" class="btn">采集并入库</button>
                <button type="button" class="btn secondary" id="btn-queue-offline">暂存离线队列</button>
                <button type="reset" class="btn ghost sm">重置</button>
              </div>
            </form>
          </details>
          ${queueHtml}
        </div>

        <div class="card">
          <div class="card-head">
            <h2>课程知识卡</h2>
            <span class="pill mono">${esc(s.active_course)}</span>
          </div>
          <input type="text" id="input-card-search" value="${esc(StudyStore.cardSearch)}" placeholder="搜索规范键、摘要、课次或要点…" style="margin-bottom:10px;">
          <div class="chip-row" role="group" aria-label="知识卡筛选">
            <button type="button" class="chip ${filterMode === "all" ? "active" : ""}" data-filter="all" aria-pressed="${filterMode === "all" ? "true" : "false"}">全部 (${cntAll})</button>
            <button type="button" class="chip ${filterMode === "pending" ? "active" : ""}" data-filter="pending" aria-pressed="${filterMode === "pending" ? "true" : "false"}">待巩固 (${cntPending})</button>
            <button type="button" class="chip ${filterMode === "permanent" ? "active" : ""}" data-filter="permanent" aria-pressed="${filterMode === "permanent" ? "true" : "false"}">已永久 (${cntPerm})</button>
            <button type="button" class="chip ${filterMode === "demo" ? "active" : ""}" data-filter="demo" aria-pressed="${filterMode === "demo" ? "true" : "false"}">演示数据 (${cntDemo})</button>
          </div>
          <div id="cards-list-container">${renderCardListItems(s)}</div>
        </div>
      </div>`;
  }

  function renderCorrect(s) {
    const alive = s.cards.filter((c) => !c.forgotten);
    const cur = alive.find((c) => c.memory_id === StudyStore.selectedCardId) || alive[0];
    const opts = alive.map((c) =>
      `<option value="${esc(c.memory_id)}" ${cur && c.memory_id === cur.memory_id ? "selected" : ""}>${esc(c.canonical_key)} (${esc(c.lecture_id)}) v${esc(c.version)}</option>`
    ).join("");

    const logsHtml = s.correction_logs.length === 0
      ? '<p class="muted" style="margin:0;">暂无修订日志。</p>'
      : `<div class="table-wrap"><table><thead><tr><th>版本变化</th><th>字段</th><th>修改前</th><th>修改后</th><th>原因</th><th>保留 observed</th></tr></thead><tbody>` +
        s.correction_logs.map((l) =>
          `<tr><td class="mono">v${esc(l.old_version)}→v${esc(l.new_version)}</td><td class="mono">${esc(l.field_name)}</td><td>${esc(l.old_value)}</td><td>${esc(l.new_value)}</td><td>${esc(l.reason || "-")}</td><td>${l.observed_preserved ? "是" : "否"}</td></tr>`
        ).join("") + `</tbody></table></div>`;

    const errataBox = StudyStore.lastErrataResult ? (() => {
      const er = StudyStore.lastErrataResult;
      const prevs = er.previous_cards || [];
      const prevHtml = prevs.length
        ? prevs.map((pc) => `
            <div class="note-item" style="margin:6px 0;padding:10px;">
              <div class="note-sub">v${esc(pc.version)} · ${esc(pc.lecture_id)} · ${esc(pc.source_ref || pc.source_type)}</div>
              <div class="note-body">${esc(pc.summary || "[空]")}</div>
            </div>`).join("")
        : '<p class="muted">无历史同键旧笔记。</p>';
      const nc = er.errata_card;
      const ncLive = s.cards.find((c) => c.memory_id === nc.memory_id) || {};
      const ncSummary = ncLive.summary || nc.summary || "[空]";
      const ncSource = ncLive.source_ref || nc.source_ref || ncLive.source_type || nc.source_type || "errata";
      return `
        <div class="ticket-box" style="margin-top:12px;" id="errata-diff-box">
          <div style="margin-bottom:8px;display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
            <strong>勘误裁决结果</strong>
            <span class="pill ok">attested=${esc(er.attested)}</span>
            <span class="pill mono">evidence=${esc(er.evidence_key)}</span>
            <span class="pill ${er.overrode_previous ? "ok" : ""}">覆盖旧笔记=${er.overrode_previous ? "是（新证据胜出）" : "否"}</span>
          </div>
          <div class="grid-2">
            <div>
              <h3>旧版本（历史记录 / 已退位）</h3>
              ${prevHtml}
            </div>
            <div>
              <h3>新勘误版本（赢家 ID: <code class="mono">${esc(String(er.active_winner_id || "").slice(0, 8))}</code>）</h3>
              <div class="note-item errata-win" style="margin:6px 0;padding:10px;">
                <div class="note-sub">v${esc(nc.version)} · ${esc(nc.lecture_id)} · ${esc(ncSource)}</div>
                <div class="note-body"><strong>${esc(ncSummary)}</strong></div>
              </div>
            </div>
          </div>
        </div>`;
    })() : "";

    return `
      <div class="card">
        <div class="card-head">
          <h2>双栏对照纠错</h2>
          <span class="pill">points 原文 vs memories 知识卡</span>
        </div>
        ${!cur ? '<p class="muted" style="margin:0;">请先在「课程与采集」中录入至少一条知识卡。</p>' : `
          <label for="sel-correct-card" style="margin-top:2px;">选择待核对知识卡</label>
          <select id="sel-correct-card">${opts}</select>
          <div class="grid-2" style="margin-top:14px;">
            <div>
              <div class="card-head" style="margin-bottom:6px;">
                <h3>左栏 · 原始观测点</h3>
                <span class="pill">只读留证</span>
              </div>
              ${(!cur.text_erased && isSafeThumbnailUrl(cur.thumbnail_data_url)) ? `<details class="m-fold" open style="margin-bottom:8px;"><summary>原板书 / PPT 缩略图对照</summary><img class="thumb-preview" src="${esc(cur.thumbnail_data_url)}" alt="板书原图缩略图"></details>` : ""}
              <div class="raw-box"><strong>线索：</strong>${esc(cur.raw_question)}\n\n<strong>原文：</strong>${esc(cur.raw_answer)}\n\n<span class="muted">point_id=${esc(cur.point_id)} · 来源=${esc(cur.source_ref || cur.source_type)}</span></div>
            </div>
            <div>
              <div class="card-head" style="margin-bottom:6px;">
                <h3>右栏 · 修订结构化摘要</h3>
                <span class="pill ok">保留 observed</span>
              </div>
              <form id="form-correct">
                <input type="hidden" name="memory_id" value="${esc(cur.memory_id)}">
                <input type="hidden" name="version" value="${esc(cur.version)}">
                <label style="margin-top:2px;">当前摘要（v${esc(cur.version)} / srev=${esc(cur.summary_revision)}）</label>
                <textarea id="input-correct-summary" name="new_summary" data-orig="${esc(cur.summary || "")}" required>${esc(cur.summary || "")}</textarea>
                <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-top:7px;flex-wrap:wrap;">
                  <span class="pill" id="correct-diff-badge">未修改（${(cur.summary || "").length} 字）</span>
                  <button type="button" class="btn secondary sm" id="btn-reset-summary">恢复当前摘要</button>
                </div>
                <label for="correct-concepts">复习要点（随摘要修订）</label>
                <input id="correct-concepts" name="key_concepts" type="text"
                  value="${cur.concepts_auto ? "" : esc(cur.key_concepts.join(", "))}" placeholder="留空时从新摘要自动提取">
                <p class="note-sub" style="margin:6px 0 0;">多项用逗号分隔。摘要变更后保留历次成绩，重新从 1 天后复习，钉永久前需通过新版自测。</p>
                <label>修订原因（记入旁路审计日志）</label>
                <input type="text" name="reason" placeholder="如：修正 OCR 错字 缺页中段 -> 缺页中断">
                <div class="btn-row">
                  <button type="submit" class="btn">保存修正并保留业务时间</button>
                </div>
              </form>
            </div>
          </div>
        `}
      </div>

      <div class="card">
        <h2>提交勘误证据（确定性覆盖旧笔记）</h2>
        <p class="muted" style="margin:0 0 6px;">挂载同一 <code>canonical_key</code> 与更新的 <code>verified_at</code> 证据，由底层规则自动裁决胜出版本。</p>
        <form id="form-errata">
          <div class="grid-2" style="gap:10px;">
            <div>
              <label>冲突键 canonical_key</label>
              <input type="text" name="canonical_key" value="${cur ? esc(cur.canonical_key) : "tlb-lookup"}" required>
            </div>
            <div>
              <label>证据编号 evidence_key</label>
              <input type="text" name="evidence_key" value="errata-ppt-${Math.floor(Date.now() / 1000) % 10000}" required>
            </div>
          </div>
          <label>复习线索</label>
          <input type="text" name="question" placeholder="如：TLB 未命中时的正确处理步骤？" required>
          <label>勘误原文依据</label>
          <textarea name="raw_errata_text" placeholder="教师最新勘误 PPT 或教材修订版原文…" required></textarea>
          <label>勘误后的权威摘要</label>
          <input type="text" name="new_summary" placeholder="修正后的准确结论…" required>
          <div class="grid-2" style="gap:10px;">
            <div>
              <label>出处引用（可选）</label>
              <input type="text" name="source_ref" placeholder="如：第8周勘误 PPT P42">
            </div>
            <div>
              <label>核心得分要点（可选，逗号分隔）</label>
              <input type="text" name="key_concepts" placeholder="如：多级页表, 回填TLB">
            </div>
          </div>
          <div class="btn-row"><button type="submit" class="btn teal">提交勘误并作证裁决</button></div>
        </form>
        ${errataBox}
      </div>

      <div class="card">
        <h2>修订轨迹日志</h2>
        ${logsHtml}
      </div>`;
  }

  function renderReview(s) {
    const dueIds = new Set(s.due_reviews.map((d) => d.memory_id));
    const alive = s.cards.filter((c) => !c.forgotten && c.summary).slice().sort((a, b) => {
      const aDue = dueIds.has(a.memory_id) ? 0 : 1;
      const bDue = dueIds.has(b.memory_id) ? 0 : 1;
      if (aDue !== bDue) return aDue - bDue;
      const aPerm = a.permanent ? 1 : 0;
      const bPerm = b.permanent ? 1 : 0;
      return aPerm - bPerm;
    });
    const permCnt = alive.filter((c) => c.permanent).length;
    const masteryPct = alive.length ? Math.round((permCnt / alive.length) * 100) : 0;
    const thrPct = Math.round(Number(StudyStore.prefs.pass_threshold || 0.6) * 100);

    const dueHtml = alive.length === 0
      ? '<div class="raw-box muted" style="text-align:center;">暂无可复习的知识卡。</div>'
      : alive.map((c) => {
          const isDue = dueIds.has(c.memory_id);
          const stateCls = c.permanent ? "is-permanent" : (isDue ? "is-demo" : "is-pending");
          return `
            <div class="note-item ${stateCls}">
              <div class="note-head">
                <span class="note-title">${esc(c.canonical_key)} <span class="muted" style="font-weight:500;">· ${esc(c.lecture_id)}</span></span>
                <div style="display:flex;gap:4px;">
                  ${isDue ? '<span class="pill demo">到期复习</span>' : '<span class="pill">未到期</span>'}
                  ${c.permanent ? '<span class="pill ok">已永久</span>' : ""}
                </div>
              </div>
              <div class="note-sub">阶段：${c.schedule ? "第 " + (c.schedule.stage_index + 1) + " 阶" : "-"} · 已测 ${c.schedule ? c.schedule.attempt_count : 0} 次 · 通过 ${c.schedule ? c.schedule.pass_count : 0} 次</div>
              <div class="btn-row" style="margin-top:9px;justify-content:flex-end;">
                ${c.has_sensitive_reflection ? `<button type="button" class="btn secondary sm" data-action="open-ticket" data-id="${esc(c.memory_id)}" data-ver="${esc(c.version)}">5 秒票据看反思</button>` : ""}
                <button type="button" class="btn teal sm" data-action="start-quiz" data-id="${esc(c.memory_id)}">开始自测</button>
              </div>
            </div>`;
        }).join("");

    const q = StudyStore.activeQuiz;
    const qr = StudyStore.lastQuizResult;
    const t = StudyStore.ticketState;
    const rs = StudyStore.reviewSession;
    const inSession = Boolean(rs && rs.active);
    const inSessionSummary = inSession && rs.cursor >= rs.queue.length;
    const hasActiveStage = Boolean(q || qr || t || inSession);
    const reviewableIds = s.due_reviews
      .map((d) => d.memory_id)
      .filter((id) => alive.some((c) => c.memory_id === id));
    const fallbackIds = alive.filter((c) => !c.permanent).map((c) => c.memory_id);
    const sessionSeedCount = reviewableIds.length || fallbackIds.length;
    const sessionBarHtml = (inSession && !inSessionSummary) ? `
      <div class="session-bar" id="review-session-bar">
        <span class="session-bar-meta">第 ${rs.cursor + 1}/${rs.queue.length} 张 · 通过 ${rs.passed} · 错题 ${rs.missed.length}${rs.round > 1 ? ` · 第 ${rs.round} 轮重练` : ""}</span>
        <div class="session-bar-actions">
          <button type="button" class="btn secondary sm" id="btn-session-skip">跳过</button>
          <button type="button" class="btn ghost sm" id="btn-session-stop">结束</button>
        </div>
      </div>` : "";

    let quizPanel = '<div class="raw-box muted" style="text-align:center;padding:28px 14px;">从复习队列选择一张知识卡，或点击上方「开始连续刷卡」，开启护栏式主动回忆练习（作答前不剧透标准摘要）。</div>';
    if (inSessionSummary) {
      const confirmRows = (rs.newlyConfirmable || []).map((item) => {
        const live = s.cards.find((c) => c.memory_id === item.memory_id);
        if (!live || live.forgotten) return "";
        const isPerm = Boolean(live.permanent);
        return `
          <div class="note-item ${isPerm ? "is-permanent" : "errata-win"}" style="margin:6px 0;padding:10px 12px;display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
            <span class="note-title" style="font-size:13px;">${esc(live.canonical_key)} <span class="muted">v${esc(live.version)}</span></span>
            <button type="button" class="btn ${isPerm ? "secondary" : "teal"} sm" data-action="confirm-after-recall" data-id="${esc(live.memory_id)}" data-ver="${esc(live.version)}" ${isPerm ? "disabled" : ""}>${isPerm ? "已钉永久 ✓" : "钉为永久"}</button>
          </div>`;
      }).join("");
      quizPanel = `
        <div class="session-summary" id="review-session-summary">
          <div class="card-head" style="margin-bottom:6px;">
            <h3 style="margin:0;">本轮刷卡完成（第 ${rs.round} 轮）</h3>
            <span class="pill ok">完成 ${rs.completed} / ${rs.queue.length}</span>
          </div>
          <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px;">
            <span class="pill ok">通过 ${rs.passed} 张</span>
            <span class="pill ${rs.missed.length ? "demo" : "ok"}">错题 ${rs.missed.length} 张</span>
            <span class="pill info">可钉永久 ${rs.newlyConfirmable.length} 张</span>
          </div>
          ${confirmRows ? `<div style="margin-bottom:10px;"><div class="note-sub" style="font-weight:700;margin-bottom:4px;">本轮达标可确认永久卡片：</div>${confirmRows}</div>` : ""}
          <div class="btn-row" style="margin-top:8px;">
            ${rs.missed.length ? `<button type="button" class="btn teal" id="btn-session-retry-missed">重练错题（${rs.missed.length} 张）</button>` : ""}
            <button type="button" class="btn secondary" id="btn-session-stop">返回队列</button>
          </div>
        </div>`;
    } else if (q) {
      const hintsHtml = (StudyStore.activeHints || []).map((h) =>
        `<div class="note-item is-permanent" style="margin:6px 0;padding:9px 11px;"><span class="pill ok">L${esc(h.hint_level)}</span> ${esc(h.hint_text)}</div>`
      ).join("");
      quizPanel = sessionBarHtml + `
        <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px;">
          <span class="pill ok">教学护栏已开启（answer_hidden=true）</span>
          <span class="pill info">及格线 ${thrPct}%</span>
          ${StudyStore.prefs.auto_confirm_on_pass ? '<span class="pill demo">达标自动钉永久</span>' : ""}
        </div>
        <div class="raw-box"><strong>问题线索：</strong>${esc(q.recall_prompt)}\n\n<strong>无剧透提示（共 ${esc(q.concept_count)} 个要点）：</strong>\n${q.hints.map((h) => "• " + esc(h)).join("\n")}</div>
        <div class="btn-row" style="margin-top:10px;">
          <button type="button" class="btn secondary sm pill-btn" data-action="socratic-hint" data-id="${esc(q.memory_id)}" data-level="1">提示 L1</button>
          <button type="button" class="btn secondary sm pill-btn" data-action="socratic-hint" data-id="${esc(q.memory_id)}" data-level="2">结构 L2</button>
          <button type="button" class="btn secondary sm pill-btn" data-action="socratic-hint" data-id="${esc(q.memory_id)}" data-level="3">追问 L3</button>
        </div>
        <div id="socratic-hints-box" style="margin-top:6px;">${hintsHtml}</div>
        <form id="form-quiz-submit" style="margin-top:10px;">
          <input type="hidden" name="memory_id" value="${esc(q.memory_id)}">
          <input type="hidden" name="version" value="${esc(q.version)}">
          <label>用你自己的话作答（提交后按要点覆盖率评分并揭示标准摘要）</label>
          <textarea id="input-quiz-resp" name="response_text" placeholder="尝试回忆关键概念与处理流程…" required></textarea>
          <div class="btn-row">
            <button type="submit" class="btn teal">提交回忆并校对</button>
            <span class="shortcut-hint">快捷键：Ctrl / ⌘ + Enter</span>
          </div>
        </form>`;
    }
    if (qr && !inSessionSummary) {
      if (!q && inSession) quizPanel = sessionBarHtml;
      const pct = Math.max(0, Math.min(100, Math.round(qr.score * 100)));
      const hitTags = qr.matched_concepts.length
        ? qr.matched_concepts.map((x) => `<span class="concept-tag hit">✓ ${esc(x)}</span>`).join("")
        : '<span class="muted">无</span>';
      const missTags = qr.missing_concepts.length
        ? qr.missing_concepts.map((x) => `<span class="concept-tag miss">× ${esc(x)}</span>`).join("")
        : '<span class="muted">无</span>';
      const aliasTags = (Array.isArray(qr.glossary_matches) && qr.glossary_matches.length)
        ? qr.glossary_matches.map((g) => `<span class="concept-tag alias">${esc(g.concept)} ← ${esc(g.matched_alias)}</span>`).join("")
        : "";
      const isLastInSession = inSession && (rs.cursor + 1 >= rs.queue.length);
      quizPanel += `
        <div class="note-item ${qr.passed ? "errata-win" : "is-demo"}" style="margin-top:12px;">
          <div class="note-head">
            <span class="note-title">本次自测结果（${qr.passed ? "通过 ✓" : "未通过，需再练"}）</span>
            <span class="pill ${qr.passed ? "ok" : "demo"}" style="font-variant-numeric:tabular-nums;">${pct}%</span>
          </div>
          <div class="meter ${qr.passed ? "" : "warn"}"><div style="width:${pct}%"></div></div>
          <div class="note-sub">评分方式：${esc(qr.grader)} · 阈值：${Math.round(qr.pass_threshold * 100)}%${qr.confirmed ? " · 已自动钉为永久" : ""}</div>
          <div style="margin-top:8px;"><span class="note-sub"><strong>命中要点：</strong></span><div class="concept-tags">${hitTags}</div></div>
          ${aliasTags ? `<div style="margin-top:8px;"><span class="note-sub"><strong>术语等价命中：</strong></span><div class="concept-tags">${aliasTags}</div></div>` : ""}
          <div style="margin-top:8px;"><span class="note-sub"><strong>遗漏要点：</strong></span><div class="concept-tags">${missTags}</div></div>
          <p class="note-body" style="margin:10px 0 4px;"><strong>揭示完整摘要：</strong>${esc(qr.verified_summary || "[L1 摘要已剥离]")}</p>
          <div class="btn-row">
            <button type="button" class="btn ${qr.passed ? "teal" : "secondary"}" data-action="confirm-after-recall" data-id="${esc(qr.memory_id)}" data-ver="${esc(qr.version)}" ${qr.passed && !qr.confirmed ? "" : "disabled"}>
              ${qr.confirmed ? "已确认钉为永久 ✓" : (qr.passed ? "检验通过：钉为永久记忆" : "未通过检验，已拦截钉永久")}
            </button>
            ${inSession ? `<button type="button" class="btn" id="btn-session-next">${isLastInSession ? "查看本轮总结 ›" : "下一张 ›"}</button>` : ""}
            <span class="muted">下次复习间隔：+${esc(qr.schedule.next_interval_days)} 天</span>
          </div>
        </div>`;
    }

    const ticketHtml = t ? `
      <div class="ticket-box" id="ticket-box">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
          <strong>5 秒短时内存票据已兑现</strong>
          <span id="ticket-rem-pill" class="pill ${t.remaining > 1.5 ? "ok" : "danger"}">剩余 ${t.remaining.toFixed(1)}s 自动收回</span>
        </div>
        <div id="ticket-rem-meter" class="meter ${t.remaining > 1.5 ? "" : "danger"}"><div id="ticket-rem-bar" style="width:${Math.max(0, Math.min(100, (t.remaining / Math.max(1, t.totalTtl || 5)) * 100))}%"></div></div>
        <div class="raw-box" style="margin-top:8px;">${esc(JSON.stringify(t.values, null, 2))}</div>
      </div>` : "";

    return `
      <div class="hero-review">
        <div class="hero-review-top">
          <div>
            <div class="note-sub" style="font-weight:700;">课程掌握进度（1d / 3d / 7d 独立间隔调度）</div>
            <div style="margin-top:2px;font-size:13.5px;">已钉永久 <strong>${permCnt}</strong> / ${alive.length} 张 · 当前到期 <strong>${s.due_reviews.length}</strong> 张</div>
          </div>
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <span class="pill info">及格线 ${thrPct}%</span>
            <span class="hero-pct">${masteryPct}%</span>
            <button type="button" class="btn teal sm" id="btn-start-review-session" ${sessionSeedCount ? "" : "disabled"}>开始连续刷卡${sessionSeedCount ? `（${sessionSeedCount} 张）` : ""}</button>
          </div>
        </div>
        <div class="meter" style="margin:0;"><div style="width:${masteryPct}%"></div></div>
      </div>
      <div id="analytics-review-slot">${typeof renderReviewAnalyticsStrip === "function" ? renderReviewAnalyticsStrip() : ""}</div>

      <div class="review-grid${hasActiveStage ? " has-active-quiz" : ""}">
        <div class="card">
          <div class="card-head">
            <h2>复习队列</h2>
            <span class="pill demo">到期优先</span>
          </div>
          ${dueHtml}
        </div>
        <div class="card" id="quiz-workspace">
          <h2>护栏式主动回忆工作区</h2>
          ${quizPanel}
          ${ticketHtml}
        </div>
      </div>`;
  }

  function groundingVerdictClass(verdict) {
    if (verdict === "supported") return "ok";
    if (verdict === "contradicted") return "danger";
    if (verdict === "weakly_supported") return "demo";
    return "";
  }

  function renderGroundingEvidence(items, emptyText) {
    if (!items || !items.length) {
      return `<p class="muted">${esc(emptyText)}</p>`;
    }
    return items.map((item) => {
      const signals = Array.isArray(item.conflict_signals) ? item.conflict_signals : [];
      const terms = Array.isArray(item.matched_terms) ? item.matched_terms : [];
      return `
        <div class="note-item ${signals.length ? "is-forgotten" : "is-permanent"}" style="padding:10px 12px;">
          <div class="note-head">
            <div style="display:flex;gap:4px;flex-wrap:wrap;align-items:center;">
              <span class="pill ${signals.length ? "danger" : "ok"}">${esc(item.confirmed ? "已确认" : "未确认")}</span>
              <span class="pill">${esc(item.kind || "fact")}</span>
              <span class="pill info">${esc(item.support_score)}</span>
            </div>
            <span class="mono muted">${esc(item.memory_id)}</span>
          </div>
          <div class="note-body">${esc(item.summary || "[L1 摘要不可用]")}</div>
          ${terms.length ? `<div class="note-sub" style="margin-top:4px;">命中词：${terms.map(esc).join("、")}</div>` : ""}
          ${signals.length ? `<div class="note-sub" style="margin-top:4px;">冲突信号：${signals.map(esc).join("、")}</div>` : ""}
        </div>`;
    }).join("");
  }

  function renderGroundingCard() {
    const report = StudyStore.lastGroundingResult;
    let resultHtml = '<p class="muted" style="margin:10px 0 0;">粘贴课堂笔记或勘误声明后即可核验，全程只读，不改写主库。</p>';
    if (report) {
      const verdict = String(report.verdict || "ungrounded");
      const reasons = Array.isArray(report.reasons) ? report.reasons : [];
      resultHtml = `
        <div class="note-head" style="margin-top:12px;">
          <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
            <span class="pill ${groundingVerdictClass(verdict)}" id="grounding-verdict-pill">${esc(verdict)}</span>
            <span class="pill">置信度 ${esc(report.confidence)}</span>
            <span class="pill ok">只读核验</span>
          </div>
        </div>
        <div class="note-sub" style="margin:6px 0;">声明：${esc(report.claim || "")}</div>
        ${reasons.length ? `<div class="note-sub">依据：${reasons.map((r) => esc((r && (r.hint || r.code)) || "")).join("；")}</div>` : ""}
        <div class="grid-2" style="margin-top:10px;">
          <div>
            <h3>匹配证据（L1）</h3>
            ${renderGroundingEvidence(report.matches, "暂无匹配证据。")}
          </div>
          <div>
            <h3>矛盾证据（L1）</h3>
            ${renderGroundingEvidence(report.contradictions, "暂无矛盾证据。")}
          </div>
        </div>`;
    }
    return `
      <div class="card" id="card-ground-claim">
        <div class="card-head">
          <h2>声明核验（Grounding）</h2>
          <span class="pill ok">只读核验</span>
        </div>
        <p class="muted" style="margin:0 0 6px;">对照当前课程可见的 L1 记忆，给出 <code>supported</code> / <code>weakly_supported</code> / <code>contradicted</code> / <code>ungrounded</code>。不写入数据库，也不创建懒表。</p>
        <form id="form-ground-claim">
          <label for="input-ground-claim">学习笔记或勘误声明</label>
          <textarea id="input-ground-claim" name="claim" rows="3" maxlength="2000" placeholder="例如：TLB 未命中时先查内存多级页表，再将映射回填 TLB" required>${esc(StudyStore.groundingClaimDraft || "")}</textarea>
          <div class="btn-row">
            <button type="submit" class="btn teal" id="btn-ground-claim" ${StudyStore.groundingBusy ? "disabled" : ""}>核验声明</button>
          </div>
        </form>
        <div id="grounding-result-slot">${resultHtml}</div>
      </div>`;
  }

  function renderSearch(s) {
    const quickQueries = [];
    const seenQ = new Set();
    s.glossary_terms.forEach((t) => {
      [t.term].concat(t.aliases || []).forEach((w) => {
        const clean = String(w || "").trim();
        if (clean && !seenQ.has(clean.toLowerCase()) && quickQueries.length < 6) {
          seenQ.add(clean.toLowerCase());
          quickQueries.push(clean);
        }
      });
    });
    const quickChipsHtml = quickQueries.length
      ? `<div class="chip-row" style="margin-top:10px;margin-bottom:0;"><span class="muted" style="align-self:center;">快捷检索：</span>${quickQueries.map((w) => `<button type="button" class="chip" data-action="quick-search-term" data-query="${esc(w)}">${esc(w)}</button>`).join("")}</div>`
      : "";

    const et = StudyStore.editingTerm || {};
    const termsHtml = s.glossary_terms.length === 0
      ? '<p class="muted" style="margin:0;">暂无术语条目。</p>'
      : `<div class="table-wrap"><table class="glossary-table"><thead><tr><th>规范键</th><th>主术语</th><th>双语别名</th><th>操作</th></tr></thead><tbody>` +
        s.glossary_terms.map((t) =>
          `<tr><td class="mono">${esc(t.canonical_key)}</td><td><strong>${esc(t.term)}</strong></td><td>${t.aliases.map(esc).join("、")}</td><td><div style="display:flex;gap:4px;flex-wrap:wrap;"><button type="button" class="btn secondary sm" data-action="quick-search-term" data-query="${esc(t.term)}">检索</button><button type="button" class="btn secondary sm" data-action="edit-term" data-ck="${esc(t.canonical_key)}" data-course="${esc(t.course_id)}">编辑</button><button type="button" class="btn danger sm" data-action="del-term" data-ck="${esc(t.canonical_key)}" data-course="${esc(t.course_id)}">删除</button></div></td></tr>`
        ).join("") + `</tbody></table></div>`;

    let srHtml = "";
    if (StudyStore.lastSearchResult) {
      const d = StudyStore.lastSearchResult.direct;
      const h = StudyStore.lastSearchResult.hybrid;
      const rowHtml = (list, showVia) => list.length === 0
        ? '<p class="muted">无命中。</p>'
        : list.map((x) => `
          <div class="note-item ${x.level === "L1" ? "is-demo" : "is-permanent"}" style="padding:10px 12px;">
            <div class="note-head">
              <span class="pill ${x.level === "L1" ? "demo" : "ok"}">${esc(x.level)} · ${esc(x.score)}</span>
              ${showVia ? `<span class="pill info">${esc(x.matched_via)}</span>` : ""}
            </div>
            <div class="note-body">${x.summary_redacted_l1 ? '<span class="pill demo">L1 摘要已按契约剥离 (summary=null)</span>' : esc(x.summary)}</div>
            ${showVia && x.matched_terms && x.matched_terms.length ? `<div class="note-sub" style="margin-top:4px;">命中共现术语：${x.matched_terms.map(esc).join("、")}</div>` : ""}
          </div>`).join("");
      srHtml = `
        <hr class="section-divider">
        <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-bottom:10px;">
          <span class="pill">展开词：<code>${h.expanded_queries.map(esc).join(" | ")}</code></span>
          <span class="pill ok">原生 ${h.direct_hit_count} 条</span>
          <span class="pill info">扩展新增 ${h.expanded_only_count} 条</span>
          <span class="pill">上限 ${esc(StudyStore.prefs.search_limit)}</span>
        </div>
        <div class="grid-2">
          <div><h3>原生词法检索（direct）</h3>${rowHtml(d.hits, false)}</div>
          <div><h3>术语混合检索（hybrid）</h3>${rowHtml(h.hits, true)}</div>
        </div>`;
    }

    return `
      <div class="card">
        <div class="card-head">
          <h2>原生 vs 术语扩展混合检索对比</h2>
          <span class="pill info">双语别名召回</span>
        </div>
        <form id="form-search">
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <input type="text" id="input-search-query" name="query" placeholder="试试搜：快表 或 Virtual Memory" style="flex:1;min-width:200px;" required>
            <button type="submit" class="btn">执行对比检索</button>
          </div>
        </form>
        ${quickChipsHtml}
        ${srHtml}
      </div>
      ${renderGroundingCard()}
      <div class="glossary-grid">
        <div class="card">
          <h2>新增 / 更新课程术语</h2>
          <form id="form-term">
            <label>规范键 canonical_key</label>
            <input type="text" name="canonical_key" value="${esc(et.canonical_key || "")}" placeholder="如：deadlock" required>
            <label>主术语 term</label>
            <input type="text" name="term" value="${esc(et.term || "")}" placeholder="如：死锁" required>
            <label>双语/同义别名（逗号分隔）</label>
            <input type="text" name="aliases" value="${esc(Array.isArray(et.aliases) ? et.aliases.join(", ") : "")}" placeholder="如：Deadlock, 相互等待, 银行家算法">
            <label>简短释义提示</label>
            <input type="text" name="definition_hint" value="${esc(et.definition_hint || "")}" placeholder="可选">
            <div class="btn-row">
              <button type="submit" class="btn teal">保存术语</button>
              ${et.canonical_key ? '<button type="button" class="btn secondary sm" id="btn-cancel-edit-term">取消编辑</button>' : ""}
            </div>
          </form>
        </div>
        <div class="card">
          <h2>课程术语表</h2>
          ${termsHtml}
        </div>
      </div>`;
  }

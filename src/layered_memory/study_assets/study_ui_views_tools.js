// SPDX-License-Identifier: MIT
  const SYNC_BUNDLE_MAX_BYTES = 1048576;

  function utf8ByteLength(text) {
    if (typeof TextEncoder === "function") {
      return new TextEncoder().encode(String(text || "")).length;
    }
    return unescape(encodeURIComponent(String(text || ""))).length;
  }

  function syncImportFingerprint(text) {
    return String(StudyStore.course || "") + "\n" + String(text || "");
  }

  function invalidateSyncPreview() {
    StudyStore.lastSyncPreview = null;
    StudyStore.lastSyncApply = null;
    StudyStore.syncPreviewFingerprint = "";
    const pills = document.getElementById("sync-preview-pills");
    if (pills) pills.remove();
    const table = document.querySelector("#card-sync-bundle .table-wrap");
    if (table) table.remove();
    const applySummary = document.getElementById("sync-apply-summary");
    if (applySummary) applySummary.remove();
  }

  function clearSyncState() {
    StudyStore.syncBundleText = "";
    StudyStore.syncImportDraft = "";
    StudyStore.lastSyncExport = null;
    StudyStore.lastSyncPreview = null;
    StudyStore.lastSyncApply = null;
    StudyStore.syncConflictPolicy = "skip";
    StudyStore.syncPreviewFingerprint = "";
  }

  function setSyncBusy(busy) {
    StudyStore.syncBusy = Boolean(busy);
    ["btn-export-sync-bundle", "btn-copy-sync-bundle", "btn-upload-sync-file",
     "btn-preview-sync-bundle", "btn-apply-sync-bundle"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.disabled = StudyStore.syncBusy;
    });
  }

  function renderSyncBundleCard() {
    const exported = StudyStore.lastSyncExport;
    const preview = StudyStore.lastSyncPreview;
    const applied = StudyStore.lastSyncApply;
    const policy = StudyStore.syncConflictPolicy || "skip";
    const shaPrefix = exported && exported.sha256 ? String(exported.sha256).slice(0, 12) : "";
    const counts = preview && preview.counts ? preview.counts : null;
    const previewItems = preview && Array.isArray(preview.items) ? preview.items : [];
    const exportMeta = exported
      ? `<div class="note-head" style="margin:8px 0;">
           <span class="pill ok">已导出 ${esc(exported.item_count)} 条</span>
           <span class="pill mono">SHA-256 ${esc(shaPrefix)}…</span>
           <span class="pill">只读导出</span>
         </div>`
      : '<p class="muted">导出当前课程可见的 L1 记忆为带 SHA-256 校验的离线 JSON 包，不改写数据库。</p>';
    const previewPills = counts
      ? `<div class="note-head" style="margin:8px 0;" id="sync-preview-pills">
           <span class="pill ok">new ${esc(counts.new)}</span>
           <span class="pill">identical ${esc(counts.identical)}</span>
           <span class="pill ${Number(counts.conflict) > 0 ? "danger" : ""}">conflict ${esc(counts.conflict)}</span>
           <span class="pill">只读预览</span>
         </div>`
      : "";
    const previewRows = previewItems.length
      ? `<div class="table-wrap" style="margin-top:8px;"><table>
           <thead><tr><th>键</th><th>状态</th><th>摘要</th><th>本地永久</th></tr></thead>
           <tbody>${previewItems.map((row) => `<tr>
             <td class="mono">${esc(row.key || row.topic || "")}</td>
             <td>${esc(row.status)}</td>
             <td>${esc(row.summary || "")}</td>
             <td>${esc(row.local_permanent ? "是" : "否")}</td>
           </tr>`).join("")}</tbody>
         </table></div>`
      : "";
    const applyMeta = applied
      ? `<div class="note-head" style="margin:8px 0;" id="sync-apply-summary">
           <span class="pill ok">写入 ${esc(applied.writes)}</span>
           <span class="pill">新建 ${esc(applied.created)}</span>
           <span class="pill">跳过 ${esc(applied.skipped)}</span>
           <span class="pill ${Number(applied.protected_permanent) > 0 ? "danger" : ""}">保护永久 ${esc(applied.protected_permanent)}</span>
           <span class="pill">策略 ${esc(applied.conflict_policy || policy)}</span>
         </div>`
      : "";
    return `
      <div class="card" id="card-sync-bundle">
        <div class="card-head">
          <h2>手机↔电脑离线同步包（Sync Bundle）</h2>
          <span class="pill ok">SHA-256 校验</span>
        </div>
        <p class="muted" style="margin:0 0 10px;">在手机与电脑之间传递 Schema v4 L1 记忆。导出与预览只读；导入幂等，永不覆盖已确认/永久的本地记忆。</p>
        <div class="btn-group-box">
          <div class="btn-group-label">导出本机同步包</div>
          <div class="btn-row" style="margin-top:0;margin-bottom:8px;">
            <button type="button" class="btn teal sm" id="btn-export-sync-bundle" ${StudyStore.syncBusy ? "disabled" : ""}>导出同步包 (.json)</button>
            <button type="button" class="btn secondary sm" id="btn-copy-sync-bundle" ${StudyStore.syncBusy ? "disabled" : ""}>复制同步包</button>
          </div>
          ${exportMeta}
          <textarea id="sync-export-json" class="code-area" placeholder="点击「导出同步包」生成 JSON，可下载或复制到另一台设备…">${esc(StudyStore.syncBundleText || "")}</textarea>
        </div>
        <div class="btn-group-box" style="margin-bottom:0;">
          <div class="btn-group-label">导入对端同步包</div>
          <div class="btn-row" style="margin-top:0;margin-bottom:8px;">
            <button type="button" class="btn secondary sm" id="btn-upload-sync-file" ${StudyStore.syncBusy ? "disabled" : ""}>选择 JSON 文件</button>
            <input type="file" id="sync-file-input" accept=".json,application/json" hidden>
            <label class="inline-chk" for="sync-conflict-policy">冲突策略
              <select id="sync-conflict-policy">
                <option value="skip" ${policy === "skip" ? "selected" : ""}>skip（跳过冲突）</option>
                <option value="keep_local" ${policy === "keep_local" ? "selected" : ""}>keep_local（保留本地）</option>
                <option value="record_as_point" ${policy === "record_as_point" ? "selected" : ""}>record_as_point（记为观察点）</option>
              </select>
            </label>
          </div>
          <textarea id="sync-import-json" class="code-area" placeholder="粘贴对端导出的同步包 JSON…">${esc(StudyStore.syncImportDraft || "")}</textarea>
          <div class="btn-row">
            <button type="button" class="btn secondary" id="btn-preview-sync-bundle" ${StudyStore.syncBusy ? "disabled" : ""}>预览差异（只读）</button>
            <button type="button" class="btn teal" id="btn-apply-sync-bundle" ${StudyStore.syncBusy ? "disabled" : ""}>安全导入（幂等）</button>
          </div>
          ${previewPills}
          ${previewRows}
          ${applyMeta}
        </div>
      </div>`;
  }

  function heatmapLevel(attempts) {
    const n = Number(attempts || 0);
    if (n <= 0) return 0;
    if (n === 1) return 1;
    if (n <= 3) return 2;
    if (n <= 5) return 3;
    return 4;
  }

  function currentAnalytics() {
    if (!StudyStore.analytics || StudyStore.analyticsCourse !== StudyStore.course) return null;
    return StudyStore.analytics;
  }

  function renderAnalyticsCard() {
    const a = currentAnalytics();
    if (!a) {
      if (StudyStore.analyticsError) return "";
      return `
        <div class="card" id="card-analytics-heatmap">
          <div class="card-head">
            <h2>12 周学习热力图与薄弱要点</h2>
            <span class="pill">只读统计</span>
          </div>
          <p class="muted" style="margin:0;">正在读取当前课程离线复习统计…</p>
        </div>`;
    }
    const passRateText = (a.pass_rate === null || a.pass_rate === undefined)
      ? "暂无"
      : `${Math.round(Number(a.pass_rate) * 100)}%`;
    const daily = Array.isArray(a.daily_counts) ? a.daily_counts : [];
    const cellsHtml = daily.map((d) => {
      const lvl = heatmapLevel(d.attempts);
      const label = `${d.day_label}：${d.attempts} 次练习（通过 ${d.passed} 次）`;
      return `<span class="heatmap-cell hm-lvl-${lvl}" title="${esc(label)}" aria-label="${esc(label)}"></span>`;
    }).join("");
    const weak = Array.isArray(a.weak_concepts) ? a.weak_concepts : [];
    const weakHtml = weak.length
      ? `<div class="chip-row" style="margin:6px 0 0;">${weak.map((w) =>
          `<button type="button" class="chip chip-weak" data-action="practice-weak" data-id="${esc(w.sample_memory_id)}" title="前往复习 ${esc(w.sample_canonical_key || "")}">${esc(w.concept)} ×${esc(w.miss_count)}</button>`
        ).join("")}</div>`
      : '<p class="muted" style="margin:4px 0 0;">暂无高频遗漏要点，继续保持！</p>';
    const lectures = Array.isArray(a.lecture_breakdown) ? a.lecture_breakdown : [];
    const lectureHtml = lectures.length
      ? `<div class="section-sub">课次掌握分布</div>
         <div class="table-wrap"><table><thead><tr><th>课次</th><th>卡片数</th><th>已永久</th><th>待复习</th></tr></thead><tbody>
         ${lectures.map((lc) => `<tr><td class="mono">${esc(lc.lecture_id)}</td><td>${esc(lc.total)}</td><td>${esc(lc.permanent)}</td><td>${esc(lc.due)}</td></tr>`).join("")}
         </tbody></table></div>`
      : "";
    return `
      <div class="card" id="card-analytics-heatmap">
        <div class="card-head">
          <h2>12 周学习热力图与薄弱要点</h2>
          <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
            <span class="pill ok">连续 ${esc(a.streak_days)} 天</span>
            <span class="pill info">通过率 ${esc(passRateText)}</span>
            <span class="pill">共 ${esc(a.total_attempts)} 次</span>
          </div>
        </div>
        <div class="heatmap-scroll" role="img" aria-label="近 ${esc(a.days)} 天学习活跃度热力图">
          <div class="heatmap-grid">${cellsHtml}</div>
        </div>
        <div class="heatmap-legend">
          <span>少</span>
          <span class="heatmap-cell"></span>
          <span class="heatmap-cell hm-lvl-1"></span>
          <span class="heatmap-cell hm-lvl-2"></span>
          <span class="heatmap-cell hm-lvl-3"></span>
          <span class="heatmap-cell hm-lvl-4"></span>
          <span>多</span>
        </div>
        <div class="section-sub">Top-5 高频遗漏要点（点击直接重练）</div>
        ${weakHtml}
        ${lectureHtml}
      </div>`;
  }

  function renderReviewAnalyticsStrip() {
    const a = currentAnalytics();
    if (!a) return "";
    const weak = Array.isArray(a.weak_concepts) ? a.weak_concepts : [];
    if (!a.total_attempts && !weak.length) return "";
    const passRateText = (a.pass_rate === null || a.pass_rate === undefined)
      ? "暂无"
      : `${Math.round(Number(a.pass_rate) * 100)}%`;
    return `
      <div class="review-analytics-strip" id="review-analytics-strip">
        <span class="pill ok">连续 ${esc(a.streak_days)} 天</span>
        <span class="pill info">通过率 ${esc(passRateText)}</span>
        ${weak.length ? `<span class="muted" style="font-weight:600;">薄弱要点：</span>${weak.slice(0, 5).map((w) =>
          `<button type="button" class="chip chip-weak" data-action="practice-weak" data-id="${esc(w.sample_memory_id)}" title="前往复习 ${esc(w.sample_canonical_key || "")}">${esc(w.concept)} ×${esc(w.miss_count)}</button>`
        ).join("")}` : ""}
      </div>`;
  }

  function bindPracticeWeakButtons(scopeEl) {
    (scopeEl || document).querySelectorAll("[data-action='practice-weak']").forEach((btn) => {
      btn.onclick = () => runWithButtonLock(btn, async () => {
        const id = btn.getAttribute("data-id");
        if (!id) return;
        const courseAtStart = StudyStore.course;
        try {
          const r = await StudyApi.post("/api/study/quiz/start", { memory_id: id });
          if (StudyStore.course !== courseAtStart) return;
          StudyStore.resetReviewSession();
          StudyStore.activeQuiz = r.result;
          StudyStore.lastQuizResult = null;
          StudyStore.activeHints = [];
          StudyRouter.go("review");
          scrollQuizIntoViewMobile();
        } catch (e) { showToast(e.message, "error"); }
      });
    });
  }

  function refreshAnalyticsSlots() {
    const ledgerSlot = document.getElementById("analytics-ledger-slot");
    if (ledgerSlot) {
      ledgerSlot.innerHTML = renderAnalyticsCard();
      bindPracticeWeakButtons(ledgerSlot);
    }
    const reviewSlot = document.getElementById("analytics-review-slot");
    if (reviewSlot) {
      reviewSlot.innerHTML = renderReviewAnalyticsStrip();
      bindPracticeWeakButtons(reviewSlot);
    }
  }

  function renderLedger(s) {
    const forecastRows = s.decay_forecasts.map((f) => {
      const pct = Math.min(100, Math.round((f.age_days / 90) * 100));
      return `
        <tr>
          <td class="mono">${esc(f.canonical_key)}</td>
          <td>${esc(f.scope)}</td>
          <td>${esc(f.age_days)} 天<div class="meter ${f.permanent ? "" : (f.age_days >= 60 ? "danger" : "warn")}" style="margin:4px 0;"><div style="width:${pct}%"></div></div></td>
          <td>${f.permanent ? "已永久钉住" : (f.next_milestone_day ? "D+" + esc(f.next_milestone_day) + "（剩 " + esc(f.days_until_next) + " 天）" : "已过 90 天节点")}</td>
          <td>${esc(f.non_permanent_fields)}</td>
          <td>${esc(f.status)}</td>
        </tr>`;
    }).join("");

    const aliveCards = s.cards.filter((c) => !c.forgotten);
    const manageRows = aliveCards.map((c) => `
      <div class="note-item manage-row ${c.permanent ? "is-permanent" : "is-pending"}">
        <div class="manage-info">
          <div class="note-title">${esc(c.canonical_key)} <span class="muted" style="font-weight:500;">· ${esc(c.lecture_id)}</span></div>
          <div class="note-sub">${esc(c.summary || "[空]")}</div>
        </div>
        <div class="manage-actions">
          <button type="button" class="btn secondary sm" data-action="forget-soft" data-id="${esc(c.memory_id)}">逻辑遗忘(留原文)</button>
          ${StudyStore.armedEraseId === c.memory_id
            ? `<button type="button" class="btn danger sm" data-action="forget-erase" data-id="${esc(c.memory_id)}">确认永久擦除（不可逆）</button>
               <button type="button" class="btn secondary sm" data-action="cancel-erase" data-id="${esc(c.memory_id)}">取消</button>`
            : `<button type="button" class="btn danger sm" data-action="arm-erase" data-id="${esc(c.memory_id)}">物理擦除原文</button>`}
        </div>
      </div>`).join("") || '<p class="muted" style="margin:0;">当前无可管理的活跃卡片。</p>';

    const pilotCardOpts = aliveCards.length
      ? aliveCards.map((c) => `<option value="${esc(c.memory_id)}">${esc(c.canonical_key)} (${esc(c.lecture_id)})</option>`).join("")
      : '<option value="" disabled selected>暂无可用知识卡</option>';

    return `
      <div id="analytics-ledger-slot">${renderAnalyticsCard()}</div>
      <div class="card">
        <div class="card-head">
          <h2>模拟业务时钟与分阶段衰减控制</h2>
          <span class="pill demo">${fmtDay(s.server_clock_now)}</span>
        </div>
        <p class="muted" style="margin:0 0 8px;">分阶段节点：30 / 45 / 60 / 75 / 90 天（仅用于演示与验证生命周期衰减，明确非真实日历时间）。</p>
        <div class="btn-row" style="margin-top:0;">
          <button type="button" class="btn secondary sm pill-btn" data-action="clock-adv" data-days="1">+1 天</button>
          <button type="button" class="btn secondary sm pill-btn" data-action="clock-adv" data-days="30">+30 天</button>
          <button type="button" class="btn secondary sm pill-btn" data-action="clock-adv" data-days="90">+90 天</button>
          <button type="button" class="btn sm pill-btn" id="study-decay-preview">预演当前课程衰减</button>
        </div>
        <p class="note-sub" style="margin:8px 0 0;">仅检查课程 <strong>${esc(s.active_course)}</strong> 及其课次，预演不会写入更改。</p>
        <div id="study-decay-plan" role="status" hidden></div>
        <div class="table-wrap" style="margin-top:12px;">
          <table>
            <thead><tr><th>键</th><th>作用域</th><th>摄入年龄</th><th>下一节点（预测）</th><th>非永久字段</th><th>状态</th></tr></thead>
            <tbody>${forecastRows || '<tr><td colspan="6" class="muted">暂无记忆。</td></tr>'}</tbody>
          </table>
        </div>
      </div>
      <div class="card">
        <div class="card-head">
          <h2>分层遗忘权</h2>
          <span class="pill danger">forget vs erase_text</span>
        </div>
        ${manageRows}
      </div>
      <div class="card">
        <div class="card-head">
          <h2>多端课程接力包与讲义导出</h2>
          <span class="pill mono">${esc(StudyStore.prefs.device_name)}</span>
        </div>
        <div class="note-sub" style="margin-bottom:10px;">
          上次增量导出游标：<strong>${s.last_export_until_ts > 0 ? fmtDay(s.last_export_until_ts) : "尚未导出（首次将导出全量 Delta）"}</strong>
        </div>
        <div class="btn-group-box">
          <div class="btn-group-label">全量 / 增量接力包（SHA-256 校验）</div>
          <div class="btn-row" style="margin-top:0;">
            <button type="button" class="btn teal sm" id="btn-export-relay">导出全量包</button>
            <button type="button" class="btn secondary sm" id="btn-import-relay">导入全量包</button>
            <button type="button" class="btn sm" id="btn-export-delta">增量导出 Delta</button>
            <button type="button" class="btn secondary sm" id="btn-export-delta-full">全量重导 Delta</button>
            <button type="button" class="btn secondary sm" id="btn-import-delta">导入增量包</button>
          </div>
        </div>
        <div class="btn-group-box">
          <div class="btn-group-label">Markdown 讲义与文件操作</div>
          <div class="btn-row" style="margin-top:0;">
            <button type="button" class="btn secondary sm" id="btn-export-md">导出 Markdown 课程笔记</button>
            <button type="button" class="btn teal sm" id="btn-export-anki-tsv">导出 Anki 卡片 (.tsv)</button>
            <button type="button" class="btn secondary sm" id="btn-print-cheatsheet">打印 A4 考前速查</button>
            <label class="inline-chk"><input type="checkbox" id="chk-md-perm-only" ${StudyStore.prefs.markdown_permanent_only ? "checked" : ""}> 仅已永久</label>
            <button type="button" class="btn secondary sm" id="btn-copy-relay">复制内容</button>
            <button type="button" class="btn secondary sm" id="btn-download-relay">下载文件</button>
            <button type="button" class="btn secondary sm" id="btn-upload-relay-file">导入 JSON 文件</button>
            <input type="file" id="relay-file-input" accept=".json,application/json" hidden>
          </div>
        </div>
        <textarea id="relay-json" class="code-area" placeholder="点击「导出」生成课程包/增量 Delta 包/Markdown，或粘贴其他终端导出的 JSON…">${esc(StudyStore.relayExportText)}</textarea>
        ${(s.relay_history && s.relay_history.length) ? `
          <div class="section-sub">接力历史记录</div>
          <div class="table-wrap"><table><thead><tr><th>packet_id</th><th>方向</th><th>设备</th><th>条数</th><th>SHA-256 前缀</th></tr></thead><tbody>
            ${s.relay_history.map((r) => `<tr><td class="mono">${esc(r.packet_id)}</td><td>${esc(r.direction)}</td><td>${esc(r.source_device)}</td><td>${esc(r.item_count)}</td><td class="mono">${esc(String(r.sha256).slice(0, 12))}…</td></tr>`).join("")}
          </tbody></table></div>` : ""}
      </div>
      ${renderSyncBundleCard()}
      <details id="advanced-eval-tools" class="card advanced-tools"${(StudyStore.advancedToolsOpen || StudyStore.benchResult || StudyStore.evalSmokeResult || StudyStore.pilotSmokeResult || StudyStore.lastPilotEnroll) ? " open" : ""}>
        <summary>高级 / 实验与压测工具（评测冒烟 · delete/WAL 规模压测 · 实验三脱敏试点）</summary>
      <div class="card">
        <h2>可控对照评测冒烟（合成语料 · 非真实用户数据）</h2>
        <p class="muted">在隔离临时目录运行 Naive Flat RAG 基线 vs StudyLedger 对照实验，不修改当前课程数据库，结果明确标注为 <code>synthetic_smoke</code>。</p>
        <div class="btn-row" style="margin-top:4px;margin-bottom:8px;align-items:center;">
          <button class="btn teal sm" id="btn-run-eval-smoke">运行对照评测冒烟（合成语料）</button>
          <select id="sel-bench-preset" style="width:auto;min-width:150px;">
            <option value="50,200" ${StudyStore.benchPreset === "50,200" ? "selected" : ""}>快速压测 (50 / 200)</option>
            <option value="100,500,2000" ${StudyStore.benchPreset === "100,500,2000" ? "selected" : ""}>方案B全量 (100 / 500 / 2000)</option>
          </select>
          <button class="btn secondary sm" id="btn-run-scale-bench">端侧规模压测（delete vs WAL）</button>
          ${StudyStore.benchResult ? `<button class="btn secondary sm" id="btn-copy-bench-md">复制 Markdown 压测表</button>` : ""}
        </div>
        ${StudyStore.benchResult ? (() => {
          const br = StudyStore.benchResult.report;
          return `
            <div class="note-sub" style="margin:6px 0;">规模压测环境：<code>${esc(br.platform)}</code> / Python <code>${esc(br.python_version)}</code>（隔离临时目录运行，不影响当前课程数据）</div>
            <div class="table-wrap" style="margin-bottom:10px;"><table>
              <thead><tr><th>模式</th><th>条数</th><th>重开初始化 ms</th><th>写入 ms/条</th><th>检索 P50 ms</th><th>检索 P95 ms</th><th>+30d 衰减 ms</th><th>主库字节</th><th>旁路库字节</th></tr></thead>
              <tbody>
                ${(br.results || []).map((row) => `<tr><td><code>${esc(row.journal_mode)}</code></td><td>${esc(row.count)}</td><td>${esc(row.cold_start_ms)}</td><td>${esc(row.record_ms_per_item)}</td><td>${esc(row.search_p50_ms)}</td><td>${esc(row.search_p95_ms)}</td><td>${esc(row.decay_30d_ms)}</td><td>${esc(row.primary_db_bytes)}</td><td>${esc(row.sidecar_db_bytes)}</td></tr>`).join("")}
              </tbody>
            </table></div>`;
        })() : ""}
        ${StudyStore.evalSmokeResult ? (() => {
          const ev = StudyStore.evalSmokeResult.report;
          const m = ev.metrics;
          return `
            <div class="banner" style="margin-bottom:10px;"><strong>${esc(ev.corpus_origin)}：</strong>${esc(ev.honesty_notice)}</div>
            <div class="table-wrap"><table>
              <thead><tr><th>指标</th><th>Naive Flat RAG 基线</th><th>StudyLedger</th></tr></thead>
              <tbody>
                <tr><td>OCR 纠错后错误复发率（越低越好）</td><td>${esc(m.ocr_error_recurrence_rate.baseline_flat_rag)}</td><td><strong>${esc(m.ocr_error_recurrence_rate.studyledger)}</strong></td></tr>
                <tr><td>勘误冲突最新证据命中率（越高越好）</td><td>${esc(m.errata_latest_hit_rate.baseline_flat_rag)}</td><td><strong>${esc(m.errata_latest_hit_rate.studyledger)}</strong></td></tr>
                <tr><td>跨课干扰 Precision@5（越高越好）</td><td>${esc(m.cross_course_precision_at_5.baseline_flat_rag)}</td><td><strong>${esc(m.cross_course_precision_at_5.studyledger)}</strong></td></tr>
                <tr><td>衰减前 Prompt Token 数</td><td>${esc(m.prompt_tokens_before_decay.baseline_flat_rag)}</td><td><strong>${esc(m.prompt_tokens_before_decay.studyledger)}</strong></td></tr>
                <tr><td>90 天衰减后 Prompt Token 数</td><td>${esc(m.prompt_tokens_after_90d_decay.baseline_flat_rag)}</td><td><strong>${esc(m.prompt_tokens_after_90d_decay.studyledger)}</strong></td></tr>
              </tbody>
            </table></div>`;
        })() : ""}
      </div>
      <div class="card">
        <h2>实验三：脱敏校园试点与 48h 闭卷 A/B 小测</h2>
        <p class="muted">仅存储随机盐 HMAC-SHA256 脱敏哈希，绝不落库原始学号/代号或闭卷作答原文；<code>p_value</code> 按诚实规范留空（仅输出描述统计与样本量 <code>n</code>）。</p>
        ${(() => {
          const fmt = (v) => (v === null || v === undefined ? "待实测" : esc(v));
          const renderPilotTable = (rpt) => {
            const c = rpt.arms.control_direct_summary;
            const t = rpt.arms.treatment_guardrail_recall;
            return `
              <div class="note-sub" style="margin:6px 0;">数据来源：<code>${esc(rpt.data_origin)}</code> · <code>n=${esc(rpt.total_participants)}</code> · <code>p_value=未计算（仅诚实描述统计）</code></div>
              <div class="table-wrap"><table>
                <thead><tr><th>指标</th><th>对照组：直接看摘要</th><th>实验组：护栏主动回忆</th></tr></thead>
                <tbody>
                  <tr><td>脱敏参与人数 (n)</td><td>${esc(c.n_participants)}</td><td>${esc(t.n_participants)}</td></tr>
                  <tr><td>满 48h 有效闭卷测数</td><td>${esc(c.n_quizzes_48h_eligible)}</td><td>${esc(t.n_quizzes_48h_eligible)}</td></tr>
                  <tr><td>48h 闭卷平均得分</td><td>${fmt(c.mean_score_48h)}</td><td>${fmt(t.mean_score_48h)}</td></tr>
                  <tr><td>48h 闭卷中位得分</td><td>${fmt(c.median_score_48h)}</td><td>${fmt(t.median_score_48h)}</td></tr>
                  <tr><td>平均纠错耗时 (s)</td><td>${fmt(c.mean_correction_sec)}</td><td>${fmt(t.mean_correction_sec)}</td></tr>
                  <tr><td>检验后确认 / 物理擦除</td><td>${esc(c.quiz_confirmed_count)} / ${esc(c.erase_text_count)}</td><td>${esc(t.quiz_confirmed_count)} / ${esc(t.erase_text_count)}</td></tr>
                </tbody>
              </table></div>`;
          };
          const liveRpt = s.pilot_report ? renderPilotTable(s.pilot_report) : "";
          const enrollNote = StudyStore.lastPilotEnroll
            ? `<div class="ticket-box" style="margin:8px 0;"><strong>已脱敏登记：</strong>hash=<code class="mono">${esc(StudyStore.lastPilotEnroll.participant_hash)}</code> · 分组=<strong>${esc(StudyStore.lastPilotEnroll.arm)}</strong></div>`
            : "";
          const smokeBox = StudyStore.pilotSmokeResult
            ? `<div class="banner" style="margin:10px 0 6px;"><strong>${esc(StudyStore.pilotSmokeResult.report.data_origin)}：</strong>${esc(StudyStore.pilotSmokeResult.report.honesty_notice)}</div>${renderPilotTable(StudyStore.pilotSmokeResult.report)}`
            : "";
          return `
            ${liveRpt}
            <form id="form-pilot-enroll" style="margin-top:12px;">
              <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;">
                <div style="flex:1;min-width:180px;">
                  <label style="margin-top:0;">参与者临时编号（立即 HMAC 脱敏，不存明文）</label>
                  <input type="text" name="participant_code" placeholder="如：STU-TEMP-01" required>
                </div>
                <button type="submit" class="btn sm">均衡分组登记</button>
                <button type="button" class="btn teal sm" id="btn-run-pilot-smoke">运行试点统计冒烟（合成数据）</button>
                <button type="button" class="btn secondary sm" id="btn-export-pilot-md">导出试点 Markdown 报告</button>
              </div>
            </form>
            ${enrollNote}
            <form id="form-pilot-quiz" style="margin-top:12px;padding-top:10px;border-top:1px dashed var(--line);">
              <h3 style="margin:0 0 6px;">记录闭卷小测（不保存作答原文）</h3>
              <div class="grid-3" style="gap:8px;">
                <div>
                  <label style="margin-top:0;">参与者 hash</label>
                  <input type="text" name="participant_hash" value="${StudyStore.lastPilotEnroll ? esc(StudyStore.lastPilotEnroll.participant_hash) : ""}" placeholder="先登记获取 24 位 hash" required>
                </div>
                <div>
                  <label style="margin-top:0;">考核知识卡</label>
                  <select name="memory_id" required ${aliveCards.length ? "" : "disabled"}>${pilotCardOpts}</select>
                </div>
                <div>
                  <label style="margin-top:0;">距学习间隔（小时，≥48 计入）</label>
                  <input type="number" name="delay_hours" min="0" step="0.5" value="48" required>
                </div>
              </div>
              <label>闭卷作答文本（仅用于内存即时打分，绝不入库）</label>
              <input type="text" name="response_text" placeholder="如：磁盘调入 更新页表 恢复执行" required>
              <div class="btn-row" style="margin-top:8px;">
                <button type="submit" class="btn sm" ${aliveCards.length ? "" : "disabled"}>打分并记录匿名成绩</button>
              </div>
            </form>
            ${smokeBox}`;
        })()}
      </div>
      </details>`;

  }

  function renderSettings(s) {
    const p = StudyStore.prefs;
    const thrPct = Math.round(Number(p.pass_threshold || 0.6) * 100);
    const themes = [
      { id: "light", name: "浅色经典", desc: "清爽海蓝学术配色", bg: "#F5F7FB", card: "#FFFFFF", accent: "#2563EB", text: "#0F172A" },
      { id: "dark", name: "深色夜间", desc: "低眩光深蓝灰护眼", bg: "#0B1120", card: "#131C31", accent: "#60A5FA", text: "#F1F5F9" },
      { id: "sepia", name: "纸张护眼", desc: "温润米白适合长读", bg: "#F6F1E7", card: "#FFFDF9", accent: "#7C5A37", text: "#2D241B" },
      { id: "high_contrast", name: "高对比度", desc: "加粗边框清晰易辨", bg: "#FFFFFF", card: "#FFFFFF", accent: "#003380", text: "#000000" },
    ];
    const fonts = [
      { id: "normal", label: "标准" },
      { id: "large", label: "舒适大字" },
      { id: "xlarge", label: "超大护眼" },
    ];
    const densities = [
      { id: "comfortable", label: "标准留白" },
      { id: "compact", label: "紧凑高密" },
    ];
    const dep = s.deployment_mode || BOOT.deployment_mode || "loopback_local";
    const perms = (s.allowed_permissions || BOOT.allowed_permissions || []);
    const offlineCnt = OfflineQueue.list(StudyStore.course).length;

    return `
      <div class="card">
        <h2>外观主题与可读性</h2>
        <p class="muted">切换主题、字号或密度会立即预览并写入本地旁路 SQLite <code>study_preferences</code> 表，重启浏览器或刷新页面后保持一致。</p>
        <div class="theme-grid">
          ${themes.map((th) => `
            <button type="button" class="theme-card ${p.theme === th.id ? "active" : ""}" data-pref-theme="${th.id}">
              <div class="theme-mockup" style="background:${th.bg};">
                <div style="background:${th.card};border-radius:5px;padding:5px;display:flex;flex-direction:column;gap:4px;">
                  <div class="theme-mockup-bar" style="background:${th.accent};"></div>
                  <div class="theme-mockup-line" style="background:${th.text};"></div>
                </div>
              </div>
              <strong style="font-size:13px;">${esc(th.name)}</strong>
              <span class="muted" style="font-size:11px;">${esc(th.desc)}</span>
            </button>`).join("")}
        </div>
        <div class="grid-2" style="margin-top:12px;">
          <div>
            <label>字体缩放</label>
            <div class="seg-row">
              ${fonts.map((f) => `<button type="button" class="seg-btn ${p.font_scale === f.id ? "active" : ""}" data-pref-font="${f.id}">${esc(f.label)}</button>`).join("")}
            </div>
          </div>
          <div>
            <label>信息密度</label>
            <div class="seg-row">
              ${densities.map((d) => `<button type="button" class="seg-btn ${p.density === d.id ? "active" : ""}" data-pref-density="${d.id}">${esc(d.label)}</button>`).join("")}
            </div>
          </div>
        </div>
        <div style="margin-top:10px;">
          <div class="pref-row">
            <div class="pref-meta">
              <div class="pref-title">减少动效</div>
              <div class="pref-desc">关闭过渡动画与平滑滚动，提升低配设备流畅度。</div>
            </div>
            <input type="checkbox" class="pref-toggle" data-pref-bool="reduce_motion" ${p.reduce_motion ? "checked" : ""}>
          </div>
          <div class="pref-row">
            <div class="pref-meta">
              <div class="pref-title">顶部诚实说明条紧凑折叠</div>
              <div class="pref-desc">缩为单行以腾出更多首屏内容区，点击说明条可随时展开全文。</div>
            </div>
            <input type="checkbox" class="pref-toggle" data-pref-bool="compact_banner" ${p.compact_banner ? "checked" : ""}>
          </div>
        </div>
      </div>

      <div class="grid-2">
        <div class="card">
          <h2>移动端交互与手势</h2>
          <div class="pref-row">
            <div class="pref-meta">
              <div class="pref-title">手机左右滑屏切页</div>
              <div class="pref-desc">在内容空白区横向滑动切换 6 个主视图（表格与输入框内自动禁用）。</div>
            </div>
            <input type="checkbox" class="pref-toggle" data-pref-bool="swipe_nav" ${p.swipe_nav ? "checked" : ""}>
          </div>
          <div class="pref-row">
            <div class="pref-meta">
              <div class="pref-title">显示快速采集悬浮按钮（FAB）</div>
              <div class="pref-desc">在手机端非采集页右下角显示 <code>+</code> 快捷入口。</div>
            </div>
            <input type="checkbox" class="pref-toggle" data-pref-bool="show_fab" ${p.show_fab ? "checked" : ""}>
          </div>
          <div class="pref-row">
            <div class="pref-meta">
              <div class="pref-title">双栏纠错保留本地板书缩略图（物理擦除时同步销毁）</div>
              <div class="pref-desc">仅压缩保存 JPEG/PNG/WebP 缩略图至本地旁路库，不随同步包/课程包外发，不写入浏览器离线队列。</div>
            </div>
            <input type="checkbox" class="pref-toggle" data-pref-bool="keep_ocr_thumbnail" ${p.keep_ocr_thumbnail ? "checked" : ""}>
          </div>
        </div>

        <div class="card">
          <h2>跨端接力与设备身份</h2>
          <label for="pref-device-name">当前设备名称（写入增量接力包 <code>source_device</code>）</label>
          <input type="text" id="pref-device-name" value="${esc(p.device_name)}" maxlength="48" placeholder="如：phone-pixel9">
          <div class="pref-row" style="margin-top:8px;">
            <div class="pref-meta">
              <div class="pref-title">Markdown 导出默认仅已永久卡</div>
              <div class="pref-desc">避免将尚未通过主动回忆检验的草稿混入导出讲义。</div>
            </div>
            <input type="checkbox" class="pref-toggle" id="pref-md-perm-only" data-pref-bool="markdown_permanent_only" ${p.markdown_permanent_only ? "checked" : ""}>
          </div>
        </div>
      </div>

      <div class="card">
        <h2>教学护栏与学习参数</h2>
        <div class="grid-2">
          <div>
            <label for="pref-pass-threshold">主动回忆通过阈值：<strong id="pref-pass-threshold-val">${thrPct}%</strong></label>
            <input type="range" id="pref-pass-threshold" min="40" max="100" step="5" value="${thrPct}">
            <div class="muted">范围 40%–100%，影响「护栏复习台」每次提交的及格判定。</div>
          </div>
          <div>
            <label for="pref-search-limit">混合检索默认返回条数（1–50）</label>
            <input type="number" id="pref-search-limit" min="1" max="50" step="1" value="${esc(p.search_limit)}">
          </div>
          <div>
            <label for="pref-default-source">默认采集来源类型</label>
            <select id="pref-default-source">
              <option value="ocr_board" ${p.default_source_type === "ocr_board" ? "selected" : ""}>板书/PPT OCR</option>
              <option value="asr_voice" ${p.default_source_type === "asr_voice" ? "selected" : ""}>课堂语音转写</option>
              <option value="manual_note" ${p.default_source_type === "manual_note" ? "selected" : ""}>手写/文字批注</option>
            </select>
          </div>
          <div>
            <label for="pref-default-lecture">默认课次 / 会话名（可选，留空沿用启动课次）</label>
            <input type="text" id="pref-default-lecture" value="${esc(p.default_lecture)}" maxlength="64" placeholder="如：Lec09-FileSystem">
          </div>
        </div>
        <div class="pref-row" style="margin-top:8px;">
          <div class="pref-meta">
            <div class="pref-title">主动回忆达标后自动钉为永久</div>
            <div class="pref-desc">默认关闭以保留人工二次确认；开启后检验达标会直接调用 <code>confirm_memory</code>。</div>
          </div>
          <input type="checkbox" class="pref-toggle" id="pref-auto-confirm" data-pref-bool="auto_confirm_on_pass" ${p.auto_confirm_on_pass ? "checked" : ""}>
        </div>
        <div class="btn-row">
          <button type="button" class="btn teal" id="btn-save-settings">保存全部设置</button>
          <button type="button" class="btn secondary" id="btn-reset-settings">恢复默认设置</button>
          <button type="button" class="btn secondary" id="btn-export-settings">导出设置 JSON</button>
        </div>
      </div>

      <div class="card">
        <h2>运行透明状态与隐私保证</h2>
        <div class="grid-3">
          <div class="note-item" style="margin:0;"><div class="muted">核心版本 / 属主</div><div><strong>v${esc(BOOT.version)}</strong> · <code>${esc(s.owner)}</code></div></div>
          <div class="note-item" style="margin:0;"><div class="muted">当前课程 / 离线队列</div><div><code>${esc(s.active_course)}</code> · ${offlineCnt} 条待同步</div></div>
          <div class="note-item" style="margin:0;"><div class="muted">部署模式</div><div>${dep === "android_standalone_offline" ? "端侧全离线 (Schema v4)" : (dep === "lan_bridge_preliminary" ? "局域网受控 Bridge" : "本机回环 (127.0.0.1)")}</div></div>
        </div>
        <div style="margin-top:10px;">
          <div class="muted" style="margin-bottom:4px;">当前进程服务端授信权限集合（客户端不可提权）：</div>
          <div class="chip-row" style="margin:0;">${perms.map((pm) => `<span class="pill mono">${esc(pm)}</span>`).join("")}</div>
        </div>
        <p class="muted" style="margin:10px 0 0;"><strong>隐私说明：</strong>个性化设置仅保存在本地旁路表 <code>study_preferences</code> 与浏览器非敏感显示缓存，绝不存储操作者令牌、API 密钥或个人反思内容。</p>
      </div>`;
  }

  function render() {
    const s = StudyStore.state;
    if (!s) return;
    applyPrefs(StudyStore.prefs);
    document.getElementById("sb-ver").textContent = BOOT.version;
    const selCourse = document.getElementById("sel-course");
    if (selCourse) {
      const list = Array.isArray(s.available_courses) && s.available_courses.length
        ? s.available_courses.slice()
        : [StudyStore.course];
      if (!list.includes(StudyStore.course)) list.push(StudyStore.course);
      selCourse.innerHTML = list.map((c) =>
        `<option value="${esc(c)}" ${c === StudyStore.course ? "selected" : ""}>${esc(c)}</option>`
      ).join("");
    }
    const ncBox = document.getElementById("new-course-box");
    if (ncBox) {
      ncBox.hidden = !StudyStore.showNewCourse;
      ncBox.style.display = StudyStore.showNewCourse ? "inline-flex" : "none";
    }
    document.getElementById("tb-clock").textContent = "模拟时钟：" + fmtDay(s.server_clock_now);
    const modeEl = document.getElementById("tb-mode");
    if (modeEl) {
      const dep = s.deployment_mode || BOOT.deployment_mode || "loopback_local";
      modeEl.textContent = dep === "android_standalone_offline"
        ? "端侧全离线 (Schema v4)"
        : dep === "lan_bridge_preliminary"
        ? "局域网 Bridge"
        : "本机回环 (127.0.0.1)";
      modeEl.title = dep === "android_standalone_offline"
        ? "真机全离线端侧内核 (Android Chaquopy + Schema v4)"
        : dep === "lan_bridge_preliminary"
        ? "初赛局域网受控 Bridge（非纯离线端侧）"
        : "本机回环模式 (127.0.0.1)";
      modeEl.className = "pill " + (dep === "lan_bridge_preliminary" ? "demo" : "ok");
    }
    const hasDemo = s.cards.some((c) => c.is_demo);
    document.getElementById("tb-demo").hidden = !hasDemo;
    const dueBadge = document.getElementById("sb-due-badge");
    dueBadge.textContent = String(s.due_reviews.length);
    dueBadge.hidden = s.due_reviews.length === 0;
    const bnDueBadge = document.getElementById("bn-due-badge");
    if (bnDueBadge) {
      bnDueBadge.textContent = String(s.due_reviews.length);
      bnDueBadge.hidden = s.due_reviews.length === 0;
    }
    StudyNet.paint();
    syncNavChrome();

    const root = document.getElementById("view-root");
    if (StudyStore.route === "capture") root.innerHTML = renderCapture(s);
    else if (StudyStore.route === "correct") root.innerHTML = renderCorrect(s);
    else if (StudyStore.route === "review") root.innerHTML = renderReview(s);
    else if (StudyStore.route === "search") root.innerHTML = renderSearch(s);
    else if (StudyStore.route === "ledger") root.innerHTML = renderLedger(s);
    else root.innerHTML = renderSettings(s);

    bindViewEvents();
  }

  // Tie confirmation to the current view. Navigating away or refreshing
  // destroys its DOM and pending plan, without rebuilding other ledger forms.
  function bindDecayPreview(s) {
    const preview = document.getElementById("study-decay-preview");
    const box = document.getElementById("study-decay-plan");
    if (!preview || !box) return;
    const course = s.active_course;
    const current = () => box.isConnected && StudyStore.course === course && StudyStore.state === s;
    const params = { scoped: true, course, now: s.server_clock_now, expected_clock: s.server_clock_now };
    const dismiss = () => { box.hidden = true; box.replaceChildren(); };
    const fail = (e) => {
      dismiss();
      showToast(e.message + " 请刷新状态并重新预演。", "error");
    };

    preview.onclick = async () => {
      if (!current() || preview.disabled) return;
      preview.disabled = true;
      dismiss();
      try {
        const { result: plan } = await StudyApi.post("/api/study/decay", { ...params, dry_run: true });
        if (!current() || plan.scoped_project !== course || !plan.plan_id) return;
        const names = new Map(s.cards.map((c) => [c.memory_id, c.canonical_key]));
        const rows = plan.actions.map(([mid, action, target, key]) => {
          const label = target === "memory" ? "遗忘整条记忆" : target === "summary" ? "清空摘要" : "移除字段";
          return `<li>${esc(names.get(mid) || mid)} · ${label}${key ? " " + esc(key) : ""}${action === "expire" ? "（到期）" : ""}</li>`;
        }).join("");
        box.className = "ticket-box";
        box.innerHTML = `
          <strong>${esc(course)} · ${fmtDay(plan.now)} · 待确认</strong>
          <p>${plan.memory_count} 条记忆 · ${plan.action_count} 项操作 · 隐藏 ${plan.point_count} 个观测点</p>
          ${rows ? `<details><summary>查看影响范围</summary>
            <ul style="max-height:220px;overflow:auto;overflow-wrap:anywhere;padding-left:20px;">${rows}</ul></details>` : ""}
          <p class="note-sub">确认后将处理 ${plan.stage_count} 个到期阶段。删除的字段和摘要无法从此处恢复。</p>
          <div class="btn-row">
            <button class="btn danger sm" id="study-decay-apply">确认执行衰减</button>
            <button class="btn secondary sm" id="study-decay-cancel">取消</button>
          </div>`;
        box.hidden = false;
        box.querySelector("#study-decay-cancel").onclick = dismiss;
        box.querySelector("#study-decay-apply").onclick = async () => {
          if (!current() || preview.disabled) return;
          dismiss();
          preview.disabled = true;
          try {
            const { result } = await StudyApi.post("/api/study/decay", {
              ...params, now: plan.now, expected_plan_id: plan.plan_id,
            });
            if (current()) {
              showToast(`当前课程衰减执行完成，共 ${result.action_count} 项操作`);
              await StudyStore.refresh();
            }
          } catch (e) { if (current()) fail(e); }
          finally { preview.disabled = false; }
        };
      } catch (e) { if (current()) fail(e); }
      finally { preview.disabled = false; }
    };
  }


  function bindSyncBundleEvents() {
    const btnExportSync = document.getElementById("btn-export-sync-bundle");
    if (btnExportSync) btnExportSync.onclick = async () => {
      if (StudyStore.syncBusy) return;
      const courseAtStart = StudyStore.course;
      setSyncBusy(true);
      try {
        const r = await StudyApi.post("/api/study/sync/export", { limit: 500 });
        if (StudyStore.course !== courseAtStart) return;
        const bundle = r.result || {};
        // Prefer the exact Python dump. JSON.parse/JSON.stringify rewrites
        // integral floats such as 1798565094.0 and breaks items SHA-256.
        StudyStore.syncBundleText = (typeof r.bundle_json === "string" && r.bundle_json)
          ? r.bundle_json
          : JSON.stringify(bundle, null, 2);
        StudyStore.lastSyncExport = {
          item_count: r.item_count != null ? r.item_count : ((bundle.items && bundle.items.length) || 0),
          sha256: r.sha256 || bundle.sha256 || "",
        };
        if (StudyStore.route === "ledger") render();
        const blob = new Blob([StudyStore.syncBundleText], { type: "application/json;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `studyledger-sync-${courseAtStart}.json`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        const prefix = String(StudyStore.lastSyncExport.sha256 || "").slice(0, 12);
        showToast(`已导出同步包 ${StudyStore.lastSyncExport.item_count} 条 · SHA-256 ${prefix}…`);
      } catch (e) { showToast(e.message, "error"); }
      finally { setSyncBusy(false); }
    };

    const btnCopySync = document.getElementById("btn-copy-sync-bundle");
    if (btnCopySync) btnCopySync.onclick = async () => {
      const area = document.getElementById("sync-export-json");
      const text = area ? area.value : (StudyStore.syncBundleText || "");
      if (!text) { showToast("请先导出同步包", "error"); return; }
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(text);
        } else if (area) {
          area.select();
          document.execCommand("copy");
        }
        showToast("已复制同步包到剪贴板");
      } catch (_e) {
        if (area) { area.focus(); area.select(); }
        showToast("浏览器禁止自动复制，已全选文本请按 Ctrl+C", "error");
      }
    };

    const syncImportEl = document.getElementById("sync-import-json");
    if (syncImportEl) {
      syncImportEl.addEventListener("input", () => {
        StudyStore.syncImportDraft = syncImportEl.value;
        if (StudyStore.syncPreviewFingerprint
            && StudyStore.syncPreviewFingerprint !== syncImportFingerprint(syncImportEl.value)) {
          invalidateSyncPreview();
        } else if (StudyStore.lastSyncPreview || StudyStore.lastSyncApply) {
          invalidateSyncPreview();
        }
      });
    }
    const policyEl = document.getElementById("sync-conflict-policy");
    if (policyEl) {
      policyEl.onchange = () => {
        StudyStore.syncConflictPolicy = policyEl.value || "skip";
      };
    }
    const btnUploadSync = document.getElementById("btn-upload-sync-file");
    const fileInputSync = document.getElementById("sync-file-input");
    if (btnUploadSync && fileInputSync) {
      btnUploadSync.onclick = () => fileInputSync.click();
      fileInputSync.onchange = () => {
        const f = fileInputSync.files && fileInputSync.files[0];
        if (!f) return;
        if (typeof f.size === "number" && f.size > SYNC_BUNDLE_MAX_BYTES) {
          showToast(`同步包超过 ${SYNC_BUNDLE_MAX_BYTES} 字节上限，已拒绝读取`, "error");
          fileInputSync.value = "";
          return;
        }
        const reader = new FileReader();
        reader.onload = () => {
          try {
            const raw = reader.result;
            let text = "";
            if (raw instanceof ArrayBuffer) {
              if (raw.byteLength > SYNC_BUNDLE_MAX_BYTES) {
                throw new Error(`同步包超过 ${SYNC_BUNDLE_MAX_BYTES} 字节上限`);
              }
              text = new TextDecoder("utf-8", { fatal: true }).decode(raw);
            } else {
              text = String(raw || "");
            }
            if (utf8ByteLength(text) > SYNC_BUNDLE_MAX_BYTES) {
              throw new Error(`同步包超过 ${SYNC_BUNDLE_MAX_BYTES} 字节上限`);
            }
            StudyStore.syncImportDraft = text;
            invalidateSyncPreview();
            const area = document.getElementById("sync-import-json");
            if (area) area.value = StudyStore.syncImportDraft;
            showToast(`已载入文件：${f.name}`);
          } catch (err) {
            showToast(err && err.message ? err.message : "读取文件失败", "error");
          }
          fileInputSync.value = "";
        };
        reader.onerror = () => { fileInputSync.value = ""; showToast("读取文件失败", "error"); };
        reader.readAsArrayBuffer(f);
      };
    }

    function readSyncImportRaw() {
      const area = document.getElementById("sync-import-json");
      const raw = area ? area.value : (StudyStore.syncImportDraft || "");
      StudyStore.syncImportDraft = raw;
      if (!String(raw).trim()) throw new Error("请先粘贴或选择同步包 JSON");
      if (utf8ByteLength(raw) > SYNC_BUNDLE_MAX_BYTES) {
        throw new Error(`同步包超过 ${SYNC_BUNDLE_MAX_BYTES} 字节上限`);
      }
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("同步包必须是 JSON 对象");
      }
      return raw;
    }

    const btnPreviewSync = document.getElementById("btn-preview-sync-bundle");
    if (btnPreviewSync) btnPreviewSync.onclick = async () => {
      if (StudyStore.syncBusy) return;
      const courseAtStart = StudyStore.course;
      setSyncBusy(true);
      try {
        const raw = readSyncImportRaw();
        const r = await StudyApi.post("/api/study/sync/preview", { bundle: raw });
        if (StudyStore.course !== courseAtStart) return;
        StudyStore.lastSyncPreview = r.result;
        StudyStore.lastSyncApply = null;
        StudyStore.syncPreviewFingerprint = syncImportFingerprint(raw);
        if (StudyStore.route === "ledger") render();
        const counts = (r.result && r.result.counts) || {};
        showToast(`预览完成：new ${counts.new || 0} · identical ${counts.identical || 0} · conflict ${counts.conflict || 0}`);
      } catch (e) { showToast(e.message, "error"); }
      finally { setSyncBusy(false); }
    };

    const btnApplySync = document.getElementById("btn-apply-sync-bundle");
    if (btnApplySync) btnApplySync.onclick = async () => {
      if (StudyStore.syncBusy) return;
      const courseAtStart = StudyStore.course;
      setSyncBusy(true);
      try {
        const raw = readSyncImportRaw();
        const policy = (document.getElementById("sync-conflict-policy") || {}).value
          || StudyStore.syncConflictPolicy
          || "skip";
        StudyStore.syncConflictPolicy = policy;
        const r = await StudyApi.post("/api/study/sync/apply", {
          bundle: raw,
          conflict_policy: policy,
        });
        if (StudyStore.course !== courseAtStart) return;
        StudyStore.lastSyncApply = r.result;
        showToast(`安全导入完成，写入 ${r.result.writes} 条`);
        await StudyStore.refresh();
      } catch (e) { showToast(e.message, "error"); }
      finally { setSyncBusy(false); }
    };
  }

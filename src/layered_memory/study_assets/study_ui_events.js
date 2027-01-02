// SPDX-License-Identifier: MIT
  function bindViewEvents() {
    const s = StudyStore.state;
    bindDecayPreview(s);

    document.querySelectorAll("[data-jump-route]").forEach((el) => {
      el.onclick = () => {
        const target = el.getAttribute("data-jump-route");
        if (target) StudyRouter.go(target);
      };
    });

    const captureFormFold = document.getElementById("capture-form-fold");
    if (captureFormFold) {
      captureFormFold.addEventListener("toggle", () => {
        StudyStore.captureFormOpen = Boolean(captureFormFold.open);
      });
    }

    // View 1 partial search & filter (never wipes #ingest-raw-text or #form-capture)
    const cardSearchEl = document.getElementById("input-card-search");
    if (cardSearchEl) cardSearchEl.oninput = () => {
      StudyStore.cardSearch = cardSearchEl.value || "";
      const box = document.getElementById("cards-list-container");
      if (box && StudyStore.state) {
        box.innerHTML = renderCardListItems(StudyStore.state);
        bindCardActionButtons(box);
      }
    };

    document.querySelectorAll("[data-filter]").forEach((chip) => {
      chip.onclick = () => {
        StudyStore.cardFilter = chip.getAttribute("data-filter") || "all";
        document.querySelectorAll("[data-filter]").forEach((c) => {
          const isActive = c.getAttribute("data-filter") === StudyStore.cardFilter;
          c.classList.toggle("active", isActive);
          c.setAttribute("aria-pressed", isActive ? "true" : "false");
        });
        const box = document.getElementById("cards-list-container");
        if (box && StudyStore.state) {
          box.innerHTML = renderCardListItems(StudyStore.state);
          bindCardActionButtons(box);
        }
      };
    });

    bindApplyOcrFixButton();

    const btnCamOcr = document.getElementById("btn-native-camera-ocr");
    if (btnCamOcr) btnCamOcr.onclick = () => {
      if (window.StudyAndroid && typeof window.StudyAndroid.startCameraOcr === "function") {
        showToast("正在启动端侧离线中文 OCR 拍照…");
        window.StudyAndroid.startCameraOcr();
      } else {
        showToast("离线中文 ML Kit OCR 仅在 Android 独立版 APK 中运行；浏览器端请粘贴 OCR 文本", "warn");
      }
    };
    const btnGalOcr = document.getElementById("btn-native-gallery-ocr");
    if (btnGalOcr) btnGalOcr.onclick = () => {
      if (window.StudyAndroid && typeof window.StudyAndroid.startGalleryOcr === "function") {
        showToast("正在打开相册进行离线中文 OCR…");
        window.StudyAndroid.startGalleryOcr();
      } else {
        showToast("离线中文 ML Kit OCR 仅在 Android 独立版 APK 中运行；浏览器端请粘贴 OCR 文本", "warn");
      }
    };
    const btnVoice = document.getElementById("btn-native-voice-asr");
    if (btnVoice) btnVoice.onclick = () => {
      if (window.StudyAndroid && typeof window.StudyAndroid.startVoiceInput === "function") {
        showToast("正在启动课堂语音转写…");
        window.StudyAndroid.startVoiceInput();
        return;
      }
      const Rec = window.SpeechRecognition || window.webkitSpeechRecognition;
      if (!Rec) {
        showToast("当前浏览器不支持语音识别；请使用 Android 独立版 APK 或粘贴转写文本", "warn");
        return;
      }
      try {
        const rec = new Rec();
        rec.lang = "zh-CN";
        rec.interimResults = false;
        rec.maxAlternatives = 1;
        rec.onresult = (ev) => {
          const text = ev && ev.results && ev.results[0] && ev.results[0][0]
            ? String(ev.results[0][0].transcript || "") : "";
          if (text) window.__studyReceiveNativeInput({ source_type: "asr_voice", source_ref: "browser-speech", raw_text: text, auto_extract: true });
        };
        rec.onerror = () => showToast("语音识别未完成或被取消", "warn");
        rec.start();
        showToast("正在聆听中文语音要点…");
      } catch (_e) {
        showToast("无法启动语音识别", "warn");
      }
    };

    const btnExtract = document.getElementById("btn-extract-draft");
    if (btnExtract) btnExtract.onclick = () => runWithButtonLock(btnExtract, async () => {
      const courseAtStart = StudyStore.course;
      try {
        const rawEl = document.getElementById("ingest-raw-text");
        const typeEl = document.getElementById("ingest-source-type");
        const rawText = (rawEl ? rawEl.value : "").trim();
        const srcType = (typeEl ? typeEl.value : "") || "ocr_board";
        if (!rawText) throw new Error("请先输入待抽取的 OCR/转写原文");
        const r = await StudyApi.post("/api/study/ingest/draft", { raw_text: rawText, source_type: srcType });
        if (StudyStore.course !== courseAtStart) return;
        StudyStore.lastDraftResult = r.result;
        const slot = document.getElementById("draft-feedback-slot");
        if (slot) {
          slot.innerHTML = renderDraftFeedbackHtml(r.result);
          bindApplyOcrFixButton();
        }
        const form = document.getElementById("form-capture");
        if (form) {
          const fold = document.getElementById("capture-form-fold");
          if (fold) fold.open = true;
          StudyStore.captureFormOpen = true;
          form.querySelector('[name="canonical_key"]').value = r.result.canonical_key || "";
          form.querySelector('[name="question"]').value = r.result.question || "";
          form.querySelector('[name="raw_transcript"]').value = r.result.sanitized_preview || "";
          form.querySelector('[name="summary"]').value = r.result.summary || "";
          form.querySelector('[name="key_concepts"]').value = (r.result.key_concepts || []).join(", ");
          form.querySelector('[name="source_type"]').value = r.result.source_type || srcType;
        }
        showToast(`已本地脱敏抽取草稿（脱敏 ${r.result.desensitization.redaction_count} 处，未保存入库）`);
      } catch (e) { showToast(e.message, "error"); }
    });

    const btnQueueOffline = document.getElementById("btn-queue-offline");
    if (btnQueueOffline) btnQueueOffline.onclick = () => {
      const capForm = document.getElementById("form-capture");
      if (!capForm) return;
      const body = Object.fromEntries(new FormData(capForm).entries());
      if (!body.canonical_key || !body.question || !body.summary) {
        showToast("请先填写 canonical_key、提问线索与摘要草稿", "error");
        return;
      }
      const hadReflection = Boolean(body.reflection && String(body.reflection).trim());
      delete body.reflection;
      delete body.thumbnail_data_url;
      const n = OfflineQueue.add(StudyStore.course, body);
      render();
      showToast(
        hadReflection
          ? `已暂存至离线队列（共 ${n} 条）；敏感反思未写入 localStorage，请联网后补充`
          : `已暂存至离线队列（共 ${n} 条）`
      );
    };

    const btnSyncOffline = document.getElementById("btn-sync-offline");
    if (btnSyncOffline) btnSyncOffline.onclick = async () => {
      if (StudyStore.syncingOffline) return;
      const courseAtStart = StudyStore.course;
      const items = OfflineQueue.list(courseAtStart);
      if (!items.length) return;
      StudyStore.syncingOffline = true;
      btnSyncOffline.disabled = true;
      try {
        let synced = 0;
        const remaining = [];
        for (const item of items) {
          try {
            const safeItem = Object.assign({}, item, { course: courseAtStart });
            delete safeItem.reflection;
            delete safeItem.thumbnail_data_url;
            await StudyApi.post("/api/study/capture", safeItem);
            synced += 1;
          } catch (_e) {
            remaining.push(item);
          }
        }
        OfflineQueue.save(courseAtStart, remaining);
        showToast(`已同步 ${synced} 条离线草稿` + (remaining.length ? `，失败保留 ${remaining.length} 条` : ""));
        if (StudyStore.course === courseAtStart) {
          await StudyStore.refresh();
        }
      } finally {
        StudyStore.syncingOffline = false;
        const btnNow = document.getElementById("btn-sync-offline");
        if (btnNow) btnNow.disabled = OfflineQueue.list(StudyStore.course).length === 0;
      }
    };

    const btnClearOffline = document.getElementById("btn-clear-offline");
    if (btnClearOffline) btnClearOffline.onclick = () => {
      OfflineQueue.clear(StudyStore.course);
      render();
      showToast("已清空本地离线队列");
    };

    const thumbInput = document.getElementById("input-board-thumb");
    const renderThumbSlot = () => {
      const slot = document.getElementById("capture-thumb-preview-slot");
      if (!slot) return;
      if (!isSafeThumbnailUrl(StudyStore.pendingThumbnailDataUrl)) {
        slot.innerHTML = "";
        return;
      }
      slot.innerHTML = `<img class="thumb-preview" src="${esc(StudyStore.pendingThumbnailDataUrl)}" alt="待入库板书缩略图"><button type="button" class="btn secondary sm" id="btn-clear-board-thumb">移除缩略图</button>`;
      const clr = document.getElementById("btn-clear-board-thumb");
      if (clr) clr.onclick = () => {
        StudyStore.thumbSeq += 1;
        StudyStore.pendingThumbnailDataUrl = "";
        if (thumbInput) thumbInput.value = "";
        slot.innerHTML = "";
      };
    };
    const btnClrThumbInit = document.getElementById("btn-clear-board-thumb");
    if (btnClrThumbInit) btnClrThumbInit.onclick = () => {
      StudyStore.thumbSeq += 1;
      StudyStore.pendingThumbnailDataUrl = "";
      if (thumbInput) thumbInput.value = "";
      renderThumbSlot();
    };
    if (thumbInput) thumbInput.onchange = () => {
      const file = thumbInput.files && thumbInput.files[0];
      if (!file) return;
      if (!/^image\/(jpeg|png|webp)$/.test(String(file.type || ""))) {
        showToast("仅支持 JPEG / PNG / WebP 本地图片", "error");
        thumbInput.value = "";
        return;
      }
      const seq = ++StudyStore.thumbSeq;
      const courseAtStart = StudyStore.course;
      const reader = new FileReader();
      reader.onload = () => {
        if (seq !== StudyStore.thumbSeq || StudyStore.course !== courseAtStart) return;
        const img = new Image();
        img.onload = () => {
          if (seq !== StudyStore.thumbSeq || StudyStore.course !== courseAtStart || !thumbInput.isConnected) return;
          const maxDim = 640;
          const scale = Math.min(1, maxDim / Math.max(img.width || 1, img.height || 1));
          const canvas = document.createElement("canvas");
          canvas.width = Math.max(1, Math.round((img.width || 1) * scale));
          canvas.height = Math.max(1, Math.round((img.height || 1) * scale));
          const ctx = canvas.getContext("2d");
          if (!ctx) { thumbInput.value = ""; showToast("无法压缩图片缩略图", "error"); return; }
          ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
          let dataUrl = canvas.toDataURL("image/jpeg", 0.72);
          if (dataUrl.length > 131072) dataUrl = canvas.toDataURL("image/jpeg", 0.45);
          if (!isSafeThumbnailUrl(dataUrl)) {
            showToast("缩略图压缩后仍超出 128 KiB 上限，请换用更小图片", "error");
            thumbInput.value = "";
            return;
          }
          StudyStore.pendingThumbnailDataUrl = dataUrl;
          renderThumbSlot();
          showToast("已生成本地压缩缩略图（仅存旁路库）");
        };
        img.onerror = () => {
          if (seq !== StudyStore.thumbSeq) return;
          thumbInput.value = "";
          showToast("图片读取失败", "error");
        };
        img.src = String(reader.result || "");
      };
      reader.onerror = () => {
        if (seq !== StudyStore.thumbSeq) return;
        thumbInput.value = "";
        showToast("图片读取失败", "error");
      };
      reader.readAsDataURL(file);
    };

    const fCap = document.getElementById("form-capture");
    if (fCap) fCap.onreset = () => {
      StudyStore.thumbSeq += 1;
      StudyStore.pendingThumbnailDataUrl = "";
      renderThumbSlot();
    };
    guardFormSubmit(fCap, async () => {
      const courseAtStart = StudyStore.course;
      try {
        const body = Object.fromEntries(new FormData(fCap).entries());
        body.thumbnail_data_url = (StudyStore.prefs.keep_ocr_thumbnail !== false && isSafeThumbnailUrl(StudyStore.pendingThumbnailDataUrl))
          ? StudyStore.pendingThumbnailDataUrl
          : "";
        const r = await StudyApi.post("/api/study/capture", body);
        if (StudyStore.course !== courseAtStart) return;
        StudyStore.thumbSeq += 1;
        StudyStore.pendingThumbnailDataUrl = "";
        showToast(r.result && r.result.deduplicated
          ? "检测到相同 source_key，已幂等去重并复用已有卡片"
          : "已采集并写入本地记忆与旁路学习表");
        await StudyStore.refresh();
      } catch (e) { showToast(e.message, "error"); }
    });

    // View 2 live char diff & reset
    const selCorrect = document.getElementById("sel-correct-card");
    if (selCorrect) selCorrect.onchange = () => {
      StudyStore.selectedCardId = selCorrect.value;
      render();
    };
    const corSumEl = document.getElementById("input-correct-summary");
    const updateCorrectDiff = () => {
      const badge = document.getElementById("correct-diff-badge");
      if (!corSumEl || !badge) return;
      const orig = corSumEl.getAttribute("data-orig") || "";
      const cur = corSumEl.value;
      if (cur === orig) {
        badge.textContent = `未修改（${cur.length} 字）`;
        badge.className = "pill";
      } else {
        const delta = cur.length - orig.length;
        const sign = delta >= 0 ? "+" : "";
        badge.textContent = `已修改（${sign}${delta} 字，共 ${cur.length} 字）`;
        badge.className = "pill demo";
      }
    };
    if (corSumEl) corSumEl.oninput = updateCorrectDiff;
    const btnResetSum = document.getElementById("btn-reset-summary");
    if (btnResetSum && corSumEl) btnResetSum.onclick = () => {
      corSumEl.value = corSumEl.getAttribute("data-orig") || "";
      updateCorrectDiff();
    };

    const fCor = document.getElementById("form-correct");
    guardFormSubmit(fCor, async () => {
      const courseAtStart = StudyStore.course;
      try {
        const fd = new FormData(fCor);
        const r = await StudyApi.post("/api/study/correct", {
          memory_id: fd.get("memory_id"),
          version: Number(fd.get("version")),
          new_summary: fd.get("new_summary"),
          key_concepts: fd.get("key_concepts") === fCor.elements.key_concepts.defaultValue
            ? undefined : fd.get("key_concepts"),
          reason: fd.get("reason"),
        });
        if (StudyStore.course !== courseAtStart) return;
        const res = r.result || {};
        if (!res.updated) {
          showToast("未产生新修订（摘要未变化或版本已过期，请刷新）", "error");
          return;
        }
        if (res.partial_error) {
          showToast("摘要已保存，但部分字段更新失败：" + res.partial_error, "error");
        } else {
          showToast("已修正摘要并记录修订轨迹（observed 已保留）");
        }
        await StudyStore.refresh();
      } catch (e) { showToast(e.message, "error"); }
    });

    const fErr = document.getElementById("form-errata");
    guardFormSubmit(fErr, async () => {
      const courseAtStart = StudyStore.course;
      try {
        const fd = new FormData(fErr);
        const r = await StudyApi.post("/api/study/errata", Object.fromEntries(fd.entries()));
        if (StudyStore.course !== courseAtStart) return;
        StudyStore.lastErrataResult = r.result;
        showToast(r.result.overrode_previous ? "勘误已生效，更新证据已覆盖旧笔记" : "勘误已记录");
        await StudyStore.refresh();
      } catch (e) { showToast(e.message, "error"); }
    });

    // View 3 continuous review session controls & quiz submit + Ctrl/Cmd+Enter
    const startSessionWith = async (ids, round = 1) => {
      const courseAtStart = StudyStore.course;
      const aliveIds = (StudyStore.state ? StudyStore.state.cards : [])
        .filter((c) => !c.forgotten && c.summary)
        .map((c) => c.memory_id);
      const cleanQueue = ids.filter((id, idx) => aliveIds.includes(id) && ids.indexOf(id) === idx);
      if (!cleanQueue.length) {
        showToast("当前没有可连续复习的知识卡", "warn");
        return;
      }
      const r = await StudyApi.post("/api/study/quiz/start", { memory_id: cleanQueue[0] });
      if (StudyStore.course !== courseAtStart) return;
      StudyStore.reviewSession = {
        active: true,
        queue: cleanQueue,
        missed: [],
        cursor: 0,
        completed: 0,
        passed: 0,
        newlyConfirmable: [],
        round,
        gradedKey: "",
      };
      StudyStore.activeQuiz = r.result;
      StudyStore.lastQuizResult = null;
      StudyStore.activeHints = [];
      if (StudyStore.route === "review") render();
      else StudyRouter.go("review");
      scrollQuizIntoViewMobile();
    };
    const advanceReviewSession = async () => {
      const rs = StudyStore.reviewSession;
      if (!rs || !rs.active) return;
      const courseAtStart = StudyStore.course;
      const aliveIds = new Set(
        (StudyStore.state ? StudyStore.state.cards : [])
          .filter((c) => !c.forgotten && c.summary)
          .map((c) => c.memory_id)
      );
      let nextCursor = rs.cursor + 1;
      while (nextCursor < rs.queue.length && !aliveIds.has(rs.queue[nextCursor])) {
        nextCursor += 1;
      }
      rs.cursor = nextCursor;
      StudyStore.lastQuizResult = null;
      StudyStore.activeHints = [];
      if (nextCursor >= rs.queue.length) {
        StudyStore.activeQuiz = null;
        if (StudyStore.route === "review") render();
        return;
      }
      const r = await StudyApi.post("/api/study/quiz/start", { memory_id: rs.queue[nextCursor] });
      if (StudyStore.course !== courseAtStart || !StudyStore.reviewSession.active) return;
      StudyStore.activeQuiz = r.result;
      if (StudyStore.route === "review") render();
      scrollQuizIntoViewMobile();
    };

    const btnStartSession = document.getElementById("btn-start-review-session");
    if (btnStartSession) btnStartSession.onclick = () => runWithButtonLock(btnStartSession, async () => {
      try {
        const st = StudyStore.state;
        if (!st) return;
        const alive = st.cards.filter((c) => !c.forgotten && c.summary);
        const dueIds = st.due_reviews
          .map((d) => d.memory_id)
          .filter((id) => alive.some((c) => c.memory_id === id));
        const ids = dueIds.length ? dueIds : alive.filter((c) => !c.permanent).map((c) => c.memory_id);
        await startSessionWith(ids, 1);
      } catch (e) { showToast(e.message, "error"); }
    });
    const btnSessionSkip = document.getElementById("btn-session-skip");
    if (btnSessionSkip) btnSessionSkip.onclick = () => runWithButtonLock(btnSessionSkip, async () => {
      try { await advanceReviewSession(); }
      catch (e) { showToast(e.message, "error"); }
    });
    const btnSessionNext = document.getElementById("btn-session-next");
    if (btnSessionNext) btnSessionNext.onclick = () => runWithButtonLock(btnSessionNext, async () => {
      try { await advanceReviewSession(); }
      catch (e) { showToast(e.message, "error"); }
    });
    const btnSessionStop = document.getElementById("btn-session-stop");
    if (btnSessionStop) btnSessionStop.onclick = () => {
      StudyStore.resetReviewSession();
      StudyStore.activeQuiz = null;
      StudyStore.lastQuizResult = null;
      StudyStore.activeHints = [];
      if (StudyStore.route === "review") render();
    };
    const btnSessionRetry = document.getElementById("btn-session-retry-missed");
    if (btnSessionRetry) btnSessionRetry.onclick = () => runWithButtonLock(btnSessionRetry, async () => {
      try {
        const rs = StudyStore.reviewSession;
        const missedIds = (rs && Array.isArray(rs.missed)) ? rs.missed.slice() : [];
        const nextRound = (rs && rs.round ? rs.round : 1) + 1;
        await startSessionWith(missedIds, nextRound);
      } catch (e) { showToast(e.message, "error"); }
    });

    const fQuiz = document.getElementById("form-quiz-submit");
    guardFormSubmit(fQuiz, async () => {
      const courseAtStart = StudyStore.course;
      try {
        const fd = new FormData(fQuiz);
        const r = await StudyApi.post("/api/study/quiz/submit", {
          memory_id: fd.get("memory_id"),
          version: Number(fd.get("version")),
          response_text: fd.get("response_text"),
          pass_threshold: Number(StudyStore.prefs.pass_threshold || 0.6),
          auto_confirm: Boolean(StudyStore.prefs.auto_confirm_on_pass),
        });
        if (StudyStore.course !== courseAtStart) return;
        const res = r.result;
        StudyStore.lastQuizResult = res;
        StudyStore.activeQuiz = null;
        const rs = StudyStore.reviewSession;
        if (rs && rs.active && rs.cursor < rs.queue.length) {
          const gKey = `${res.memory_id}:${res.version}:${rs.cursor}`;
          if (rs.gradedKey !== gKey) {
            rs.gradedKey = gKey;
            rs.completed += 1;
            if (res.passed) {
              rs.passed += 1;
              if (!res.confirmed && !rs.newlyConfirmable.some((x) => x.memory_id === res.memory_id)) {
                const live = StudyStore.state && StudyStore.state.cards.find((c) => c.memory_id === res.memory_id);
                if (!live || !live.permanent) {
                  rs.newlyConfirmable.push({
                    memory_id: res.memory_id,
                    version: res.version,
                    canonical_key: live ? live.canonical_key : res.memory_id,
                  });
                }
              }
            } else if (!rs.missed.includes(res.memory_id)) {
              rs.missed.push(res.memory_id);
            }
          }
        }
        showToast(res.passed
          ? (res.confirmed ? "主动回忆检验通过，已自动钉为永久记忆！" : "主动回忆检验通过！")
          : "未达标，已拦截钉永久并安排复测");
        await StudyStore.refresh();
      } catch (e) { showToast(e.message, "error"); }
    });
    const quizRespEl = document.getElementById("input-quiz-resp");
    if (quizRespEl && fQuiz) quizRespEl.addEventListener("keydown", (ev) => {
      if ((ev.ctrlKey || ev.metaKey) && ev.key === "Enter") {
        ev.preventDefault();
        if (fQuiz.requestSubmit) fQuiz.requestSubmit();
        else fQuiz.dispatchEvent(new Event("submit", { cancelable: true }));
      }
    });

    // View 4 search & terms
    const fSearch = document.getElementById("form-search");
    guardFormSubmit(fSearch, async () => {
      const courseAtStart = StudyStore.course;
      try {
        const fd = new FormData(fSearch);
        const r = await StudyApi.post("/api/study/search/hybrid", {
          query: fd.get("query"),
          limit: Number(StudyStore.prefs.search_limit || 10),
        });
        if (StudyStore.course !== courseAtStart) return;
        StudyStore.lastSearchResult = r.result;
        if (StudyStore.route === "search") render();
      } catch (e) { showToast(e.message, "error"); }
    });

    const fGround = document.getElementById("form-ground-claim");
    const groundInput = document.getElementById("input-ground-claim");
    if (groundInput) {
      groundInput.addEventListener("input", () => {
        StudyStore.groundingClaimDraft = groundInput.value;
      });
    }
    if (fGround) fGround.onsubmit = async (ev) => {
      ev.preventDefault();
      if (StudyStore.groundingBusy) return;
      try {
        const fd = new FormData(fGround);
        const claim = normalizeGroundingClaim(fd.get("claim"));
        StudyStore.groundingClaimDraft = claim;
        const courseAtStart = StudyStore.course;
        setGroundingBusy(true);
        const r = await StudyApi.post("/api/study/ground-claim", { claim: claim, limit: 5 });
        if (StudyStore.course !== courseAtStart) return;
        StudyStore.lastGroundingResult = r.result;
        render();
      } catch (e) { showToast(e.message, "error"); }
      finally { setGroundingBusy(false); }
    };

    const fTerm = document.getElementById("form-term");
    guardFormSubmit(fTerm, async () => {
      const courseAtStart = StudyStore.course;
      try {
        const fd = new FormData(fTerm);
        await StudyApi.post("/api/study/glossary/upsert", Object.fromEntries(fd.entries()));
        if (StudyStore.course !== courseAtStart) return;
        StudyStore.editingTerm = null;
        showToast("术语已保存");
        await StudyStore.refresh();
      } catch (e) { showToast(e.message, "error"); }
    });
    const btnCancelEditTerm = document.getElementById("btn-cancel-edit-term");
    if (btnCancelEditTerm) btnCancelEditTerm.onclick = () => {
      StudyStore.editingTerm = null;
      render();
    };

    // View 5 relay copy / download / upload / export / import
    const btnExp = document.getElementById("btn-export-relay");
    if (btnExp) btnExp.onclick = () => runWithButtonLock(btnExp, async () => {
      const courseAtStart = StudyStore.course;
      try {
        const r = await StudyApi.post("/api/study/relay/export", {});
        if (StudyStore.course !== courseAtStart) return;
        StudyStore.relayExportText = JSON.stringify(r.result, null, 2);
        if (StudyStore.route === "ledger") render();
        showToast("已导出课程接力包");
      } catch (e) { showToast(e.message, "error"); }
    });

    const btnImp = document.getElementById("btn-import-relay");
    if (btnImp) btnImp.onclick = () => runWithButtonLock(btnImp, async () => {
      const courseAtStart = StudyStore.course;
      try {
        const raw = document.getElementById("relay-json").value;
        const bundle = JSON.parse(raw);
        const r = await StudyApi.post("/api/study/relay/import", { bundle });
        if (StudyStore.course !== courseAtStart) return;
        const errs = (r.result && r.result.errors) ? r.result.errors.length : 0;
        showToast(
          `已导入 ${r.result.imported_terms} 条术语，重放 ${r.result.replayed_ops} 条记录` +
          (errs ? `，失败 ${errs} 条` : ""),
          errs ? "error" : "ok"
        );
        await StudyStore.refresh();
      } catch (e) { showToast(e.message, "error"); }
    });

    const btnDeltaExp = document.getElementById("btn-export-delta");
    if (btnDeltaExp) btnDeltaExp.onclick = () => runWithButtonLock(btnDeltaExp, async () => {
      const courseAtStart = StudyStore.course;
      try {
        const r = await StudyApi.post("/api/study/relay/delta-export", {
          source_device: StudyStore.prefs.device_name || "local-web",
          use_cursor: true,
        });
        if (StudyStore.course !== courseAtStart) return;
        StudyStore.relayExportText = JSON.stringify(r.result, null, 2);
        await StudyStore.refresh();
        showToast(`已自上次游标导出增量接力包（含 ${r.result.import_ops.length} 条笔记）`);
      } catch (e) { showToast(e.message, "error"); }
    });

    const btnDeltaFull = document.getElementById("btn-export-delta-full");
    if (btnDeltaFull) btnDeltaFull.onclick = () => runWithButtonLock(btnDeltaFull, async () => {
      const courseAtStart = StudyStore.course;
      try {
        const r = await StudyApi.post("/api/study/relay/delta-export", {
          source_device: StudyStore.prefs.device_name || "local-web",
          since_ts: 0,
        });
        if (StudyStore.course !== courseAtStart) return;
        StudyStore.relayExportText = JSON.stringify(r.result, null, 2);
        await StudyStore.refresh();
        showToast(`已全量导出 Delta 接力包（含 ${r.result.import_ops.length} 条笔记）`);
      } catch (e) { showToast(e.message, "error"); }
    });

    const btnDeltaImp = document.getElementById("btn-import-delta");
    if (btnDeltaImp) btnDeltaImp.onclick = () => runWithButtonLock(btnDeltaImp, async () => {
      const courseAtStart = StudyStore.course;
      try {
        const raw = document.getElementById("relay-json").value;
        const packet = JSON.parse(raw);
        const r = await StudyApi.post("/api/study/relay/delta-import", { packet });
        if (StudyStore.course !== courseAtStart) return;
        const errs = (r.result && r.result.errors) ? r.result.errors.length : 0;
        showToast(
          r.result.already_applied
            ? `包 ${r.result.packet_id} 已应用（幂等跳过）`
            : `增量导入完成：术语 ${r.result.imported_terms}，记录 ${r.result.replayed_ops}，墓碑跳过 ${r.result.skipped_tombstoned}` +
              (errs ? `，失败 ${errs} 条` : ""),
          errs ? "error" : "ok"
        );
        await StudyStore.refresh();
      } catch (e) { showToast(e.message, "error"); }
    });

    const advToolsEl = document.getElementById("advanced-eval-tools");
    if (advToolsEl) {
      advToolsEl.addEventListener("toggle", () => {
        StudyStore.advancedToolsOpen = Boolean(advToolsEl.open);
      });
    }
    bindSyncBundleEvents();
    const btnMd = document.getElementById("btn-export-md");
    if (btnMd) btnMd.onclick = () => runWithButtonLock(btnMd, async () => {
      const courseAtStart = StudyStore.course;
      try {
        const chk = document.getElementById("chk-md-perm-only");
        const permOnly = chk ? chk.checked : Boolean(StudyStore.prefs.markdown_permanent_only);
        const r = await StudyApi.post("/api/study/relay/markdown", { permanent_only: permOnly });
        if (StudyStore.course !== courseAtStart) return;
        StudyStore.relayExportText = r.result.markdown;
        if (StudyStore.route === "ledger") render();
        showToast(`已导出 Markdown（${r.result.note_count} 条${permOnly ? "永久" : "可见"}笔记，已排除敏感反思）`);
      } catch (e) { showToast(e.message, "error"); }
    });

    const btnAnki = document.getElementById("btn-export-anki-tsv");
    if (btnAnki) btnAnki.onclick = () => runWithButtonLock(btnAnki, async () => {
      const courseAtStart = StudyStore.course;
      try {
        const chk = document.getElementById("chk-md-perm-only");
        const permOnly = chk ? chk.checked : Boolean(StudyStore.prefs.markdown_permanent_only);
        const r = await StudyApi.post("/api/study/export/anki-tsv", { permanent_only: permOnly });
        if (StudyStore.course !== courseAtStart) return;
        const res = r.result || {};
        const tsv = String(res.tsv || "");
        StudyStore.relayExportText = tsv;
        if (StudyStore.route === "ledger") render();
        const blob = new Blob(["\uFEFF" + tsv], { type: "text/tab-separated-values;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `studyledger-${courseAtStart}-anki.tsv`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        showToast(`已导出 Anki 卡片 TSV（${res.card_count || 0} 张，UTF-8 BOM，已排除敏感反思）`);
      } catch (e) { showToast(e.message, "error"); }
    });

    const btnPrint = document.getElementById("btn-print-cheatsheet");
    if (btnPrint) btnPrint.onclick = () => {
      const printRoot = document.getElementById("print-sheet-root");
      const st = StudyStore.state;
      if (!printRoot || !st) return;
      const chk = document.getElementById("chk-md-perm-only");
      const permOnly = chk ? chk.checked : Boolean(StudyStore.prefs.markdown_permanent_only);
      const cards = st.cards.filter((c) => !c.forgotten && c.summary && (!permOnly || c.permanent));
      if (!cards.length) {
        showToast(permOnly ? "当前无已永久知识卡可打印，可取消「仅已永久」后重试" : "当前无可打印的知识卡", "warn");
        return;
      }
      const cardsHtml = cards.map((c) => {
        const concepts = Array.isArray(c.key_concepts) && c.key_concepts.length && !c.text_erased
          ? `要点：${c.key_concepts.map(esc).join(" / ")}`
          : "";
        const ref = c.source_ref ? `出处：${esc(c.source_ref)}` : "";
        const flags = [
          c.permanent ? "已永久" : "待巩固",
          c.is_demo ? "演示数据" : "",
        ].filter(Boolean).join(" · ");
        return `
          <div class="print-card">
            <div class="print-card-head">
              <span>${esc(c.canonical_key)} <span class="print-card-tag">· ${esc(c.lecture_id)}</span></span>
              <span class="print-card-tag">${esc(flags)}</span>
            </div>
            <div class="print-card-body">${esc(c.summary)}</div>
            ${(concepts || ref) ? `<div class="print-card-foot">${[concepts, ref].filter(Boolean).join(" ｜ ")}</div>` : ""}
          </div>`;
      }).join("");
      printRoot.innerHTML = `
        <div class="print-header">
          <h1>学迹 StudyLedger · 考前速查表（${esc(st.active_course)}）</h1>
          <div class="print-meta">范围：${permOnly ? "仅已永久卡片" : "全部活跃卡片"}（共 ${cards.length} 张） · 时钟：${esc(fmtDay(st.server_clock_now))} · 隐私声明：已严格排除个人敏感反思</div>
        </div>
        ${cardsHtml}`;
      if (typeof window.print === "function") window.print();
    };

    const btnCopyRelay = document.getElementById("btn-copy-relay");
    if (btnCopyRelay) btnCopyRelay.onclick = async () => {
      const area = document.getElementById("relay-json");
      const text = area ? area.value : "";
      if (!text) { showToast("文本框为空，请先导出内容", "error"); return; }
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(text);
        } else if (area) {
          area.select();
          document.execCommand("copy");
        }
        showToast("已复制到剪贴板");
      } catch (_e) {
        if (area) { area.focus(); area.select(); }
        showToast("浏览器禁止自动复制，已全选文本请按 Ctrl+C", "error");
      }
    };

    const btnDlRelay = document.getElementById("btn-download-relay");
    if (btnDlRelay) btnDlRelay.onclick = () => {
      const area = document.getElementById("relay-json");
      const text = area ? area.value : "";
      if (!text) { showToast("文本框为空，请先导出内容", "error"); return; }
      const isJson = text.trim().startsWith("{");
      const ext = isJson ? "json" : "md";
      const mime = isJson ? "application/json;charset=utf-8" : "text/markdown;charset=utf-8";
      const blob = new Blob([text], { type: mime });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `studyledger-${StudyStore.course}.${ext}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast(`已触发下载：studyledger-${StudyStore.course}.${ext}`);
    };

    const btnUploadRelay = document.getElementById("btn-upload-relay-file");
    const fileInputRelay = document.getElementById("relay-file-input");
    if (btnUploadRelay && fileInputRelay) {
      btnUploadRelay.onclick = () => fileInputRelay.click();
      fileInputRelay.onchange = () => {
        const f = fileInputRelay.files && fileInputRelay.files[0];
        if (!f) return;
        const reader = new FileReader();
        reader.onload = () => {
          StudyStore.relayExportText = String(reader.result || "");
          const area = document.getElementById("relay-json");
          if (area) area.value = StudyStore.relayExportText;
          showToast(`已载入文件：${f.name}`);
          fileInputRelay.value = "";
        };
        reader.onerror = () => { fileInputRelay.value = ""; showToast("读取文件失败", "error"); };
        reader.readAsText(f, "utf-8");
      };
    }

    const btnEval = document.getElementById("btn-run-eval-smoke");
    if (btnEval) btnEval.onclick = () => runWithButtonLock(btnEval, async () => {
      try {
        const r = await StudyApi.post("/api/study/eval/smoke", {});
        StudyStore.evalSmokeResult = r.result;
        if (StudyStore.route === "ledger") render();
        showToast("合成语料对照评测冒烟完成（结果已显式标注）");
      } catch (e) { showToast(e.message, "error"); }
    });

    const selBenchPreset = document.getElementById("sel-bench-preset");
    if (selBenchPreset) selBenchPreset.onchange = () => {
      StudyStore.benchPreset = selBenchPreset.value || "50,200";
    };
    const btnBench = document.getElementById("btn-run-scale-bench");
    if (btnBench) btnBench.onclick = () => runWithButtonLock(btnBench, async () => {
      try {
        const preset = (document.getElementById("sel-bench-preset") || {}).value || StudyStore.benchPreset || "50,200";
        StudyStore.benchPreset = preset;
        const counts = preset.split(",").map((x) => parseInt(x.trim(), 10)).filter((n) => Number.isFinite(n) && n >= 1);
        showToast(`正在隔离临时库执行规模压测 (${counts.join("/")})，请稍候…`);
        const r = await StudyApi.post("/api/study/eval/benchmark", { counts, compare_wal: true });
        StudyStore.benchResult = r.result;
        if (StudyStore.route === "ledger") render();
        showToast("端侧规模压测完成（delete vs WAL）");
      } catch (e) { showToast(e.message, "error"); }
    });
    const btnCopyBench = document.getElementById("btn-copy-bench-md");
    if (btnCopyBench) btnCopyBench.onclick = async () => {
      const md = (StudyStore.benchResult && StudyStore.benchResult.markdown) || "";
      if (!md) return;
      try {
        await navigator.clipboard.writeText(md);
        showToast("已复制 Markdown 压测表");
      } catch (_e) {
        showToast("剪贴板不可用，请手动选中表格复制", "warn");
      }
    };

    const fPilotEnroll = document.getElementById("form-pilot-enroll");
    guardFormSubmit(fPilotEnroll, async () => {
      const courseAtStart = StudyStore.course;
      try {
        const fd = new FormData(fPilotEnroll);
        const r = await StudyApi.post("/api/study/pilot/enroll", {
          participant_code: fd.get("participant_code"),
        });
        if (StudyStore.course !== courseAtStart) return;
        StudyStore.lastPilotEnroll = r.result;
        showToast(r.result.already_enrolled ? "该脱敏参与者已登记" : `已脱敏登记并分配至 ${r.result.arm}`);
        await StudyStore.refresh();
      } catch (e) { showToast(e.message, "error"); }
    });

    const btnPilotSmoke = document.getElementById("btn-run-pilot-smoke");
    if (btnPilotSmoke) btnPilotSmoke.onclick = () => runWithButtonLock(btnPilotSmoke, async () => {
      try {
        const r = await StudyApi.post("/api/study/pilot/smoke", {});
        StudyStore.pilotSmokeResult = r.result;
        if (StudyStore.route === "ledger") render();
        showToast("实验三试点聚合冒烟完成（synthetic_smoke 已明标）");
      } catch (e) { showToast(e.message, "error"); }
    });

    const btnPilotMd = document.getElementById("btn-export-pilot-md");
    if (btnPilotMd) btnPilotMd.onclick = () => runWithButtonLock(btnPilotMd, async () => {
      const courseAtStart = StudyStore.course;
      try {
        const r = await StudyApi.post("/api/study/pilot/report", {});
        if (StudyStore.course !== courseAtStart) return;
        StudyStore.relayExportText = r.result.markdown;
        if (StudyStore.route === "ledger") render();
        showToast("已导出实验三脱敏试点 Markdown 报告至上方文本框");
      } catch (e) { showToast(e.message, "error"); }
    });

    const fPilotQuiz = document.getElementById("form-pilot-quiz");
    guardFormSubmit(fPilotQuiz, async () => {
      const courseAtStart = StudyStore.course;
      try {
        const fd = new FormData(fPilotQuiz);
        const delayHrs = Number(fd.get("delay_hours"));
        const nowTs = StudyStore.state ? StudyStore.state.server_clock_now : Date.now() / 1000;
        const r = await StudyApi.post("/api/study/pilot/quiz", {
          participant_hash: fd.get("participant_hash"),
          memory_id: fd.get("memory_id"),
          response_text: fd.get("response_text"),
          study_ts: nowTs - delayHrs * 3600,
          quiz_ts: nowTs,
        });
        if (StudyStore.course !== courseAtStart) return;
        showToast(`匿名成绩已记录：得分 ${Math.round(r.result.score * 100)}%（满48h=${r.result.eligible_48h ? "是" : "否"}）`);
        await StudyStore.refresh();
      } catch (e) { showToast(e.message, "error"); }
    });

    // View 6 Settings bindings
    document.querySelectorAll("[data-pref-theme]").forEach((btn) => {
      btn.onclick = () => savePrefPatch({ theme: btn.getAttribute("data-pref-theme") }, { toastMsg: "已切换并保存主题" });
    });
    document.querySelectorAll("[data-pref-font]").forEach((btn) => {
      btn.onclick = () => savePrefPatch({ font_scale: btn.getAttribute("data-pref-font") }, { toastMsg: "已更新字号设置" });
    });
    document.querySelectorAll("[data-pref-density]").forEach((btn) => {
      btn.onclick = () => savePrefPatch({ density: btn.getAttribute("data-pref-density") }, { toastMsg: "已更新布局密度" });
    });
    document.querySelectorAll("[data-pref-bool]").forEach((chk) => {
      chk.onchange = () => {
        const key = chk.getAttribute("data-pref-bool");
        const patch = {};
        patch[key] = Boolean(chk.checked);
        savePrefPatch(patch, { rerender: false, toastMsg: "已保存偏好开关" });
      };
    });
    const thrSlider = document.getElementById("pref-pass-threshold");
    const thrValEl = document.getElementById("pref-pass-threshold-val");
    if (thrSlider && thrValEl) {
      thrSlider.oninput = () => { thrValEl.textContent = thrSlider.value + "%"; };
    }
    const btnSaveSettings = document.getElementById("btn-save-settings");
    if (btnSaveSettings) btnSaveSettings.onclick = async () => {
      const devEl = document.getElementById("pref-device-name");
      const lecEl = document.getElementById("pref-default-lecture");
      const srcEl = document.getElementById("pref-default-source");
      const limEl = document.getElementById("pref-search-limit");
      const autoEl = document.getElementById("pref-auto-confirm");
      const mdEl = document.getElementById("pref-md-perm-only");
      const patch = {
        pass_threshold: thrSlider ? Number(thrSlider.value) / 100 : StudyStore.prefs.pass_threshold,
        search_limit: limEl ? Number(limEl.value) : StudyStore.prefs.search_limit,
        default_source_type: srcEl ? srcEl.value : StudyStore.prefs.default_source_type,
        default_lecture: lecEl ? lecEl.value.trim() : StudyStore.prefs.default_lecture,
        device_name: devEl ? devEl.value.trim() : StudyStore.prefs.device_name,
        auto_confirm_on_pass: autoEl ? Boolean(autoEl.checked) : StudyStore.prefs.auto_confirm_on_pass,
        markdown_permanent_only: mdEl ? Boolean(mdEl.checked) : StudyStore.prefs.markdown_permanent_only,
      };
      await savePrefPatch(patch, { rerender: true, toastMsg: "全部个性化设置已保存至本地旁路库" });
    };
    const btnResetSettings = document.getElementById("btn-reset-settings");
    if (btnResetSettings) btnResetSettings.onclick = async () => {
      try {
        const r = await StudyApi.post("/api/study/preferences/reset", {});
        StudyStore.prefs = mergePrefs(r.result);
        applyPrefs(StudyStore.prefs);
        saveCachedPrefs(StudyStore.prefs);
        if (StudyStore.state) StudyStore.state.preferences = StudyStore.prefs;
        render();
        showToast("已恢复全部默认设置");
      } catch (e) { showToast(e.message, "error"); }
    };
    const btnExportSettings = document.getElementById("btn-export-settings");
    if (btnExportSettings) btnExportSettings.onclick = () => {
      const jsonText = JSON.stringify(StudyStore.prefs, null, 2);
      const blob = new Blob([jsonText], { type: "application/json;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "studyledger-preferences.json";
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast("已导出非敏感个性化设置 JSON");
    };

    // Generic data-action bindings
    document.querySelectorAll("[data-action]").forEach((btn) => {
      btn.onclick = () => runWithButtonLock(btn, async () => {
        const act = btn.getAttribute("data-action");
        const id = btn.getAttribute("data-id");
        const ver = Number(btn.getAttribute("data-ver"));
        const courseAtStart = StudyStore.course;
        try {
          if (act === "pick-correct") {
            StudyStore.selectedCardId = id;
            StudyRouter.go("correct");
          } else if (act === "pick-quiz" || act === "start-quiz" || act === "practice-weak") {
            const r = await StudyApi.post("/api/study/quiz/start", { memory_id: id });
            if (StudyStore.course !== courseAtStart) return;
            StudyStore.resetReviewSession();
            StudyStore.activeQuiz = r.result;
            StudyStore.lastQuizResult = null;
            StudyStore.activeHints = [];
            StudyRouter.go("review");
            scrollQuizIntoViewMobile();
          } else if (act === "socratic-hint") {
            const level = Number(btn.getAttribute("data-level") || 1);
            const r = await StudyApi.post("/api/study/quiz/hint", { memory_id: id, hint_level: level });
            if (StudyStore.course !== courseAtStart) return;
            const existing = StudyStore.activeHints.filter((h) => h.hint_level !== r.result.hint_level);
            existing.push(r.result);
            existing.sort((a, b) => a.hint_level - b.hint_level);
            StudyStore.activeHints = existing;
            const hintsBox = document.getElementById("socratic-hints-box");
            if (hintsBox) {
              hintsBox.innerHTML = StudyStore.activeHints.map((h) =>
                `<div class="note-item is-permanent" style="margin:6px 0;padding:9px 11px;"><span class="pill ok">L${esc(h.hint_level)}</span> ${esc(h.hint_text)}</div>`
              ).join("");
            } else if (StudyStore.route === "review") {
              render();
            }
            showToast(`已生成 L${r.result.hint_level} 无剧透提示`);
          } else if (act === "confirm-after-recall") {
            const r = await StudyApi.post("/api/study/confirm", { memory_id: id, version: ver });
            if (StudyStore.course !== courseAtStart) return;
            showToast(r.result.confirmed ? "已确认钉为永久记忆" : ("未确认：" + r.result.confirm_blocked_reason), r.result.confirmed ? "ok" : "error");
            await StudyStore.refresh();
          } else if (act === "open-ticket") {
            StudyStore.clearTicket();
            const ticketSeq = StudyStore.ticketReqSeq;
            const r = await StudyApi.post("/api/study/ticket/reflection", { memory_id: id, version: ver, field_keys: ["reflection"] });
            if (StudyStore.course !== courseAtStart || ticketSeq !== StudyStore.ticketReqSeq) return;
            if (!r.result.opened) throw new Error(r.result.reason || "票据签发失败");
            const totalTtl = Math.max(1, r.result.expires_in_seconds);
            const deadline = Date.now() + totalTtl * 1000;
            StudyStore.ticketState = { memory_id: id, values: r.result.values, remaining: r.result.expires_in_seconds, totalTtl };
            const existingBox = document.getElementById("ticket-box");
            if (existingBox) existingBox.remove();
            const panel = document.getElementById("quiz-workspace") || document.querySelector("#view-root .grid-2 > .card:last-child");
            if (panel) {
              const wrap = document.createElement("div");
              wrap.innerHTML = `
                <div class="ticket-box" id="ticket-box">
                  <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
                    <strong>5 秒短时内存票据已兑现</strong>
                    <span id="ticket-rem-pill" class="pill ok">剩余 ${r.result.expires_in_seconds.toFixed(1)}s 自动收回</span>
                  </div>
                  <div id="ticket-rem-meter" class="meter"><div id="ticket-rem-bar" style="width:100%"></div></div>
                  <div class="raw-box" style="margin-top:8px;">${esc(JSON.stringify(r.result.values, null, 2))}</div>
                </div>`;
              panel.appendChild(wrap.firstElementChild);
            } else if (StudyStore.route === "review") {
              render();
            }
            StudyStore.ticketTimer = setInterval(() => {
              if (!StudyStore.ticketState) {
                StudyStore.clearTicket();
                return;
              }
              const rem = (deadline - Date.now()) / 1000;
              if (rem <= 0) {
                StudyStore.clearTicket();
                const box = document.getElementById("ticket-box");
                if (box) box.remove();
                showToast("5 秒短时票据已过期并自动收回敏感内容");
                return;
              }
              StudyStore.ticketState.remaining = rem;
              const pill = document.getElementById("ticket-rem-pill");
              const meter = document.getElementById("ticket-rem-meter");
              const bar = document.getElementById("ticket-rem-bar");
              if (pill) {
                pill.textContent = "剩余 " + rem.toFixed(1) + "s 自动收回";
                pill.className = "pill " + (rem > 1.5 ? "ok" : "danger");
              }
              if (meter) meter.className = "meter " + (rem > 1.5 ? "" : "danger");
              if (bar) bar.style.width = Math.max(0, Math.min(100, (rem / totalTtl) * 100)) + "%";
            }, 250);
          } else if (act === "quick-search-term") {
            const q = btn.getAttribute("data-query") || "";
            const r = await StudyApi.post("/api/study/search/hybrid", {
              query: q,
              limit: Number(StudyStore.prefs.search_limit || 10),
            });
            if (StudyStore.course !== courseAtStart) return;
            StudyStore.lastSearchResult = r.result;
            if (StudyStore.route === "search") {
              render();
              const qInp = document.getElementById("input-search-query");
              if (qInp) qInp.value = q;
            }
          } else if (act === "edit-term") {
            const ck = btn.getAttribute("data-ck");
            const tc = btn.getAttribute("data-course");
            const found = s && s.glossary_terms
              ? s.glossary_terms.find((t) => t.canonical_key === ck && t.course_id === tc)
              : null;
            if (found) {
              StudyStore.editingTerm = found;
              render();
              const f = document.getElementById("form-term");
              if (f && f.scrollIntoView) f.scrollIntoView({ behavior: StudyStore.prefs.reduce_motion ? "auto" : "smooth", block: "nearest" });
            }
          } else if (act === "arm-erase") {
            StudyStore.armedEraseId = id;
            render();
          } else if (act === "cancel-erase") {
            StudyStore.armedEraseId = null;
            render();
          } else if (act === "del-term") {
            const r = await StudyApi.post("/api/study/glossary/delete", {
              canonical_key: btn.getAttribute("data-ck"),
              term_course: btn.getAttribute("data-course"),
            });
            if (StudyStore.course !== courseAtStart) return;
            if (!r.result || !r.result.deleted) {
              showToast("未找到可删除的术语条目", "error");
            } else {
              showToast("术语已删除");
            }
            await StudyStore.refresh();
          } else if (act === "clock-adv") {
            await StudyApi.post("/api/study/clock", { advance_days: Number(btn.getAttribute("data-days")) });
            if (StudyStore.course !== courseAtStart) return;
            showToast("模拟时钟已推进");
            await StudyStore.refresh();
          } else if (act === "forget-soft") {
            const r = await StudyApi.post("/api/study/forget", { memory_id: id, erase_text: false });
            if (StudyStore.course !== courseAtStart) return;
            if (!r.result || !r.result.forgotten) {
              showToast("逻辑遗忘未生效（可能已遗忘或权限不足）", "error");
            } else {
              showToast("已逻辑遗忘（隐藏 + 墓碑，保留原文供审计）");
            }
            await StudyStore.refresh();
          } else if (act === "forget-erase") {
            const r = await StudyApi.post("/api/study/forget", { memory_id: id, erase_text: true });
            if (StudyStore.course !== courseAtStart) return;
            if (!r.result || !r.result.forgotten) {
              showToast("物理擦除未生效（可能权限不足或记忆不存在）", "error");
            } else {
              showToast("已物理擦除主库与旁路库原文，并写入防重放墓碑");
            }
            await StudyStore.refresh();
          }
        } catch (e) { showToast(e.message, "error"); }
      });
    });
  }


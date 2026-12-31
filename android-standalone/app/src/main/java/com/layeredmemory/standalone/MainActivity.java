// SPDX-License-Identifier: MIT
package com.layeredmemory.standalone;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Bitmap;
import android.os.Bundle;
import android.util.Log;
import android.view.View;
import android.webkit.ConsoleMessage;
import android.webkit.JavascriptInterface;
import android.webkit.RenderProcessGoneDetail;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.TextView;
import android.widget.Toast;

import com.chaquo.python.PyObject;
import com.chaquo.python.Python;
import com.chaquo.python.android.AndroidPlatform;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.util.Collections;

/**
 * Standalone offline host: embedded CPython MemoryService plus the in-process
 * layered-memory-web workbench. No companion computer or adb reverse required.
 */
public final class MainActivity extends Activity {
    private static final String TAG = "LMStandalone";

    private TextView engineStatus;
    private TextView studyStatus;
    private TextView captureStatus;
    private TextView recallStatus;
    private TextView workbenchStatus;
    private TextView nativeWorkbenchOut;
    private EditText captureQuestion;
    private EditText captureAnswer;
    private EditText captureSource;
    private EditText searchQuery;
    private EditText claimQuery;
    private View devChromePanel;
    private View studyLoadingOverlay;
    private TextView studyLoadingMessage;
    private View btnStudyRetry;
    private View btnStudyFallback;
    private View advancedDiagPanel;
    private View studyPanel;
    private View capturePanel;
    private View recallPanel;
    private View workbenchPanel;
    private View nativeWorkbench;
    private FrameLayout studyHost;
    private FrameLayout workbenchHost;
    private WebView studyView;
    private WebView workbenchView;
    private PyObject runtime;
    private JSONObject engineInfo;
    private volatile boolean engineReady;
    private volatile boolean engineStarting;
    private volatile boolean workbenchStarting;
    private BackupExport backupExport;
    private SyncBundlePanel syncPanel;
    private OcrCaptureHelper ocrHelper;
    private boolean studyLoaded;
    private boolean studyMainFrameError;
    private boolean workbenchLoaded;
    private int currentTab = 3;
    private String lastSharedText = "";
    private String pendingStudyShare = "";
    private final StringBuilder workbenchConsole = new StringBuilder();

    private static final int TAB_CAPTURE = 0;
    private static final int TAB_RECALL = 1;
    private static final int TAB_WORKBENCH = 2;
    private static final int TAB_STUDY = 3;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        engineStatus = (TextView) findViewById(R.id.engine_status);
        studyStatus = (TextView) findViewById(R.id.study_status);
        captureStatus = (TextView) findViewById(R.id.capture_status);
        recallStatus = (TextView) findViewById(R.id.recall_status);
        workbenchStatus = (TextView) findViewById(R.id.workbench_status);
        nativeWorkbenchOut = (TextView) findViewById(R.id.native_workbench_out);
        captureQuestion = (EditText) findViewById(R.id.capture_question);
        captureAnswer = (EditText) findViewById(R.id.capture_answer);
        captureSource = (EditText) findViewById(R.id.capture_source);
        searchQuery = (EditText) findViewById(R.id.search_query);
        claimQuery = (EditText) findViewById(R.id.claim_query);
        devChromePanel = findViewById(R.id.dev_chrome_panel);
        studyLoadingOverlay = findViewById(R.id.study_loading_overlay);
        studyLoadingMessage = (TextView) findViewById(R.id.study_loading_message);
        btnStudyRetry = findViewById(R.id.btn_study_retry);
        btnStudyFallback = findViewById(R.id.btn_study_fallback);
        advancedDiagPanel = findViewById(R.id.advanced_diag_panel);
        studyPanel = findViewById(R.id.study_panel);
        capturePanel = findViewById(R.id.capture_panel);
        recallPanel = findViewById(R.id.recall_panel);
        workbenchPanel = findViewById(R.id.workbench_panel);
        nativeWorkbench = findViewById(R.id.native_workbench);
        studyHost = (FrameLayout) findViewById(R.id.study_host);
        workbenchHost = (FrameLayout) findViewById(R.id.workbench_host);

        bindTabs();
        bindActions(savedInstanceState);
        if (ocrHelper != null) {
            ocrHelper.restoreState(savedInstanceState);
            ocrHelper.sweepStaleCaptures();
        }
        showTab(TAB_STUDY);
        startEmbeddedEngine();
        if (savedInstanceState == null) handleShareIntent(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleShareIntent(intent);
    }

    private void bindTabs() {
        findViewById(R.id.btn_toggle_dev_chrome)
                .setOnClickListener(
                        v -> {
                            if (devChromePanel != null) {
                                int next = devChromePanel.getVisibility() == View.VISIBLE
                                        ? View.GONE
                                        : View.VISIBLE;
                                devChromePanel.setVisibility(next);
                            }
                        });
        findViewById(R.id.btn_quick_backup_sync)
                .setOnClickListener(
                        v -> {
                            if (currentTab == TAB_RECALL) {
                                showTab(TAB_STUDY);
                            } else {
                                if (devChromePanel != null) {
                                    devChromePanel.setVisibility(View.GONE);
                                }
                                showTab(TAB_RECALL);
                            }
                        });
        if (btnStudyRetry != null) {
            btnStudyRetry.setOnClickListener(v -> retryStudyLoad());
        }
        if (btnStudyFallback != null) {
            btnStudyFallback.setOnClickListener(
                    v -> {
                        hideStudyLoadingOverlay();
                        if (devChromePanel != null) {
                            devChromePanel.setVisibility(View.VISIBLE);
                        }
                        showTab(TAB_RECALL);
                    });
        }
        View toggleDiag = findViewById(R.id.btn_toggle_advanced_diag);
        if (toggleDiag != null) {
            toggleDiag.setOnClickListener(
                    v -> {
                        if (advancedDiagPanel != null) {
                            int next = advancedDiagPanel.getVisibility() == View.VISIBLE
                                    ? View.GONE
                                    : View.VISIBLE;
                            advancedDiagPanel.setVisibility(next);
                        }
                    });
        }
        findViewById(R.id.tab_study)
                .setOnClickListener(
                        new View.OnClickListener() {
                            @Override
                            public void onClick(View v) {
                                showTab(TAB_STUDY);
                            }
                        });
        findViewById(R.id.tab_capture)
                .setOnClickListener(
                        new View.OnClickListener() {
                            @Override
                            public void onClick(View v) {
                                showTab(TAB_CAPTURE);
                            }
                        });
        findViewById(R.id.tab_recall)
                .setOnClickListener(
                        new View.OnClickListener() {
                            @Override
                            public void onClick(View v) {
                                showTab(TAB_RECALL);
                            }
                        });
        findViewById(R.id.tab_workbench)
                .setOnClickListener(
                        new View.OnClickListener() {
                            @Override
                            public void onClick(View v) {
                                showTab(TAB_WORKBENCH);
                            }
                        });
    }

    private void bindActions(Bundle savedInstanceState) {
        findViewById(R.id.btn_record)
                .setOnClickListener(
                        new View.OnClickListener() {
                            @Override
                            public void onClick(View v) {
                                runEngineTask("record");
                            }
                        });
        findViewById(R.id.btn_consolidate)
                .setOnClickListener(
                        new View.OnClickListener() {
                            @Override
                            public void onClick(View v) {
                                runEngineTask("consolidate");
                            }
                        });
        findViewById(R.id.btn_confirm)
                .setOnClickListener(
                        new View.OnClickListener() {
                            @Override
                            public void onClick(View v) {
                                runEngineTask("confirm");
                            }
                        });
        findViewById(R.id.btn_search)
                .setOnClickListener(
                        new View.OnClickListener() {
                            @Override
                            public void onClick(View v) {
                                runEngineTask("search");
                            }
                        });
        findViewById(R.id.btn_verify_claim)
                .setOnClickListener(
                        new View.OnClickListener() {
                            @Override
                            public void onClick(View v) {
                                runEngineTask("verify_claim");
                            }
                        });
        findViewById(R.id.btn_share_to_study)
                .setOnClickListener(
                        new View.OnClickListener() {
                            @Override
                            public void onClick(View v) {
                                sendCaptureTextToStudy();
                            }
                        });
        findViewById(R.id.btn_preview_decay)
                .setOnClickListener(
                        new View.OnClickListener() {
                            @Override
                            public void onClick(View v) {
                                runEngineTask("preview_decay");
                            }
                        });
        findViewById(R.id.btn_doctor)
                .setOnClickListener(
                        new View.OnClickListener() {
                            @Override
                            public void onClick(View v) {
                                runEngineTask("doctor");
                            }
                        });
        ocrHelper = new OcrCaptureHelper(
                this,
                new OcrCaptureHelper.Callback() {
                    @Override
                    public void onCaptured(
                            String sourceType,
                            String sourceRef,
                            String rawText,
                            String thumbnailDataUrl) {
                        deliverNativeInputToStudy(
                                sourceType, sourceRef, rawText, thumbnailDataUrl);
                    }

                    @Override
                    public void onStatus(String message, String kind) {
                        runOnUiThread(
                                new Runnable() {
                                    @Override
                                    public void run() {
                                        studyStatus.setText(message);
                                        if (studyView != null && studyLoaded) {
                                            String js = "if(window.__studyNativeStatus)"
                                                    + "{window.__studyNativeStatus("
                                                    + JSONObject.quote(message)
                                                    + ","
                                                    + JSONObject.quote(kind)
                                                    + ");}";
                                            studyView.evaluateJavascript(js, null);
                                        }
                                    }
                                });
                    }
                });
        findViewById(R.id.btn_study_camera_ocr)
                .setOnClickListener(v -> ocrHelper.startCameraOcr());
        findViewById(R.id.btn_study_gallery_ocr)
                .setOnClickListener(v -> ocrHelper.startGalleryOcr());
        findViewById(R.id.btn_study_voice)
                .setOnClickListener(v -> ocrHelper.startVoiceInput());
        backupExport = new BackupExport(this, directory -> {
            JSONObject result = callJson("prepare_backup", directory.getAbsolutePath());
            if (!result.getBoolean("ok")) throw new IllegalStateException("Backup failed");
            return result.getLong("size_bytes");
        });
        syncPanel = new SyncBundlePanel(
                this,
                new SyncBundlePanel.Bridge() {
                    @Override
                    public JSONObject callJson(String method, Object... args) throws Exception {
                        return MainActivity.this.callJson(method, args);
                    }

                    @Override
                    public String callText(String method, Object... args) throws Exception {
                        return MainActivity.this.callText(method, args);
                    }

                    @Override
                    public boolean engineReady() {
                        return engineReady;
                    }
                },
                savedInstanceState);
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        if (ocrHelper != null) {
            ocrHelper.saveState(outState);
        }
        if (syncPanel != null) {
            syncPanel.saveState(outState);
        }
    }

    @Override
    public Object onRetainNonConfigurationInstance() {
        return backupExport.retainPending();
    }

    @Override
    public void onRequestPermissionsResult(
            int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (ocrHelper != null) {
            ocrHelper.onRequestPermissionsResult(requestCode, grantResults);
        }
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == BackupExport.REQUEST) {
            showTab(TAB_RECALL);
            backupExport.onResult(result, data);
            return;
        }
        if (syncPanel != null && syncPanel.onActivityResult(request, result, data)) {
            showTab(TAB_RECALL);
            return;
        }
        if (ocrHelper != null) {
            ocrHelper.onActivityResult(request, result, data);
        }
    }

    private void configureWorkbench() {
        try {
            workbenchView = new WebView(this);
            workbenchHost.addView(
                    workbenchView,
                    new FrameLayout.LayoutParams(
                            FrameLayout.LayoutParams.MATCH_PARENT,
                            FrameLayout.LayoutParams.MATCH_PARENT));
        } catch (Throwable exc) {
            Log.w(TAG, "WebView unavailable; using native workbench fallback", exc);
            workbenchView = null;
            showNativeWorkbench(getString(R.string.workbench_webview_unavailable, String.valueOf(exc.getMessage())));
            return;
        }
        WebSettings settings = workbenchView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setUseWideViewPort(true);
        settings.setLoadWithOverviewMode(true);
        settings.setCacheMode(WebSettings.LOAD_NO_CACHE);
        workbenchView.setBackgroundColor(0xFF0B1020);
        workbenchView.setLayerType(View.LAYER_TYPE_SOFTWARE, null);
        workbenchView.setWebViewClient(
                new WebViewClient() {
                    @Override
                    public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                        // Page navigation must never forward the private bootstrap header.
                        return true;
                    }

                    @Override
                    public void onPageStarted(WebView view, String url, Bitmap favicon) {
                        workbenchStatus.setText(getString(R.string.workbench_loading));
                    }

                    @Override
                    public void onPageFinished(WebView view, String url) {
                        view.evaluateJavascript(
                                "(function(){var t=document.querySelectorAll('.tab-btn');"
                                        + "return (document.title||'')+' tabs='+t.length;})()",
                                new android.webkit.ValueCallback<String>() {
                                    @Override
                                    public void onReceiveValue(String value) {
                                        String decoded = value == null ? "" : value.replace("\"", "");
                                        if (decoded.contains("tabs=10")) {
                                            workbenchStatus.setText(getString(R.string.workbench_loaded, decoded));
                                            workbenchLoaded = true;
                                        } else if (workbenchConsole.length() > 0) {
                                            workbenchStatus.setText(
                                                    getString(
                                                            R.string.workbench_js_error,
                                                            workbenchConsole.toString().trim()));
                                        } else {
                                            workbenchStatus.setText(getString(R.string.workbench_loaded, decoded));
                                        }
                                    }
                                });
                    }

                    @Override
                    public void onReceivedError(
                            WebView view, WebResourceRequest request, WebResourceError error) {
                        if (request != null && request.isForMainFrame()) {
                            String detail =
                                    error == null ? "load failed" : String.valueOf(error.getDescription());
                            workbenchStatus.setText(getString(R.string.workbench_failed, detail));
                            showNativeWorkbench(getString(R.string.workbench_webview_failed, detail));
                        }
                    }

                    @Override
                    public boolean onRenderProcessGone(WebView view, RenderProcessGoneDetail detail) {
                        workbenchLoaded = false;
                        showNativeWorkbench(getString(R.string.workbench_renderer_crashed));
                        return true;
                    }
                });
        workbenchView.setWebChromeClient(
                new WebChromeClient() {
                    @Override
                    public boolean onConsoleMessage(ConsoleMessage consoleMessage) {
                        if (consoleMessage != null
                                && consoleMessage.messageLevel() == ConsoleMessage.MessageLevel.ERROR) {
                            if (workbenchConsole.length() < 2000) {
                                workbenchConsole
                                        .append(consoleMessage.message())
                                        .append(" @")
                                        .append(consoleMessage.lineNumber())
                                        .append('\n');
                            }
                        }
                        return true;
                    }
                });
    }

    private void startEmbeddedEngine() {
        if (engineStarting) {
            return;
        }
        engineStarting = true;
        engineStatus.setTextColor(getColor(R.color.muted));
        engineStatus.setText(getString(R.string.engine_starting));
        showStudyLoadingOverlay(getString(R.string.loading_engine_hint));
        new Thread(
                        new Runnable() {
                            @Override
                            public void run() {
                                try {
                                    if (!Python.isStarted()) {
                                        Python.start(new AndroidPlatform(MainActivity.this));
                                    }
                                    Python py = Python.getInstance();
                                    runtime = py.getModule("mobile_runtime");
                                    File dbFile = new File(getFilesDir(), "layered_memory.db");
                                    // Lazy-start the general 10-tab workbench only when opened.
                                    JSONObject status =
                                            callJson(
                                                    "init_and_start_server",
                                                    dbFile.getAbsolutePath(),
                                                    "127.0.0.1",
                                                    0,
                                                    false,
                                                    false);
                                    if (status.optBoolean("ok", false)) {
                                        status = callJson("start_study_server", "127.0.0.1", 0);
                                    }
                                    engineInfo = status;
                                    engineReady = status.optBoolean("ok", false);
                                    final String banner = formatBanner(status);
                                    Log.i(TAG, "engine ready schema_version="
                                            + status.optInt("schema_version")
                                            + " application_id="
                                            + status.optString("application_id_hex"));
                                    runOnUiThread(
                                            new Runnable() {
                                                @Override
                                                public void run() {
                                                    engineStatus.setText(banner);
                                                    if (engineReady) {
                                                        backupExport.engineReady();
                                                        if (syncPanel != null) {
                                                            syncPanel.engineReady();
                                                        }
                                                        if (currentTab == TAB_WORKBENCH) {
                                                            maybeLoadWorkbench();
                                                        } else if (currentTab == TAB_STUDY
                                                                || (pendingStudyShare != null
                                                                        && !pendingStudyShare.isEmpty())) {
                                                            maybeLoadStudy();
                                                        }
                                                    }
                                                    captureStatus.setText(
                                                            getString(R.string.engine_ready_capture));
                                                    if (!engineReady) {
                                                        showStudyLoadError(
                                                                getString(R.string.study_server_unavailable),
                                                                true);
                                                    }
                                                }
                                            });
                                } catch (final Exception exc) {
                                    Log.e(TAG, "engine start failed", exc);
                                    final String err = getString(
                                            R.string.engine_failed,
                                            String.valueOf(exc.getMessage()));
                                    runOnUiThread(
                                            new Runnable() {
                                                @Override
                                                public void run() {
                                                    engineStatus.setText(err);
                                                    engineStatus.setTextColor(getColor(R.color.danger));
                                                    showStudyLoadError(err, true);
                                                }
                                            });
                                } finally {
                                    engineStarting = false;
                                }
                            }
                        },
                        "lm-engine-start")
                .start();
    }

    private void handleShareIntent(Intent intent) {
        if (intent == null) {
            return;
        }
        if (!Intent.ACTION_SEND.equals(intent.getAction())) {
            return;
        }
        final String shared = intent.getStringExtra(Intent.EXTRA_TEXT);
        if (shared == null || shared.trim().isEmpty()) {
            return;
        }
        lastSharedText = shared;
        final boolean studyWasActive = currentTab == TAB_STUDY;
        showTab(TAB_CAPTURE);
        captureQuestion.setText(getString(R.string.capture_shared_note));
        captureAnswer.setText(shared);
        captureSource.setText("android-share");
        captureStatus.setText(getString(R.string.capture_recording_share));
        if (studyWasActive) {
            queueShareForStudy(shared);
        }
        new Thread(
                        new Runnable() {
                            @Override
                            public void run() {
                                waitForEngine();
                                try {
                                    JSONObject result = callJson("record_shared_text", shared);
                                    final String text = getString(
                                            R.string.capture_share_done,
                                            result.getJSONObject("record").getInt("point_id"));
                                    runOnUiThread(
                                            new Runnable() {
                                                @Override
                                                public void run() {
                                                    captureStatus.setText(text);
                                                }
                                            });
                                } catch (final Exception exc) {
                                    runOnUiThread(
                                            new Runnable() {
                                                @Override
                                                public void run() {
                                                    captureStatus.setText(getString(R.string.capture_share_failed));
                                                }
                                            });
                                }
                            }
                        },
                        "lm-share")
                .start();
    }

    private void sendCaptureTextToStudy() {
        String text = captureAnswer.getText().toString();
        if (text.trim().isEmpty()) {
            text = lastSharedText;
        }
        if (text == null || text.trim().isEmpty()) {
            captureStatus.setText(getString(R.string.capture_nothing_to_send));
            return;
        }
        lastSharedText = text;
        queueShareForStudy(text);
        showTab(TAB_STUDY);
    }

    private void queueShareForStudy(String text) {
        pendingStudyShare = text == null ? "" : text;
        maybeLoadStudy();
        deliverPendingShareToStudy();
    }

    private void deliverPendingShareToStudy() {
        final String text = pendingStudyShare;
        if (text == null || text.trim().isEmpty()) {
            return;
        }
        runOnUiThread(
                new Runnable() {
                    @Override
                    public void run() {
                        if (studyView == null || !studyLoaded) {
                            maybeLoadStudy();
                            studyStatus.setText(getString(R.string.study_share_waiting));
                            return;
                        }
                        String js = "if(window.__studyReceiveNativeInput)"
                                + "{window.__studyReceiveNativeInput("
                                + JSONObject.quote("share")
                                + ","
                                + JSONObject.quote(text)
                                + ");}";
                        studyView.evaluateJavascript(js, null);
                        pendingStudyShare = "";
                        studyStatus.setText(getString(R.string.study_share_placed));
                    }
                });
    }

    private void runEngineTask(final String action) {
        if (!engineReady && runtime == null) {
            Toast.makeText(this, getString(R.string.engine_still_starting), Toast.LENGTH_SHORT).show();
        }
        new Thread(
                        new Runnable() {
                            @Override
                            public void run() {
                                waitForEngine();
                                try {
                                    final String message = executeAction(action);
                                    runOnUiThread(
                                            new Runnable() {
                                                @Override
                                                public void run() {
                                                    if ("search".equals(action)
                                                            || "preview_decay".equals(action)
                                                            || "doctor".equals(action)
                                                            || "verify_claim".equals(action)) {
                                                        recallStatus.setText(message);
                                                    } else {
                                                        captureStatus.setText(message);
                                                    }
                                                }
                                            });
                                } catch (final Exception exc) {
                                    runOnUiThread(
                                            new Runnable() {
                                                @Override
                                                public void run() {
                                                    String err = getString(R.string.action_failed, action);
                                                    captureStatus.setText(err);
                                                    recallStatus.setText(err);
                                                }
                                            });
                                }
                            }
                        },
                        "lm-" + action)
                .start();
    }

    private String executeAction(String action) throws Exception {
        if ("record".equals(action)) {
            String question = captureQuestion.getText().toString().trim();
            String answer = captureAnswer.getText().toString().trim();
            String source = captureSource.getText().toString().trim();
            if (question.isEmpty() || answer.isEmpty()) {
                return getString(R.string.record_required);
            }
            JSONObject recorded =
                    source.isEmpty()
                            ? callJson("record_point", question, answer)
                            : callJson("record_point", question, answer, source);
            return getString(
                    R.string.record_done,
                    recorded.optInt("point_id"),
                    recorded.optString("source_key"));
        }
        if ("consolidate".equals(action)) {
            JSONObject consolidated = callJson("consolidate_memory");
            return getString(
                    R.string.consolidate_done,
                    consolidated.optString("status"),
                    consolidated.optString("memory_id"),
                    consolidated.optInt("version"));
        }
        if ("confirm".equals(action)) {
            JSONObject confirmed = callJson("confirm_memory");
            return getString(
                    R.string.confirm_done,
                    String.valueOf(confirmed.optBoolean("ok")),
                    confirmed.optString("memory_id"),
                    confirmed.optInt("confirmed_version"));
        }
        if ("verify_claim".equals(action)) {
            String claim = claimQuery.getText().toString().trim();
            if (claim.isEmpty()) {
                claim = searchQuery.getText().toString().trim();
            }
            if (claim.isEmpty()) {
                return getString(R.string.claim_required);
            }
            JSONObject grounded = callJson("verify_claim", claim);
            return getString(
                    R.string.verify_claim_done,
                    grounded.optString("verdict"),
                    String.valueOf(grounded.optDouble("confidence")),
                    grounded.optJSONArray("citations") == null
                            ? 0
                            : grounded.optJSONArray("citations").length());
        }
        if ("search".equals(action)) {
            String query = searchQuery.getText().toString().trim();
            if (query.isEmpty()) {
                query = captureAnswer.getText().toString().trim();
            }
            JSONObject searched = callJson("search_memories", query, 10);
            StringBuilder out = new StringBuilder();
            out.append(
                            getString(
                                    R.string.search_hits,
                                    searched.optInt("hit_count"),
                                    String.valueOf(searched.optJSONArray("point_ids"))))
                    .append('\n');
            JSONArray hits = searched.optJSONArray("hits");
            if (hits != null) {
                for (int i = 0; i < hits.length(); i++) {
                    JSONObject hit = hits.getJSONObject(i);
                    out.append(
                                    getString(
                                            R.string.search_hit_row,
                                            hit.optString("level"),
                                            String.valueOf(hit.optDouble("score")),
                                            hit.optString("memory_id"),
                                            hit.optString("summary")))
                            .append('\n');
                }
            }
            return out.toString().trim();
        }
        if ("preview_decay".equals(action)) {
            JSONObject preview = callJson("preview_decay");
            return getString(
                    R.string.preview_decay_done,
                    preview.optInt("action_count"),
                    preview.optInt("memory_count"),
                    preview.optInt("stage_count"),
                    preview.optString("plan_id"));
        }
        if ("doctor".equals(action)) {
            JSONObject report = callJson("run_doctor");
            return getString(
                    R.string.doctor_done,
                    report.optString("status"),
                    nestedSchema(report),
                    nestedAppId(report));
        }
        return getString(R.string.action_unknown);
    }

    private String nestedSchema(JSONObject report) {
        JSONObject db = report.optJSONObject("database");
        if (db != null && db.has("user_version")) {
            return String.valueOf(db.optInt("user_version"));
        }
        return String.valueOf(report.optInt("schema_version", 4));
    }

    private String nestedAppId(JSONObject report) {
        JSONObject db = report.optJSONObject("database");
        if (db != null && db.has("application_id")) {
            return "0x" + Integer.toHexString(db.optInt("application_id")).toUpperCase();
        }
        return "0x4D454D33";
    }

    private JSONObject callJson(String method, Object... args) throws Exception {
        if (runtime == null) {
            throw new IllegalStateException("Python runtime is not ready");
        }
        PyObject result = runtime.callAttr(method, args);
        String json = runtime.callAttr("to_json", result).toString();
        return new JSONObject(json);
    }

    private String callText(String method, Object... args) throws Exception {
        if (runtime == null) {
            throw new IllegalStateException("Python runtime is not ready");
        }
        PyObject result = runtime.callAttr(method, args);
        return result == null ? "" : result.toString();
    }

    private void waitForEngine() {
        for (int i = 0; i < 100 && (runtime == null || !engineReady); i++) {
            try {
                Thread.sleep(100);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    private String formatBanner(JSONObject status) {
        String url = status.optString("url", "");
        if (url.isEmpty() || "null".equals(url)) {
            url = status.optString("study_url", "");
        }
        return getString(R.string.engine_banner)
                + "\ndb="
                + status.optString("db_path")
                + "\nschema_version="
                + status.optInt("schema_version")
                + " application_id="
                + status.optString("application_id_hex")
                + "\npython="
                + status.optString("python_version")
                + " package="
                + status.optString("package_version")
                + "\n"
                + url;
    }

    private void showTab(int tab) {
        currentTab = tab;
        studyPanel.setVisibility(tab == TAB_STUDY ? View.VISIBLE : View.GONE);
        capturePanel.setVisibility(tab == TAB_CAPTURE ? View.VISIBLE : View.GONE);
        recallPanel.setVisibility(tab == TAB_RECALL ? View.VISIBLE : View.GONE);
        workbenchPanel.setVisibility(tab == TAB_WORKBENCH ? View.VISIBLE : View.GONE);
        if (tab == TAB_WORKBENCH) {
            maybeLoadWorkbench();
        } else if (tab == TAB_STUDY) {
            maybeLoadStudy();
        }
    }

    private final class StudyAndroidBridge {
        @JavascriptInterface
        public void startCameraOcr() {
            runOnUiThread(() -> {
                if (ocrHelper != null) ocrHelper.startCameraOcr();
            });
        }

        @JavascriptInterface
        public void startGalleryOcr() {
            runOnUiThread(() -> {
                if (ocrHelper != null) ocrHelper.startGalleryOcr();
            });
        }

        @JavascriptInterface
        public void startVoiceInput() {
            runOnUiThread(() -> {
                if (ocrHelper != null) ocrHelper.startVoiceInput();
            });
        }
    }

    private void configureStudyView() {
        try {
            studyView = new WebView(this);
            studyHost.addView(
                    studyView,
                    new FrameLayout.LayoutParams(
                            FrameLayout.LayoutParams.MATCH_PARENT,
                            FrameLayout.LayoutParams.MATCH_PARENT));
        } catch (Throwable exc) {
            Log.w(TAG, "StudyLedger WebView unavailable", exc);
            studyView = null;
            showStudyLoadError(getString(R.string.study_webview_unavailable), false);
            return;
        }
        WebSettings settings = studyView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setUseWideViewPort(true);
        settings.setLoadWithOverviewMode(true);
        settings.setCacheMode(WebSettings.LOAD_NO_CACHE);
        studyView.addJavascriptInterface(new StudyAndroidBridge(), "StudyAndroid");
        studyView.setWebViewClient(
                new WebViewClient() {
                    @Override
                    public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                        // Never forward the private bootstrap header on external navigation.
                        return true;
                    }

                    @Override
                    public void onPageStarted(WebView view, String url, Bitmap favicon) {
                        studyMainFrameError = false;
                        studyStatus.setText(getString(R.string.study_loading));
                    }

                    @Override
                    public void onPageFinished(WebView view, String url) {
                        if (studyMainFrameError) {
                            return;
                        }
                        studyLoaded = true;
                        hideStudyLoadingOverlay();
                        studyStatus.setText(getString(R.string.app_subtitle_ready));
                        deliverPendingShareToStudy();
                    }

                    @Override
                    public void onReceivedError(
                            WebView view, WebResourceRequest request, WebResourceError error) {
                        if (request != null && request.isForMainFrame()) {
                            studyMainFrameError = true;
                            studyLoaded = false;
                            showStudyLoadError(getString(R.string.study_load_failed), true);
                        }
                    }

                    @Override
                    public boolean onRenderProcessGone(WebView view, RenderProcessGoneDetail detail) {
                        studyLoaded = false;
                        studyMainFrameError = false;
                        if (studyView != null) {
                            studyHost.removeView(studyView);
                            try {
                                studyView.destroy();
                            } catch (Throwable ignored) {
                                // Renderer already exited.
                            }
                            studyView = null;
                        }
                        showStudyLoadError(getString(R.string.study_renderer_restarted), true);
                        return true;
                    }
                });
    }

    private void showStudyLoadingOverlay(String message) {
        if (studyLoadingMessage != null && message != null) {
            studyLoadingMessage.setText(message);
        }
        if (btnStudyRetry != null) {
            btnStudyRetry.setVisibility(View.GONE);
        }
        if (btnStudyFallback != null) {
            btnStudyFallback.setVisibility(View.GONE);
        }
        if (studyLoadingOverlay != null) {
            studyLoadingOverlay.setVisibility(View.VISIBLE);
        }
    }

    private void hideStudyLoadingOverlay() {
        if (studyLoadingOverlay != null) {
            studyLoadingOverlay.setVisibility(View.GONE);
        }
    }

    private void showStudyLoadError(String message, boolean allowRetry) {
        studyStatus.setText(message);
        if (devChromePanel != null) {
            devChromePanel.setVisibility(View.VISIBLE);
        }
        if (studyLoadingMessage != null) {
            studyLoadingMessage.setText(message);
        }
        if (btnStudyRetry != null) {
            btnStudyRetry.setVisibility(allowRetry ? View.VISIBLE : View.GONE);
        }
        if (btnStudyFallback != null) {
            btnStudyFallback.setVisibility(View.VISIBLE);
        }
        if (studyLoadingOverlay != null) {
            studyLoadingOverlay.setVisibility(View.VISIBLE);
        }
    }

    private void retryStudyLoad() {
        studyMainFrameError = false;
        studyLoaded = false;
        if (!engineReady || engineInfo == null) {
            startEmbeddedEngine();
            return;
        }
        int port = engineInfo.optInt("study_port");
        String token = engineInfo.optString("study_token");
        if (port < 1 || port > 65535 || token.isEmpty()) {
            startEmbeddedEngine();
            return;
        }
        maybeLoadStudy();
    }

    private void maybeLoadStudy() {
        if (!engineReady || engineInfo == null) {
            studyStatus.setText(getString(R.string.study_waiting_server));
            return;
        }
        int port = engineInfo.optInt("study_port");
        String token = engineInfo.optString("study_token");
        if (port < 1 || port > 65535 || token.isEmpty()) {
            showStudyLoadError(getString(R.string.study_server_unavailable), true);
            return;
        }
        String url = "http://127.0.0.1:" + port + "/";
        if (studyView == null) {
            configureStudyView();
        }
        if (studyView == null) {
            return;
        }
        if (!studyLoaded) {
            showStudyLoadingOverlay(getString(R.string.study_loading));
            studyStatus.setText(getString(R.string.study_loading_url, url));
            try {
                studyView.loadUrl(url, Collections.singletonMap("X-LM-Operator-Token", token));
            } catch (Throwable exc) {
                studyMainFrameError = true;
                showStudyLoadError(
                        getString(R.string.study_load_failed_detail, String.valueOf(exc.getMessage())),
                        true);
            }
        }
    }

    private void deliverNativeInputToStudy(
            String sourceType, String sourceRef, String rawText, String thumbnailDataUrl) {
        runOnUiThread(
                new Runnable() {
                    @Override
                    public void run() {
                        showTab(TAB_STUDY);
                        if (studyView == null || !studyLoaded) {
                            captureQuestion.setText(
                                    "asr_voice".equals(sourceType)
                                            ? getString(R.string.capture_voice_note)
                                            : getString(R.string.capture_board_ocr));
                            captureAnswer.setText(rawText);
                            captureSource.setText(sourceRef);
                            showTab(TAB_CAPTURE);
                            captureStatus.setText(
                                    getString(R.string.capture_native_chars, rawText.length()));
                            return;
                        }
                        try {
                            JSONObject payload = new JSONObject();
                            payload.put("source_type", sourceType);
                            payload.put("source_ref", sourceRef);
                            payload.put("raw_text", rawText);
                            payload.put("auto_extract", true);
                            if (thumbnailDataUrl != null && !thumbnailDataUrl.isEmpty()) {
                                payload.put("thumbnail_data_url", thumbnailDataUrl);
                            }
                            String js = "if(window.__studyReceiveNativeInput)"
                                    + "{window.__studyReceiveNativeInput("
                                    + payload.toString()
                                    + ");}";
                            studyView.evaluateJavascript(js, null);
                            studyStatus.setText(
                                    getString(R.string.study_captured_chars, rawText.length(), sourceType));
                        } catch (Exception exc) {
                            studyStatus.setText(getString(R.string.study_capture_failed));
                        }
                    }
                });
    }

    private void maybeLoadWorkbench() {
        if (!engineReady || engineInfo == null) {
            workbenchStatus.setText(getString(R.string.workbench_waiting_server));
            return;
        }
        int port = engineInfo.optInt("port");
        String token = engineInfo.optString("token");
        if (port < 1 || port > 65535 || token.isEmpty()) {
            if (workbenchStarting) {
                return;
            }
            workbenchStarting = true;
            workbenchStatus.setText(getString(R.string.workbench_starting_lazy));
            new Thread(
                            () -> {
                                try {
                                    final JSONObject updated =
                                            callJson("ensure_workbench_server", "127.0.0.1", 0);
                                    runOnUiThread(
                                            () -> {
                                                workbenchStarting = false;
                                                engineInfo = updated;
                                                if (updated.optInt("port") >= 1
                                                        && !updated.optString("token").isEmpty()) {
                                                    maybeLoadWorkbench();
                                                } else {
                                                    showNativeWorkbench(
                                                            getString(R.string.workbench_unavailable));
                                                }
                                            });
                                } catch (final Exception exc) {
                                    runOnUiThread(
                                            () -> {
                                                workbenchStarting = false;
                                                showNativeWorkbench(
                                                        getString(
                                                                R.string.workbench_load_failed,
                                                                String.valueOf(exc.getMessage())));
                                            });
                                }
                            },
                            "lm-workbench-start")
                    .start();
            return;
        }
        String url = "http://127.0.0.1:" + port + "/mobile";
        if (workbenchView == null && nativeWorkbench.getVisibility() != View.VISIBLE) {
            configureWorkbench();
        }
        if (workbenchView == null || nativeWorkbench.getVisibility() == View.VISIBLE) {
            showNativeWorkbench(getString(R.string.workbench_native_fallback));
            return;
        }
        if (!workbenchLoaded) {
            workbenchStatus.setText(getString(R.string.study_loading_url, url));
            try {
                workbenchView.loadUrl(url, Collections.singletonMap("X-LM-Operator-Token", token));
            } catch (Throwable exc) {
                showNativeWorkbench(
                        getString(R.string.workbench_load_failed, String.valueOf(exc.getMessage())));
            }
        }
    }

    private void showNativeWorkbench(String reason) {
        if (workbenchView != null) {
            workbenchView.setVisibility(View.GONE);
        }
        nativeWorkbench.setVisibility(View.VISIBLE);
        workbenchStatus.setText(reason);
        new Thread(
                        new Runnable() {
                            @Override
                            public void run() {
                                try {
                                    JSONObject doctor = callJson("run_doctor");
                                    JSONObject preview = callJson("preview_decay");
                                    JSONObject status = callJson("runtime_status");
                                    final String text =
                                            getString(
                                                    R.string.workbench_native_summary,
                                                    status.optString("engine"),
                                                    status.optString("mobile_url"),
                                                    doctor.optString("status"),
                                                    preview.optInt("action_count"));
                                    runOnUiThread(
                                            new Runnable() {
                                                @Override
                                                public void run() {
                                                    nativeWorkbenchOut.setText(text);
                                                }
                                            });
                                } catch (final Exception exc) {
                                    runOnUiThread(
                                            new Runnable() {
                                                @Override
                                                public void run() {
                                                    nativeWorkbenchOut.setText(
                                                            getString(
                                                                    R.string.workbench_native_failed,
                                                                    String.valueOf(exc.getMessage())));
                                                }
                                            });
                                }
                            }
                        },
                        "lm-native-workbench")
                .start();
    }

    @Override
    protected void onDestroy() {
        if (ocrHelper != null && isFinishing() && !isChangingConfigurations()) {
            ocrHelper.cleanup();
        }
        backupExport.destroy();
        if (syncPanel != null) {
            syncPanel.destroy();
        }
        if (studyView != null) {
            try {
                studyView.destroy();
            } catch (Throwable ignored) {
                // TCG emulators can kill the WebView renderer during teardown.
            }
        }
        if (workbenchView != null) {
            try {
                workbenchView.destroy();
            } catch (Throwable ignored) {
                // TCG emulators can kill the WebView renderer during teardown.
            }
        }
        super.onDestroy();
    }
}

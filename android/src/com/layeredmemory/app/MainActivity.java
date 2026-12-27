// SPDX-License-Identifier: MIT
package com.layeredmemory.app;

import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.view.View;
import android.os.Build;
import android.webkit.RenderProcessGoneDetail;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.net.URLEncoder;
import java.util.List;

/**
 * Dual-mode mobile companion: live workbench WebView, native capture/recall,
 * and on-device SQLite when the phone is offline.
 */
public final class MainActivity extends Activity {
    private static final String PREFS = "layered_memory_mobile";
    private static final String LOOPBACK_URL = "http://127.0.0.1:8765";
    private static final String EMULATOR_URL = "http://10.0.2.2:8765";

    private EditText serverUrl;
    private EditText operatorToken;
    private TextView healthBadge;
    private TextView readonlyBadge;
    private WebView workbenchView;
    private View capturePanel;
    private View offlinePanel;
    private EditText captureQuestion;
    private EditText captureAnswer;
    private EditText captureSource;
    private EditText searchQuery;
    private TextView captureStatus;
    private TextView offlineSummary;
    private TextView offlineList;
    private LocalMemoryDbHelper db;
    private boolean lastReadOnly;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        db = new LocalMemoryDbHelper(this);

        serverUrl = (EditText) findViewById(R.id.server_url);
        operatorToken = (EditText) findViewById(R.id.operator_token);
        healthBadge = (TextView) findViewById(R.id.health_badge);
        readonlyBadge = (TextView) findViewById(R.id.readonly_badge);
        workbenchView = (WebView) findViewById(R.id.workbench_view);
        capturePanel = findViewById(R.id.capture_panel);
        offlinePanel = findViewById(R.id.offline_panel);
        captureQuestion = (EditText) findViewById(R.id.capture_question);
        captureAnswer = (EditText) findViewById(R.id.capture_answer);
        captureSource = (EditText) findViewById(R.id.capture_source);
        searchQuery = (EditText) findViewById(R.id.search_query);
        captureStatus = (TextView) findViewById(R.id.capture_status);
        offlineSummary = (TextView) findViewById(R.id.offline_summary);
        offlineList = (TextView) findViewById(R.id.offline_list);

        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        serverUrl.setText(prefs.getString("server_url", LOOPBACK_URL));
        operatorToken.setText(prefs.getString("operator_token", ""));

        WebSettings settings = workbenchView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        workbenchView.setBackgroundColor(0xFF0B1020);
        workbenchView.setWebViewClient(
                new WebViewClient() {
                    @Override
                    public boolean onRenderProcessGone(WebView view, RenderProcessGoneDetail detail) {
                        // Keep the companion alive if the system WebView renderer dies
                        // (common on software-emulated / low-memory devices).
                        if (Build.VERSION.SDK_INT >= 26) {
                            view.loadUrl(serverUrl.getText().toString().trim());
                        }
                        return true;
                    }
                });

        findViewById(R.id.toggle_emulator_host).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        String current = serverUrl.getText().toString().trim();
                        serverUrl.setText(EMULATOR_URL.equals(current) ? LOOPBACK_URL : EMULATOR_URL);
                    }
                });
        findViewById(R.id.probe_connection).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        probeAndMaybeLoadWorkbench(true);
                    }
                });
        findViewById(R.id.tab_workbench).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        showTab(0);
                    }
                });
        findViewById(R.id.tab_capture).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        showTab(1);
                    }
                });
        findViewById(R.id.tab_offline).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        showTab(2);
                        refreshOffline();
                    }
                });
        ((Button) findViewById(R.id.record_remote)).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        recordRemote();
                    }
                });
        ((Button) findViewById(R.id.record_local)).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        recordLocal();
                    }
                });
        ((Button) findViewById(R.id.search_remote)).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        searchRemote();
                    }
                });
        ((Button) findViewById(R.id.search_local)).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        searchLocal();
                    }
                });
        ((Button) findViewById(R.id.load_doctor)).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        loadDoctor();
                    }
                });
        ((Button) findViewById(R.id.sync_to_server)).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        syncPending();
                    }
                });

        handleShareIntent(getIntent());
        showTab(0);
        probeAndMaybeLoadWorkbench(false);
        refreshOffline();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleShareIntent(intent);
    }

    @Override
    protected void onDestroy() {
        if (db != null) {
            db.close();
        }
        super.onDestroy();
    }

    private void handleShareIntent(Intent intent) {
        if (intent == null) {
            return;
        }
        if (!Intent.ACTION_SEND.equals(intent.getAction())) {
            return;
        }
        String type = intent.getType();
        if (type == null || !type.startsWith("text/")) {
            return;
        }
        CharSequence extra = intent.getCharSequenceExtra(Intent.EXTRA_TEXT);
        if (extra == null) {
            return;
        }
        String shared = extra.toString();
        captureAnswer.setText(shared);
        if (captureQuestion.getText().toString().trim().isEmpty()) {
            captureQuestion.setText("shared note");
        }
        showTab(1);
        captureStatus.setText("Shared text loaded into Quick-Capture.");
    }

    private void showTab(int index) {
        workbenchView.setVisibility(index == 0 ? View.VISIBLE : View.GONE);
        capturePanel.setVisibility(index == 1 ? View.VISIBLE : View.GONE);
        offlinePanel.setVisibility(index == 2 ? View.VISIBLE : View.GONE);
    }

    private void persistConnection() {
        getSharedPreferences(PREFS, MODE_PRIVATE)
                .edit()
                .putString("server_url", serverUrl.getText().toString().trim())
                .putString("operator_token", operatorToken.getText().toString().trim())
                .apply();
    }

    private ServerClient client() {
        persistConnection();
        return new ServerClient(
                serverUrl.getText().toString().trim(), operatorToken.getText().toString().trim());
    }

    private void probeAndMaybeLoadWorkbench(final boolean toastOnError) {
        final String url = serverUrl.getText().toString().trim();
        if (!ServerClient.isAllowedDevUrl(url)) {
            healthBadge.setText("blocked host");
            healthBadge.setTextColor(getColor(R.color.danger));
            if (toastOnError) {
                Toast.makeText(this, "HTTP is limited to loopback, emulator, and LAN hosts", Toast.LENGTH_LONG)
                        .show();
            }
            return;
        }
        healthBadge.setText("probing…");
        new Thread(
                        new Runnable() {
                            @Override
                            public void run() {
                                String healthText = "offline";
                                int healthColor = R.color.danger;
                                String readOnlyText = "";
                                boolean loadWorkbench = false;
                                try {
                                    ServerClient api = client();
                                    ServerClient.Response health = api.get("/api/health");
                                    if (health.status == 200) {
                                        healthText = "online";
                                        healthColor = R.color.ok;
                                        loadWorkbench = true;
                                    }
                                    if (!operatorToken.getText().toString().trim().isEmpty()) {
                                        ServerClient.Response caps = api.get("/api/workbench/capabilities");
                                        if (caps.ok()) {
                                            lastReadOnly = caps.json.optBoolean("read_only", false);
                                            readOnlyText = lastReadOnly ? "read-only" : "writable";
                                        } else {
                                            ServerClient.Response doctor = api.get("/api/health/doctor");
                                            if (doctor.status == 200) {
                                                readOnlyText = "doctor ok";
                                            }
                                        }
                                    }
                                } catch (Exception exc) {
                                    healthText = "offline";
                                    healthColor = R.color.warn;
                                }
                                final String healthFinal = healthText;
                                final int colorFinal = healthColor;
                                final String readOnlyFinal = readOnlyText;
                                final boolean loadFinal = loadWorkbench;
                                runOnUiThread(
                                        new Runnable() {
                                            @Override
                                            public void run() {
                                                healthBadge.setText(healthFinal);
                                                healthBadge.setTextColor(getColor(colorFinal));
                                                readonlyBadge.setText(readOnlyFinal);
                                                if (loadFinal) {
                                                    workbenchView.loadUrl(url.endsWith("/") ? url : url + "/");
                                                } else if (toastOnError) {
                                                    captureStatus.setText("Server probe failed for " + url);
                                                }
                                            }
                                        });
                            }
                        })
                .start();
    }

    private void recordRemote() {
        if (lastReadOnly) {
            captureStatus.setText("Server is read-only; saved locally instead.");
            recordLocal();
            return;
        }
        final String question = captureQuestion.getText().toString().trim();
        final String answer = captureAnswer.getText().toString().trim();
        final String source = captureSource.getText().toString().trim();
        if (question.isEmpty() || answer.isEmpty() || source.isEmpty()) {
            captureStatus.setText("question, answer, and source_key are required");
            return;
        }
        captureStatus.setText("recording…");
        new Thread(
                        new Runnable() {
                            @Override
                            public void run() {
                                String message;
                                try {
                                    JSONObject payload = new JSONObject();
                                    payload.put("question", question);
                                    payload.put("answer", answer);
                                    payload.put("source_key", source);
                                    ServerClient.Response res = client().post("/api/record", payload);
                                    if (res.ok()) {
                                        message = "Recorded point_id=" + res.json.opt("point_id");
                                    } else {
                                        message = "Record failed: " + res.status + " " + res.body;
                                    }
                                } catch (Exception exc) {
                                    message = "Record error: " + exc.getMessage();
                                }
                                final String out = message;
                                runOnUiThread(
                                        new Runnable() {
                                            @Override
                                            public void run() {
                                                captureStatus.setText(out);
                                            }
                                        });
                            }
                        })
                .start();
    }

    private void recordLocal() {
        String question = captureQuestion.getText().toString().trim();
        String answer = captureAnswer.getText().toString().trim();
        String source = captureSource.getText().toString().trim();
        if (question.isEmpty() || answer.isEmpty()) {
            captureStatus.setText("question and answer are required");
            return;
        }
        if (source.isEmpty()) {
            source = "android-offline";
        }
        long id = db.insertCapture(question, answer, source);
        captureStatus.setText("Saved offline capture #" + id);
        refreshOffline();
    }

    private void searchRemote() {
        final String query = searchQuery.getText().toString().trim();
        captureStatus.setText("searching…");
        new Thread(
                        new Runnable() {
                            @Override
                            public void run() {
                                String message;
                                try {
                                    ServerClient api = client();
                                    String encoded = URLEncoder.encode(query, "UTF-8");
                                    ServerClient.Response res = api.get("/api/search?query=" + encoded + "&limit=10");
                                    if (!res.ok()) {
                                        JSONObject payload = new JSONObject();
                                        payload.put("query", query);
                                        payload.put("limit", 10);
                                        res = api.post("/api/search", payload);
                                    }
                                    if (!res.ok()) {
                                        res = api.get("/api/recall/explain?query=" + encoded + "&limit=10");
                                    }
                                    message = formatSearch(res);
                                } catch (Exception exc) {
                                    message = "Search error: " + exc.getMessage();
                                }
                                final String out = message;
                                runOnUiThread(
                                        new Runnable() {
                                            @Override
                                            public void run() {
                                                captureStatus.setText(out);
                                            }
                                        });
                            }
                        })
                .start();
    }

    private void searchLocal() {
        List<LocalMemoryDbHelper.Capture> hits = db.search(searchQuery.getText().toString());
        captureStatus.setText(formatLocal(hits));
    }

    private void loadDoctor() {
        captureStatus.setText("loading doctor…");
        new Thread(
                        new Runnable() {
                            @Override
                            public void run() {
                                String message;
                                try {
                                    ServerClient api = client();
                                    ServerClient.Response caps = api.get("/api/workbench/capabilities");
                                    ServerClient.Response doctor = api.get("/api/health/doctor");
                                    StringBuilder sb = new StringBuilder();
                                    if (caps.json != null) {
                                        sb.append("capabilities read_only=")
                                                .append(caps.json.optBoolean("read_only", false))
                                                .append(" modules=")
                                                .append(caps.json.optJSONArray("modules") == null
                                                        ? 0
                                                        : caps.json.optJSONArray("modules").length())
                                                .append('\n');
                                    } else {
                                        sb.append("capabilities: ").append(caps.status).append('\n');
                                    }
                                    if (doctor.json != null) {
                                        JSONObject report = doctor.json.optJSONObject("report");
                                        if (report != null) {
                                            sb.append("doctor status=").append(report.optString("status"));
                                        } else {
                                            sb.append(doctor.body);
                                        }
                                    } else {
                                        sb.append("doctor: ").append(doctor.status);
                                    }
                                    message = sb.toString();
                                } catch (Exception exc) {
                                    message = "Doctor error: " + exc.getMessage();
                                }
                                final String out = message;
                                runOnUiThread(
                                        new Runnable() {
                                            @Override
                                            public void run() {
                                                captureStatus.setText(out);
                                            }
                                        });
                            }
                        })
                .start();
    }

    private void syncPending() {
        offlineSummary.setText("syncing…");
        new Thread(
                        new Runnable() {
                            @Override
                            public void run() {
                                int synced = 0;
                                int failed = 0;
                                String error = "";
                                try {
                                    ServerClient api = client();
                                    List<LocalMemoryDbHelper.Capture> pending = db.listPending();
                                    for (int i = 0; i < pending.size(); i++) {
                                        LocalMemoryDbHelper.Capture item = pending.get(i);
                                        JSONObject payload = new JSONObject();
                                        payload.put("question", item.question);
                                        payload.put("answer", item.answer);
                                        payload.put("source_key", item.sourceKey);
                                        ServerClient.Response res = api.post("/api/record", payload);
                                        if (res.ok()) {
                                            db.markSynced(item.id, res.json.optLong("point_id", 0L));
                                            synced++;
                                        } else {
                                            JSONObject proposal = new JSONObject();
                                            proposal.put("action", "create");
                                            JSONObject inner = new JSONObject();
                                            inner.put("kind", "fact");
                                            inner.put("summary", item.question + " — " + item.answer);
                                            inner.put("scope", "user");
                                            proposal.put("payload", inner);
                                            proposal.put("rationale", "android offline sync");
                                            ServerClient.Response staged = api.post("/api/staging/propose", proposal);
                                            if (staged.ok()) {
                                                db.markSynced(item.id, 0L);
                                                synced++;
                                            } else {
                                                failed++;
                                                error = res.status + " " + res.body;
                                            }
                                        }
                                    }
                                } catch (Exception exc) {
                                    error = exc.getMessage();
                                    failed++;
                                }
                                final String summary =
                                        "synced=" + synced + " failed=" + failed + (error.isEmpty() ? "" : " " + error);
                                runOnUiThread(
                                        new Runnable() {
                                            @Override
                                            public void run() {
                                                refreshOffline();
                                                offlineSummary.setText(summary + "\n" + offlineSummary.getText());
                                            }
                                        });
                            }
                        })
                .start();
    }

    private void refreshOffline() {
        List<LocalMemoryDbHelper.Capture> recent = db.listRecent();
        int pending = db.pendingCount();
        offlineSummary.setText("pending unsynced: " + pending + " · stored: " + recent.size());
        offlineList.setText(formatLocal(recent));
    }

    private static String formatLocal(List<LocalMemoryDbHelper.Capture> rows) {
        if (rows.isEmpty()) {
            return "(no local captures)";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < rows.size(); i++) {
            LocalMemoryDbHelper.Capture row = rows.get(i);
            sb.append('#')
                    .append(row.id)
                    .append(row.synced ? " synced" : " pending")
                    .append(" · ")
                    .append(row.question)
                    .append(" → ")
                    .append(row.answer)
                    .append('\n');
        }
        return sb.toString();
    }

    private static String formatSearch(ServerClient.Response res) {
        if (res.json == null) {
            return "Search failed: " + res.status + " " + res.body;
        }
        JSONArray hits = res.json.optJSONArray("hits");
        if (hits == null) {
            hits = res.json.optJSONArray("results");
        }
        if (hits == null) {
            return res.body;
        }
        if (hits.length() == 0) {
            return "(no hits)";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < hits.length(); i++) {
            JSONObject hit = hits.optJSONObject(i);
            if (hit == null) {
                continue;
            }
            sb.append(hit.optString("memory_id", "?"))
                    .append(" · ")
                    .append(hit.optString("level", ""))
                    .append(" · ")
                    .append(hit.optString("summary", hit.optString("question", "")))
                    .append('\n');
        }
        return sb.toString();
    }
}

// SPDX-License-Identifier: MIT
package com.layeredmemory.standalone;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ContentResolver;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.widget.Button;
import android.widget.RadioGroup;
import android.widget.TextView;

import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Native offline Phone ↔ Desktop sync using the Storage Access Framework.
 * Export writes a user-chosen document; import previews then applies only after
 * explicit confirmation. Bundle contents and operator tokens are never logged.
 */
final class SyncBundlePanel {
    static final int REQUEST_EXPORT = 1801;
    static final int REQUEST_IMPORT = 1802;

    private static final String STATE_PENDING = "lm_sync_pending";
    private static final String STATE_POLICY = "lm_sync_policy";
    private static final String STATE_STATUS = "lm_sync_status";
    private static final String STATE_PREVIEW = "lm_sync_preview";
    private static final String STATE_HAS_IMPORT = "lm_sync_has_import";
    private static final String STATE_HAS_EXPORT = "lm_sync_has_export";
    private static final String PENDING_NONE = "";
    private static final String PENDING_EXPORT = "export";
    private static final String PENDING_IMPORT = "import";
    private static final ExecutorService WORKER = Executors.newSingleThreadExecutor();

    interface Bridge {
        JSONObject callJson(String method, Object... args) throws Exception;

        String callText(String method, Object... args) throws Exception;

        boolean engineReady();
    }

    private final Activity host;
    private final Bridge bridge;
    private final File root;
    private final Button exportButton;
    private final Button importButton;
    private final Button applyButton;
    private final RadioGroup policyGroup;
    private final TextView previewView;
    private final TextView statusView;
    private boolean ready;
    private boolean busy;
    private String pending = PENDING_NONE;
    private String conflictPolicy = "skip";
    private volatile String previewSummary = "";
    private String statusText = "";
    private volatile boolean hasImport;
    private volatile boolean hasExport;
    private AlertDialog confirmDialog;

    SyncBundlePanel(Activity host, Bridge bridge, Bundle savedInstanceState) {
        this.host = host;
        this.bridge = bridge;
        this.root = new File(host.getNoBackupFilesDir(), "sync-bundles");
        this.exportButton = host.findViewById(R.id.btn_sync_export);
        this.importButton = host.findViewById(R.id.btn_sync_import);
        this.applyButton = host.findViewById(R.id.btn_sync_apply);
        this.policyGroup = host.findViewById(R.id.sync_conflict_policy);
        this.previewView = host.findViewById(R.id.sync_preview);
        this.statusView = host.findViewById(R.id.sync_status);
        exportButton.setOnClickListener(view -> startExport());
        importButton.setOnClickListener(view -> startImport());
        applyButton.setOnClickListener(view -> confirmApply());
        policyGroup.setOnCheckedChangeListener((group, checkedId) -> {
            conflictPolicy = policyFromId(checkedId);
        });
        restore(savedInstanceState);
        render();
        if (savedInstanceState == null) {
            WORKER.execute(this::sweepAbandoned);
        }
    }

    void engineReady() {
        ready = true;
        render();
    }

    void saveState(Bundle outState) {
        outState.putString(STATE_PENDING, pending);
        outState.putString(STATE_POLICY, conflictPolicy);
        outState.putString(STATE_STATUS, statusText);
        outState.putString(STATE_PREVIEW, previewSummary);
        outState.putBoolean(STATE_HAS_IMPORT, hasImport);
        outState.putBoolean(STATE_HAS_EXPORT, hasExport);
    }

    boolean onActivityResult(int request, int result, Intent data) {
        if (request != REQUEST_EXPORT && request != REQUEST_IMPORT) {
            return false;
        }
        Uri uri = data == null ? null : data.getData();
        if (result != Activity.RESULT_OK) {
            pending = PENDING_NONE;
            if (request == REQUEST_EXPORT) {
                hasExport = false;
                deleteQuietly(exportFile());
            }
            setBusy(false, host.getString(R.string.sync_cancelled));
            return true;
        }
        if (uri == null
                || !ContentResolver.SCHEME_CONTENT.equals(uri.getScheme())
                || uri.getAuthority() == null
                || uri.getAuthority().isEmpty()) {
            pending = PENDING_NONE;
            if (request == REQUEST_EXPORT) {
                hasExport = false;
                deleteQuietly(exportFile());
            }
            setBusy(false, host.getString(R.string.sync_picker_failed));
            return true;
        }
        if (request == REQUEST_EXPORT) {
            pending = PENDING_NONE;
            setBusy(true, host.getString(R.string.sync_writing));
            WORKER.execute(() -> publishExport(uri));
        } else {
            pending = PENDING_NONE;
            setBusy(true, host.getString(R.string.sync_reading));
            WORKER.execute(() -> readAndPreview(uri));
        }
        return true;
    }

    void destroy() {
        if (confirmDialog != null) {
            confirmDialog.dismiss();
            confirmDialog = null;
        }
        if (host.isFinishing() && !host.isChangingConfigurations()) {
            WORKER.execute(this::sweepAbandoned);
        }
    }

    private void restore(Bundle savedInstanceState) {
        if (savedInstanceState == null) {
            return;
        }
        pending = savedInstanceState.getString(STATE_PENDING, PENDING_NONE);
        conflictPolicy = savedInstanceState.getString(STATE_POLICY, "skip");
        statusText = savedInstanceState.getString(STATE_STATUS, "");
        previewSummary = savedInstanceState.getString(STATE_PREVIEW, "");
        hasImport = savedInstanceState.getBoolean(STATE_HAS_IMPORT, importFile().isFile());
        hasExport = savedInstanceState.getBoolean(STATE_HAS_EXPORT, exportFile().isFile());
        if (PENDING_EXPORT.equals(pending) || PENDING_IMPORT.equals(pending)) {
            busy = true;
            if (statusText == null || statusText.isEmpty()) {
                statusText = host.getString(R.string.sync_choose);
            }
        }
        checkPolicyRadio();
    }

    private void startExport() {
        if (busy || !ready || !bridge.engineReady()) {
            return;
        }
        setBusy(true, host.getString(R.string.sync_exporting));
        WORKER.execute(this::prepareExport);
    }

    private void startImport() {
        if (busy || !ready || !bridge.engineReady()) {
            return;
        }
        pending = PENDING_IMPORT;
        setBusy(true, host.getString(R.string.sync_choose_import));
        Intent picker = new Intent(Intent.ACTION_OPEN_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType("*/*")
                .putExtra(
                        Intent.EXTRA_MIME_TYPES,
                        new String[] {
                            "application/json", "text/json", "text/plain", "application/octet-stream"
                        });
        try {
            host.startActivityForResult(picker, REQUEST_IMPORT);
        } catch (RuntimeException failure) {
            pending = PENDING_NONE;
            setBusy(false, host.getString(R.string.sync_picker_failed));
        }
    }

    private void prepareExport() {
        try {
            ensureRoot();
            // Write the exact Python dump. org.json.JSONObject.toString()
            // rewrites integral floats such as 1798565094.0 into 1798565094
            // and would make a freshly exported file fail sha256 verification.
            String json = bridge.callText("export_sync_bundle_json");
            if (json == null || json.trim().isEmpty()) {
                throw new IOException("export failed");
            }
            SyncBundleIo.encodeUtf8(json);
            writePrivate(exportFile(), json);
            hasExport = true;
            host.runOnUiThread(this::chooseExportDestination);
        } catch (Exception failure) {
            hasExport = false;
            deleteQuietly(exportFile());
            report(R.string.sync_export_failed);
        }
    }

    private void chooseExportDestination() {
        if (host.isFinishing() || host.isDestroyed()) {
            pending = PENDING_NONE;
            if (!host.isChangingConfigurations()) {
                hasExport = false;
                deleteQuietly(exportFile());
            }
            return;
        }
        pending = PENDING_EXPORT;
        statusText = host.getString(R.string.sync_choose_export);
        statusView.setText(statusText);
        Intent picker = new Intent(Intent.ACTION_CREATE_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType("application/json")
                .putExtra(
                        Intent.EXTRA_TITLE,
                        "layered-memory-sync-" + UUID.randomUUID() + ".json");
        try {
            host.startActivityForResult(picker, REQUEST_EXPORT);
        } catch (RuntimeException failure) {
            pending = PENDING_NONE;
            hasExport = false;
            deleteQuietly(exportFile());
            setBusy(false, host.getString(R.string.sync_picker_failed));
        }
    }

    private void publishExport(Uri uri) {
        try {
            String json = readPrivate(exportFile());
            ContentResolver resolver = host.getContentResolver();
            OutputStream out = resolver.openOutputStream(uri, "wt");
            if (out == null) {
                throw new IOException("destination unavailable");
            }
            try {
                SyncBundleIo.writeUtf8(out, json);
            } finally {
                out.close();
            }
            InputStream in = resolver.openInputStream(uri);
            if (in != null) {
                try {
                    String readback = SyncBundleIo.readUtf8(in);
                    if (!json.equals(readback)) {
                        throw new IOException("readback mismatch");
                    }
                } finally {
                    in.close();
                }
            }
            JSONObject parsed = new JSONObject(json);
            int count = parsed.optJSONArray("items") == null
                    ? 0
                    : parsed.optJSONArray("items").length();
            String sha = parsed.optString("sha256", "");
            String prefix = sha.length() >= 12 ? sha.substring(0, 12) : sha;
            final String message = host.getString(R.string.sync_export_success, count, prefix);
            host.runOnUiThread(() -> {
                hasExport = false;
                deleteQuietly(exportFile());
                if (!host.isDestroyed() && !host.isFinishing()) {
                    setBusy(false, message);
                }
            });
        } catch (Exception failure) {
            hasExport = false;
            deleteQuietly(exportFile());
            report(R.string.sync_write_failed);
        }
    }

    private void readAndPreview(Uri uri) {
        try {
            ensureRoot();
            ContentResolver resolver = host.getContentResolver();
            InputStream in = resolver.openInputStream(uri);
            if (in == null) {
                throw new IOException("source unavailable");
            }
            String json;
            try {
                json = SyncBundleIo.readUtf8(in);
            } finally {
                in.close();
            }
            writePrivate(importFile(), json);
            hasImport = true;
            previewImported(json);
        } catch (SyncBundleIo.BundleIoException failure) {
            hasImport = false;
            previewSummary = "";
            deleteQuietly(importFile());
            reportMessage(safeIoMessage(failure));
        } catch (Exception failure) {
            hasImport = false;
            previewSummary = "";
            deleteQuietly(importFile());
            reportMessage(safePreviewFailure(failure));
        }
    }

    private void previewImported(String json) throws Exception {
        JSONObject preview = bridge.callJson("preview_sync_import", json);
        if (!preview.optBoolean("ok", false)) {
            throw new IOException("preview failed");
        }
        int identical = preview.optInt("identical");
        int created = preview.optInt("new");
        int conflict = preview.optInt("conflict");
        previewSummary = host.getString(
                R.string.sync_preview_counts, created, identical, conflict);
        host.runOnUiThread(() -> setBusy(false, host.getString(R.string.sync_preview_ready)));
    }

    private void confirmApply() {
        if (busy || !ready || !bridge.engineReady() || !hasImport || previewSummary.isEmpty()) {
            return;
        }
        if (confirmDialog != null) {
            return;
        }
        confirmDialog = new AlertDialog.Builder(host)
                .setTitle(R.string.sync_apply)
                .setMessage(host.getString(R.string.sync_apply_confirm, conflictPolicy))
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.sync_apply, (dialog, which) -> applyPreviewed())
                .create();
        confirmDialog.setOnDismissListener(ignored -> confirmDialog = null);
        confirmDialog.show();
    }

    private void applyPreviewed() {
        if (busy || !hasImport) {
            return;
        }
        setBusy(true, host.getString(R.string.sync_applying));
        final String policy = conflictPolicy;
        WORKER.execute(() -> {
            try {
                String json = readPrivate(importFile());
                JSONObject applied = bridge.callJson("apply_sync_import", json, policy);
                if (!applied.optBoolean("ok", false)) {
                    throw new IOException("apply failed");
                }
                int writes = applied.optInt("writes");
                int created = applied.optInt("created");
                int protectedPermanent = applied.optInt("protected_permanent");
                final String message = host.getString(
                        R.string.sync_apply_success, writes, created, protectedPermanent, policy);
                try {
                    JSONObject preview = bridge.callJson("preview_sync_import", json);
                    int identical = preview.optInt("identical");
                    int remainingNew = preview.optInt("new");
                    int conflict = preview.optInt("conflict");
                    previewSummary = host.getString(
                            R.string.sync_preview_counts, remainingNew, identical, conflict);
                } catch (Exception ignored) {
                    // Apply already committed; keep the success message even if refresh preview fails.
                }
                host.runOnUiThread(() -> {
                    if (!host.isDestroyed() && !host.isFinishing()) {
                        setBusy(false, message);
                    }
                });
            } catch (Exception failure) {
                report(R.string.sync_apply_failed);
            }
        });
    }

    private void render() {
        boolean enabled = ready && !busy && bridge.engineReady();
        exportButton.setEnabled(enabled);
        importButton.setEnabled(enabled);
        applyButton.setEnabled(enabled && hasImport && !previewSummary.isEmpty());
        policyGroup.setEnabled(!busy);
        for (int i = 0; i < policyGroup.getChildCount(); i++) {
            policyGroup.getChildAt(i).setEnabled(!busy);
        }
        previewView.setText(previewSummary);
        if (statusText != null && !statusText.isEmpty()) {
            statusView.setText(statusText);
        }
        checkPolicyRadio();
    }

    private void setBusy(boolean value, String message) {
        busy = value;
        statusText = message == null ? "" : message;
        render();
    }

    private void report(int message) {
        reportMessage(host.getString(message));
    }

    private void reportMessage(String message) {
        host.runOnUiThread(() -> {
            if (!host.isDestroyed() && !host.isFinishing()) {
                setBusy(false, message);
            }
        });
    }

    private void checkPolicyRadio() {
        int id = R.id.sync_policy_skip;
        if ("keep_local".equals(conflictPolicy)) {
            id = R.id.sync_policy_keep_local;
        } else if ("record_as_point".equals(conflictPolicy)) {
            id = R.id.sync_policy_record_as_point;
        } else {
            conflictPolicy = "skip";
        }
        if (policyGroup.getCheckedRadioButtonId() != id) {
            policyGroup.check(id);
        }
    }

    private static String policyFromId(int checkedId) {
        if (checkedId == R.id.sync_policy_keep_local) {
            return "keep_local";
        }
        if (checkedId == R.id.sync_policy_record_as_point) {
            return "record_as_point";
        }
        return "skip";
    }

    private File exportFile() {
        return new File(root, "pending-export.json");
    }

    private File importFile() {
        return new File(root, "pending-import.json");
    }

    private void ensureRoot() throws IOException {
        if (!root.isDirectory() && !root.mkdirs()) {
            throw new IOException("private sync directory unavailable");
        }
    }

    private void writePrivate(File target, String json) throws IOException {
        File tmp = new File(root, target.getName() + ".tmp");
        try {
            FileOutputStream out = new FileOutputStream(tmp);
            try {
                SyncBundleIo.writeUtf8(out, json);
            } finally {
                out.close();
            }
            if (target.exists() && !target.delete()) {
                throw new IOException("could not replace private sync file");
            }
            if (!tmp.renameTo(target)) {
                throw new IOException("could not publish private sync file");
            }
        } finally {
            if (tmp.exists()) {
                deleteQuietly(tmp);
            }
        }
    }

    private String readPrivate(File target) throws IOException {
        FileInputStream in = new FileInputStream(target);
        try {
            return SyncBundleIo.readUtf8(in);
        } finally {
            in.close();
        }
    }

    private void sweepAbandoned() {
        if (!root.isDirectory()) {
            return;
        }
        File[] children = root.listFiles();
        if (children == null) {
            return;
        }
        if (PENDING_EXPORT.equals(pending) || PENDING_IMPORT.equals(pending) || hasImport || hasExport) {
            return;
        }
        for (File child : children) {
            deleteQuietly(child);
        }
    }

    private static void deleteQuietly(File file) {
        if (file != null && file.exists()) {
            // Best-effort cleanup of private scratch files only.
            file.delete();
        }
    }

    private static String safeIoMessage(IOException failure) {
        String message = failure.getMessage();
        if (message == null || message.isEmpty()) {
            return "Could not read the selected sync bundle.";
        }
        return message;
    }

    private String safePreviewFailure(Exception failure) {
        String message = failure.getMessage();
        if (message != null
                && (message.contains("sync bundle")
                        || message.contains("sha256")
                        || message.contains("UTF-8")
                        || message.contains("JSON"))) {
            return message;
        }
        return host.getString(R.string.sync_read_failed);
    }
}

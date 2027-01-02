// SPDX-License-Identifier: MIT
package com.layeredmemory.standalone;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ContentResolver;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.text.InputType;
import android.view.View;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Password entry, private encryption, then publication via the document picker. */
final class BackupExport {
    static final int REQUEST = 1701;
    // Serialize high-memory work and startup cleanup across Activity instances.
    private static final ExecutorService WORKER = Executors.newSingleThreadExecutor();
    private static boolean cleanupQueued;

    private final Activity host;
    private final Button button;
    private final TextView status;
    private final File root;
    private final BackupJob.Prepare prepare;
    private AlertDialog dialog;
    private BackupJob pending;
    private boolean ready;
    private boolean busy;

    BackupExport(Activity host, BackupJob.Prepare prepare) {
        this.host = host;
        this.prepare = prepare;
        this.root = new File(host.getNoBackupFilesDir(), "backup-exports");
        this.button = host.findViewById(R.id.btn_export);
        this.status = host.findViewById(R.id.backup_status);
        button.setEnabled(false);
        button.setOnClickListener(view -> prompt());
        // Construction runs on the main thread. An Activity may be recreated
        // while the picker is open, so sweep only once at process startup.
        if (!cleanupQueued) {
            cleanupQueued = true;
            WORKER.execute(() -> {
                try {
                    BackupJob.cleanAbandoned(root);
                } catch (IOException | RuntimeException failure) {
                    host.runOnUiThread(() -> {
                        if (!host.isDestroyed() && !host.isFinishing()) {
                            status.setText(R.string.backup_cleanup_failed);
                        }
                    });
                }
            });
        }
        pending = (BackupJob) host.getLastNonConfigurationInstance();
        if (pending != null) setBusy(true, R.string.backup_choose);
    }

    void engineReady() {
        ready = true;
        button.setEnabled(!busy);
    }

    private EditText passwordField(int hint) {
        EditText field = new EditText(host);
        field.setHint(hint);
        field.setSingleLine(true);
        field.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        field.setSaveEnabled(false);
        if (Build.VERSION.SDK_INT >= 26) {
            field.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
            field.setImeOptions(field.getImeOptions() | EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        }
        return field;
    }

    private static char[] readPassword(EditText field) {
        char[] chars = new char[field.length()];
        field.getText().getChars(0, chars.length, chars, 0);
        return chars;
    }

    private void prompt() {
        if (busy || dialog != null || !ready) return;
        LinearLayout form = new LinearLayout(host);
        form.setOrientation(LinearLayout.VERTICAL);
        int padding = (int) (24 * host.getResources().getDisplayMetrics().density);
        form.setPadding(padding, 0, padding, 0);
        EditText first = passwordField(R.string.backup_password);
        EditText second = passwordField(R.string.backup_repeat);
        form.addView(first);
        form.addView(second);
        dialog = new AlertDialog.Builder(host)
                .setTitle(R.string.export_backup)
                .setMessage(R.string.backup_warning)
                .setView(form)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.backup_encrypt, null)
                .create();
        dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        dialog.setOnDismissListener(ignored -> {
            first.getText().clear();
            second.getText().clear();
            dialog = null;
        });
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(view -> {
            char[] password = readPassword(first);
            char[] repeated = readPassword(second);
            boolean matches = Arrays.equals(password, repeated);
            Arrays.fill(repeated, '\0');
            if (!BackupEncryption.isValidPassword(password)) {
                Arrays.fill(password, '\0');
                first.setError(host.getString(R.string.backup_invalid));
            } else if (!matches) {
                Arrays.fill(password, '\0');
                second.setError(host.getString(R.string.backup_mismatch));
            } else {
                dialog.dismiss();
                setBusy(true, R.string.backup_preparing_sized);
                WORKER.execute(() -> encrypt(password));
            }
        });
    }

    private void encrypt(char[] password) {
        try {
            BackupJob job = BackupJob.create(root, prepare, password);
            host.runOnUiThread(() -> chooseDestination(job));
        } catch (Exception | OutOfMemoryError failure) {
            report(R.string.backup_prepare_failed);
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private void chooseDestination(BackupJob job) {
        if (host.isFinishing() || host.isDestroyed()) {
            WORKER.execute(() -> discard(job, R.string.backup_cancelled));
            return;
        }
        pending = job;
        status.setText(R.string.backup_choose);
        Intent picker = new Intent(Intent.ACTION_CREATE_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType("application/octet-stream")
                .putExtra(Intent.EXTRA_TITLE, "layered-memory-" + UUID.randomUUID() + ".lmb");
        try {
            host.startActivityForResult(picker, REQUEST);
        } catch (RuntimeException failure) {
            pending = null;
            WORKER.execute(() -> discard(job, R.string.backup_picker_failed));
        }
    }

    void onResult(int result, Intent data) {
        BackupJob job = pending;
        pending = null;
        if (job == null) {
            // Process death expires the private export. Never accept an orphaned URI.
            setBusy(false, R.string.backup_expired);
            return;
        }
        Uri uri = data == null ? null : data.getData();
        if (result != Activity.RESULT_OK) {
            WORKER.execute(() -> discard(job, R.string.backup_cancelled));
        } else if (uri == null || !ContentResolver.SCHEME_CONTENT.equals(uri.getScheme())
                || uri.getAuthority() == null || uri.getAuthority().isEmpty()) {
            WORKER.execute(() -> discard(job, R.string.backup_picker_failed));
        } else {
            status.setText(R.string.backup_writing);
            WORKER.execute(() -> publish(job, uri));
        }
    }

    private void publish(BackupJob job, Uri uri) {
        int message = R.string.backup_write_failed;
        try {
            ContentResolver resolver = host.getContentResolver();
            job.publish(new BackupJob.Document() {
                public OutputStream openOutput() throws IOException {
                    return resolver.openOutputStream(uri, "wt");
                }
                public InputStream openInput() throws IOException {
                    return resolver.openInputStream(uri);
                }
            });
            message = R.string.backup_success;
        } catch (IOException | RuntimeException failure) {
            // The document belongs to the user. Never delete an ambiguous provider URI.
        } finally {
            discard(job, message);
        }
    }

    private void discard(BackupJob job, int message) {
        try {
            job.discard();
            report(message);
        } catch (IOException | RuntimeException failure) {
            report(R.string.backup_cleanup_failed);
        }
    }

    private void report(int message) {
        host.runOnUiThread(() -> {
            if (!host.isDestroyed() && !host.isFinishing()) setBusy(false, message);
        });
    }

    private void setBusy(boolean value, int message) {
        busy = value;
        button.setEnabled(ready && !busy);
        status.setText(message);
    }

    // Only ciphertext and its verification metadata survive picker rotation.
    BackupJob retainPending() {
        BackupJob job = pending;
        pending = null;
        return job;
    }

    void destroy() {
        if (dialog != null) {
            dialog.dismiss();
            dialog = null;
        }
        BackupJob job = retainPending();
        if (job != null) WORKER.execute(() -> discard(job, R.string.backup_cancelled));
    }
}

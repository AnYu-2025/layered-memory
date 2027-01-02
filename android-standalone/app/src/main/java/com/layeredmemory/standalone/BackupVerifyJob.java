// SPDX-License-Identifier: MIT
package com.layeredmemory.standalone;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ContentResolver;
import android.content.Intent;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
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

import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Independent on-device verifier for .lmb backup archives.
 * Uses SAF ACTION_OPEN_DOCUMENT, isolates all reads/decryption/SQLite checks
 * inside getNoBackupFilesDir(), clears password buffers and scratch files in
 * finally blocks, never touches the live app database, and never logs content.
 */
final class BackupVerifyJob {
    static final int REQUEST = 1702;

    private static final String FORMAT = "layered-memory.backup.v1";
    private static final String PRIMARY = "memory.db";
    private static final String STUDY = "memory.study.db";
    private static final String MANIFEST = "manifest.json";
    private static final String PAIR_TABLE = "memory_pair_state";
    private static final int EXPECTED_APP_ID = 0x4D454D33;
    private static final int EXPECTED_SCHEMA_VERSION = 4;
    private static final long MAX_ARCHIVE_BYTES = 256L * 1024L * 1024L;
    private static final int MAX_MANIFEST_BYTES = 65_536;
    private static final byte[] SQLITE_MAGIC = "SQLite format 3\0".getBytes(StandardCharsets.US_ASCII);
    private static final Pattern VERSION_RE = Pattern.compile(
            "[0-9]+(?:\\.[0-9]+){1,3}(?:(?:a|b|rc|\\.post|\\.dev)[0-9]+)*");
    private static final Pattern ISO_TS_RE = Pattern.compile(
            "\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\d(?:\\.\\d{1,6})?(?:Z|[+-]\\d\\d:\\d\\d)");
    private static final Pattern SHA256_RE = Pattern.compile("[0-9a-f]{64}");
    private static final Pattern GEN_RE = Pattern.compile("[0-9a-f]{32}");
    private static final ExecutorService WORKER = Executors.newSingleThreadExecutor();
    private static boolean cleanupQueued;

    private final Activity host;
    private final Button button;
    private final TextView status;
    private final File root;
    private AlertDialog dialog;
    private File activeJobDir;
    private boolean busy;

    BackupVerifyJob(Activity host) {
        this.host = host;
        this.root = new File(host.getNoBackupFilesDir(), "backup-verify");
        this.button = host.findViewById(R.id.btn_verify_backup);
        this.status = host.findViewById(R.id.backup_verify_status);
        button.setOnClickListener(view -> openPicker());
        if (!cleanupQueued) {
            cleanupQueued = true;
            WORKER.execute(() -> {
                try {
                    cleanAbandoned(root);
                } catch (IOException | RuntimeException failure) {
                    host.runOnUiThread(() -> {
                        if (!host.isDestroyed() && !host.isFinishing()) {
                            status.setText(R.string.backup_verify_cleanup_failed);
                        }
                    });
                }
            });
        }
    }

    private void openPicker() {
        if (busy || dialog != null) {
            return;
        }
        Intent picker = new Intent(Intent.ACTION_OPEN_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType("*/*");
        try {
            host.startActivityForResult(picker, REQUEST);
        } catch (RuntimeException failure) {
            setBusy(false, host.getString(R.string.backup_verify_picker_failed));
        }
    }

    boolean onActivityResult(int request, int result, Intent data) {
        if (request != REQUEST) {
            return false;
        }
        Uri uri = data == null ? null : data.getData();
        if (result != Activity.RESULT_OK) {
            setBusy(false, host.getString(R.string.backup_verify_cancelled));
            return true;
        }
        if (uri == null
                || !ContentResolver.SCHEME_CONTENT.equals(uri.getScheme())
                || uri.getAuthority() == null
                || uri.getAuthority().isEmpty()) {
            setBusy(false, host.getString(R.string.backup_verify_picker_failed));
            return true;
        }
        setBusy(true, host.getString(R.string.backup_verify_reading));
        WORKER.execute(() -> stageAndInspect(uri));
        return true;
    }

    void destroy() {
        if (dialog != null) {
            dialog.dismiss();
            dialog = null;
        }
        final File pendingDir = activeJobDir;
        activeJobDir = null;
        if (pendingDir != null) {
            WORKER.execute(() -> removeQuietly(pendingDir));
        }
    }

    private void stageAndInspect(Uri uri) {
        File jobDir = null;
        try {
            jobDir = createJobDir(root);
            File sourceFile = new File(jobDir, "source.lmb");
            copyBounded(uri, sourceFile);
            byte[] head = readHeader(sourceFile, BackupEncryption.HEADER_BYTES);
            if (BackupEncryption.isEncryptedHeader(head)) {
                final File stagedDir = jobDir;
                final File stagedSource = sourceFile;
                host.runOnUiThread(() -> {
                    if (host.isDestroyed() || host.isFinishing()) {
                        WORKER.execute(() -> removeQuietly(stagedDir));
                        return;
                    }
                    activeJobDir = stagedDir;
                    promptPassword(stagedDir, stagedSource);
                });
                jobDir = null; // Ownership transferred to UI dialog / worker.
                return;
            }
            if (BackupEncryption.isZipHeader(head)) {
                final String message = verifyArchive(jobDir, sourceFile, false);
                report(message);
                return;
            }
            report(host.getString(R.string.backup_verify_unknown_format));
        } catch (SizeLimitException exc) {
            report(host.getString(R.string.backup_verify_too_large));
        } catch (IOException | RuntimeException exc) {
            report(host.getString(R.string.backup_verify_picker_failed));
        } catch (VerifyException exc) {
            report(host.getString(R.string.backup_verify_invalid_archive, exc.getMessage()));
        } finally {
            if (jobDir != null) {
                removeQuietly(jobDir);
            }
        }
    }

    private EditText passwordField() {
        EditText field = new EditText(host);
        field.setHint(R.string.backup_password);
        field.setSingleLine(true);
        field.setInputType(InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_VARIATION_PASSWORD
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        field.setSaveEnabled(false);
        if (Build.VERSION.SDK_INT >= 26) {
            field.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
            field.setImeOptions(
                    field.getImeOptions() | EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        }
        return field;
    }

    private static char[] readPassword(EditText field) {
        char[] chars = new char[field.length()];
        field.getText().getChars(0, chars.length, chars, 0);
        return chars;
    }

    private void promptPassword(File jobDir, File sourceFile) {
        LinearLayout form = new LinearLayout(host);
        form.setOrientation(LinearLayout.VERTICAL);
        int padding = (int) (24 * host.getResources().getDisplayMetrics().density);
        form.setPadding(padding, 0, padding, 0);
        EditText field = passwordField();
        form.addView(field);
        final boolean[] submitted = {false};
        dialog = new AlertDialog.Builder(host)
                .setTitle(R.string.backup_verify_password_title)
                .setMessage(R.string.backup_verify_password_msg)
                .setView(form)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.backup_verify_action, null)
                .create();
        dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        dialog.setOnDismissListener(ignored -> {
            field.getText().clear();
            dialog = null;
            if (!submitted[0]) {
                if (activeJobDir == jobDir) {
                    activeJobDir = null;
                }
                WORKER.execute(() -> removeQuietly(jobDir));
                if (!host.isDestroyed() && !host.isFinishing()) {
                    setBusy(false, host.getString(R.string.backup_verify_cancelled));
                }
            }
        });
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(view -> {
            char[] password = readPassword(field);
            if (!BackupEncryption.isValidPassword(password)) {
                Arrays.fill(password, '\0');
                field.setError(host.getString(R.string.backup_invalid));
                return;
            }
            submitted[0] = true;
            dialog.dismiss();
            setBusy(true, host.getString(R.string.backup_verify_checking));
            WORKER.execute(() -> decryptAndVerify(jobDir, sourceFile, password));
        });
    }

    private void decryptAndVerify(File jobDir, File sourceFile, char[] password) {
        File plainZip = new File(jobDir, "plain.zip");
        try {
            BackupEncryption.decrypt(sourceFile, plainZip, password);
            String message = verifyArchive(jobDir, plainZip, true);
            report(message);
        } catch (GeneralSecurityException exc) {
            report(host.getString(R.string.backup_verify_auth_failed));
        } catch (VerifyException exc) {
            report(host.getString(R.string.backup_verify_invalid_archive, exc.getMessage()));
        } catch (IOException | RuntimeException exc) {
            report(host.getString(R.string.backup_verify_invalid_archive, "corrupt archive"));
        } finally {
            Arrays.fill(password, '\0');
            if (activeJobDir == jobDir) {
                activeJobDir = null;
            }
            removeQuietly(jobDir);
        }
    }

    private String verifyArchive(File jobDir, File zipPath, boolean encrypted)
            throws IOException, VerifyException {
        Map<String, ManifestEntry> files;
        int schemaVersion;
        try (ZipFile zip = new ZipFile(zipPath)) {
            Set<String> names = new HashSet<>();
            int count = 0;
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                count++;
                String name = entry.getName();
                if (!names.add(name)) {
                    throw new VerifyException("duplicate entry");
                }
                if (!MANIFEST.equals(name) && !PRIMARY.equals(name) && !STUDY.equals(name)) {
                    throw new VerifyException("unexpected entry");
                }
                if (entry.isDirectory()
                        || entry.getMethod() != ZipEntry.STORED
                        || entry.getSize() < 0
                        || entry.getCompressedSize() != entry.getSize()
                        || entry.getSize() > MAX_ARCHIVE_BYTES) {
                    throw new VerifyException("unsupported entry format");
                }
            }
            if (count != names.size()
                    || (!names.equals(setOf(MANIFEST, PRIMARY))
                            && !names.equals(setOf(MANIFEST, PRIMARY, STUDY)))) {
                throw new VerifyException("missing required archive members");
            }
            ZipEntry manifestEntry = zip.getEntry(MANIFEST);
            if (manifestEntry == null || manifestEntry.getSize() > MAX_MANIFEST_BYTES) {
                throw new VerifyException("manifest too large");
            }
            String manifestText = readEntryUtf8Bounded(zip, manifestEntry, MAX_MANIFEST_BYTES);
            ManifestData manifest = parseManifest(manifestText, names);
            files = manifest.files;
            schemaVersion = manifest.schemaVersion;
            long totalExtracted = 0;
            for (Map.Entry<String, ManifestEntry> item : files.entrySet()) {
                String name = item.getKey();
                ManifestEntry expected = item.getValue();
                ZipEntry entry = zip.getEntry(name);
                if (entry == null || entry.getSize() != expected.size) {
                    throw new VerifyException("manifest size mismatch");
                }
                totalExtracted += expected.size;
                if (totalExtracted > MAX_ARCHIVE_BYTES) {
                    throw new VerifyException("archive size limit exceeded");
                }
                File outFile = new File(jobDir, name);
                extractAndVerifyDigest(zip, entry, outFile, expected);
            }
        }
        String modeLabel = host.getString(
                encrypted
                        ? R.string.backup_verify_mode_encrypted
                        : R.string.backup_verify_mode_plaintext);
        File primaryFile = new File(jobDir, PRIMARY);
        boolean hasStudy = files.containsKey(STUDY);
        File studyFile = hasStudy ? new File(jobDir, STUDY) : null;
        return verifySqlitePair(primaryFile, studyFile, modeLabel, schemaVersion);
    }

    private String verifySqlitePair(
            File primaryFile, File studyFile, String modeLabel, int schemaVersion)
            throws IOException, VerifyException {
        requireSqliteMagic(primaryFile, PRIMARY);
        if (studyFile != null) {
            requireSqliteMagic(studyFile, STUDY);
        }
        SQLiteDatabase primary = null;
        SQLiteDatabase study = null;
        try {
            primary = SQLiteDatabase.openDatabase(
                    primaryFile.getAbsolutePath(), null, SQLiteDatabase.OPEN_READONLY);
            long appId = queryLong(primary, "PRAGMA application_id");
            long userVersion = queryLong(primary, "PRAGMA user_version");
            if (appId != EXPECTED_APP_ID || userVersion != EXPECTED_SCHEMA_VERSION) {
                throw new VerifyException("database identity mismatch");
            }
            checkSqliteIntegrity(primary, PRIMARY);
            String primaryGen = readPairGeneration(primary, PRIMARY);
            long memoryCount = hasTable(primary, "memories")
                    ? queryLong(primary, "SELECT count(*) FROM memories")
                    : 0L;
            if (studyFile == null) {
                if (primaryGen != null) {
                    throw new VerifyException("missing paired study database");
                }
                return host.getString(
                        R.string.backup_verify_ok_primary, modeLabel, schemaVersion, memoryCount);
            }
            study = SQLiteDatabase.openDatabase(
                    studyFile.getAbsolutePath(), null, SQLiteDatabase.OPEN_READONLY);
            checkSqliteIntegrity(study, STUDY);
            String studyGen = readPairGeneration(study, STUDY);
            if (!Objects.equals(primaryGen, studyGen)) {
                throw new VerifyException("dual-DB commit marker mismatch");
            }
            boolean hasStudyTerms = hasTable(study, "study_terms");
            boolean hasStudyCards = hasTable(study, "study_cards");
            if (!hasStudyTerms && !hasStudyCards) {
                throw new VerifyException("invalid study sidecar database");
            }
            long cardCount = hasStudyCards
                    ? queryLong(study, "SELECT count(*) FROM study_cards")
                    : 0L;
            return host.getString(
                    R.string.backup_verify_ok_paired,
                    modeLabel,
                    schemaVersion,
                    memoryCount,
                    cardCount);
        } catch (RuntimeException exc) {
            if (exc.getMessage() != null && exc.getMessage().contains("database")) {
                throw new VerifyException("corrupt SQLite database");
            }
            throw new VerifyException("SQLite check failed");
        } finally {
            if (study != null) {
                study.close();
            }
            if (primary != null) {
                primary.close();
            }
        }
    }

    private static void requireSqliteMagic(File file, String label)
            throws IOException, VerifyException {
        byte[] head = readHeader(file, SQLITE_MAGIC.length);
        if (head.length < SQLITE_MAGIC.length || !Arrays.equals(head, SQLITE_MAGIC)) {
            throw new VerifyException("invalid SQLite header for " + label);
        }
    }

    private static void checkSqliteIntegrity(SQLiteDatabase db, String label)
            throws VerifyException {
        try (Cursor c = db.rawQuery("PRAGMA integrity_check", null)) {
            if (!c.moveToFirst() || !"ok".equals(c.getString(0))) {
                throw new VerifyException("integrity_check failed for " + label);
            }
        }
        try (Cursor c = db.rawQuery("PRAGMA foreign_key_check", null)) {
            if (c.moveToFirst()) {
                throw new VerifyException("foreign_key_check failed for " + label);
            }
        }
    }

    private static boolean hasTable(SQLiteDatabase db, String tableName) {
        try (Cursor c = db.rawQuery(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=? COLLATE NOCASE LIMIT 1",
                new String[] {tableName})) {
            return c.moveToFirst();
        }
    }

    private static String readPairGeneration(SQLiteDatabase db, String label)
            throws VerifyException {
        try (Cursor c = db.rawQuery(
                "SELECT type FROM sqlite_master WHERE name=? COLLATE NOCASE",
                new String[] {PAIR_TABLE})) {
            if (!c.moveToFirst()) {
                return null;
            }
            if (!"table".equals(c.getString(0))) {
                throw new VerifyException("invalid pair marker in " + label);
            }
        }
        try (Cursor c = db.rawQuery(
                "SELECT slot, generation FROM " + PAIR_TABLE + " LIMIT 2", null)) {
            if (!c.moveToFirst()) {
                throw new VerifyException("invalid pair marker in " + label);
            }
            long slot = c.getLong(0);
            String value = c.getString(1);
            if (c.moveToNext() || slot != 1L || value == null
                    || !GEN_RE.matcher(value).matches()) {
                throw new VerifyException("invalid pair marker in " + label);
            }
            return value;
        }
    }

    private static long queryLong(SQLiteDatabase db, String sql) {
        try (Cursor c = db.rawQuery(sql, null)) {
            return c.moveToFirst() ? c.getLong(0) : -1L;
        }
    }

    private void copyBounded(Uri uri, File target) throws IOException, SizeLimitException {
        ContentResolver resolver = host.getContentResolver();
        try (InputStream in = resolver.openInputStream(uri);
                FileOutputStream out = new FileOutputStream(target)) {
            if (in == null) {
                throw new IOException("source unavailable");
            }
            byte[] buf = new byte[64 * 1024];
            long total = 0;
            int n;
            while ((n = in.read(buf)) != -1) {
                if (n == 0) {
                    continue;
                }
                total += n;
                if (total > MAX_ARCHIVE_BYTES) {
                    throw new SizeLimitException();
                }
                out.write(buf, 0, n);
            }
            out.flush();
        }
    }

    private static byte[] readHeader(File file, int maxLen) throws IOException {
        byte[] buf = new byte[maxLen];
        int total = 0;
        try (FileInputStream in = new FileInputStream(file)) {
            while (total < maxLen) {
                int n = in.read(buf, total, maxLen - total);
                if (n < 0) {
                    break;
                }
                total += n;
            }
        }
        return total == maxLen ? buf : Arrays.copyOf(buf, total);
    }

    private static String readEntryUtf8Bounded(ZipFile zip, ZipEntry entry, int maxBytes)
            throws IOException, VerifyException {
        try (InputStream in = zip.getInputStream(entry)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(maxBytes, 4096));
            byte[] buf = new byte[4096];
            int total = 0;
            int n;
            while ((n = in.read(buf)) != -1) {
                total += n;
                if (total > maxBytes) {
                    throw new VerifyException("manifest too large");
                }
                out.write(buf, 0, n);
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    private static void extractAndVerifyDigest(
            ZipFile zip, ZipEntry entry, File target, ManifestEntry expected)
            throws IOException, VerifyException {
        MessageDigest sha;
        try {
            sha = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException exc) {
            throw new VerifyException("SHA-256 unavailable");
        }
        long total = 0;
        try (InputStream in = zip.getInputStream(entry);
                FileOutputStream out = new FileOutputStream(target)) {
            byte[] buf = new byte[64 * 1024];
            int n;
            while ((n = in.read(buf)) != -1) {
                if (n == 0) {
                    continue;
                }
                total += n;
                if (total > expected.size) {
                    throw new VerifyException("file size mismatch");
                }
                sha.update(buf, 0, n);
                out.write(buf, 0, n);
            }
            out.flush();
        }
        if (total != expected.size) {
            throw new VerifyException("file size mismatch");
        }
        String digest = toHex(sha.digest());
        if (!expected.sha256.equals(digest)) {
            throw new VerifyException("SHA-256 checksum mismatch");
        }
    }

    private static ManifestData parseManifest(String text, Set<String> archiveNames)
            throws VerifyException {
        if (hasDuplicateJsonKeys(text)) {
            throw new VerifyException("duplicate manifest keys");
        }
        final JSONObject obj;
        try {
            obj = new JSONObject(text);
        } catch (JSONException exc) {
            throw new VerifyException("invalid manifest JSON");
        }
        Set<String> expectedKeys =
                setOf("files", "format", "schema_version", "created_at", "package_version");
        if (obj.length() != expectedKeys.size()) {
            throw new VerifyException("invalid manifest metadata");
        }
        for (String key : expectedKeys) {
            if (!obj.has(key)) {
                throw new VerifyException("invalid manifest metadata");
            }
        }
        Object formatVal = obj.opt("format");
        Object schemaVal = obj.opt("schema_version");
        Object pkgVal = obj.opt("package_version");
        Object tsVal = obj.opt("created_at");
        Object filesVal = obj.opt("files");
        if (!(formatVal instanceof String) || !FORMAT.equals(formatVal)) {
            throw new VerifyException("unknown backup format");
        }
        if (!(schemaVal instanceof Integer)
                || ((Integer) schemaVal) != EXPECTED_SCHEMA_VERSION) {
            throw new VerifyException("unsupported schema version");
        }
        if (!(pkgVal instanceof String)
                || ((String) pkgVal).length() > 64
                || !VERSION_RE.matcher((String) pkgVal).matches()) {
            throw new VerifyException("invalid manifest metadata");
        }
        if (!(tsVal instanceof String) || !ISO_TS_RE.matcher((String) tsVal).matches()) {
            throw new VerifyException("invalid manifest metadata");
        }
        if (!(filesVal instanceof JSONObject)) {
            throw new VerifyException("invalid manifest files");
        }
        JSONObject filesObj = (JSONObject) filesVal;
        Set<String> expectedFiles = new HashSet<>(archiveNames);
        expectedFiles.remove(MANIFEST);
        if (filesObj.length() != expectedFiles.size()) {
            throw new VerifyException("manifest file mismatch");
        }
        Map<String, ManifestEntry> files = new HashMap<>();
        for (String name : expectedFiles) {
            Object rawInfo = filesObj.opt(name);
            if (!(rawInfo instanceof JSONObject)) {
                throw new VerifyException("manifest file mismatch");
            }
            JSONObject info = (JSONObject) rawInfo;
            Object sizeVal = info.opt("size");
            Object shaVal = info.opt("sha256");
            if (info.length() != 2
                    || (!(sizeVal instanceof Integer) && !(sizeVal instanceof Long))
                    || !(shaVal instanceof String)
                    || !SHA256_RE.matcher((String) shaVal).matches()) {
                throw new VerifyException("invalid manifest digest");
            }
            long size = ((Number) sizeVal).longValue();
            if (size < 0 || size > MAX_ARCHIVE_BYTES) {
                throw new VerifyException("invalid manifest size");
            }
            files.put(name, new ManifestEntry(size, (String) shaVal));
        }
        return new ManifestData(EXPECTED_SCHEMA_VERSION, files);
    }

    /** Reject duplicate object keys inside a bounded JSON string. */
    private static boolean hasDuplicateJsonKeys(String json) throws VerifyException {
        int[] idx = {0};
        skipWs(json, idx);
        boolean dup = scanJsonValue(json, idx, 0);
        skipWs(json, idx);
        if (idx[0] != json.length()) {
            throw new VerifyException("invalid manifest JSON");
        }
        return dup;
    }

    private static boolean scanJsonValue(String s, int[] idx, int depth) throws VerifyException {
        if (depth > 8 || idx[0] >= s.length()) {
            throw new VerifyException("invalid manifest JSON");
        }
        char ch = s.charAt(idx[0]);
        if (ch == '{') {
            idx[0]++;
            skipWs(s, idx);
            Set<String> keys = new HashSet<>();
            if (idx[0] < s.length() && s.charAt(idx[0]) == '}') {
                idx[0]++;
                return false;
            }
            while (idx[0] < s.length()) {
                skipWs(s, idx);
                String key = scanJsonString(s, idx);
                if (!keys.add(key)) {
                    return true;
                }
                skipWs(s, idx);
                if (idx[0] >= s.length() || s.charAt(idx[0]) != ':') {
                    throw new VerifyException("invalid manifest JSON");
                }
                idx[0]++;
                skipWs(s, idx);
                if (scanJsonValue(s, idx, depth + 1)) {
                    return true;
                }
                skipWs(s, idx);
                if (idx[0] >= s.length()) {
                    throw new VerifyException("invalid manifest JSON");
                }
                char sep = s.charAt(idx[0]++);
                if (sep == '}') {
                    return false;
                }
                if (sep != ',') {
                    throw new VerifyException("invalid manifest JSON");
                }
            }
            throw new VerifyException("invalid manifest JSON");
        }
        if (ch == '[') {
            idx[0]++;
            skipWs(s, idx);
            if (idx[0] < s.length() && s.charAt(idx[0]) == ']') {
                idx[0]++;
                return false;
            }
            while (idx[0] < s.length()) {
                skipWs(s, idx);
                if (scanJsonValue(s, idx, depth + 1)) {
                    return true;
                }
                skipWs(s, idx);
                if (idx[0] >= s.length()) {
                    throw new VerifyException("invalid manifest JSON");
                }
                char sep = s.charAt(idx[0]++);
                if (sep == ']') {
                    return false;
                }
                if (sep != ',') {
                    throw new VerifyException("invalid manifest JSON");
                }
            }
            throw new VerifyException("invalid manifest JSON");
        }
        if (ch == '"') {
            scanJsonString(s, idx);
            return false;
        }
        while (idx[0] < s.length()) {
            char c = s.charAt(idx[0]);
            if (c == ',' || c == '}' || c == ']' || Character.isWhitespace(c)) {
                break;
            }
            idx[0]++;
        }
        return false;
    }

    private static String scanJsonString(String s, int[] idx) throws VerifyException {
        if (idx[0] >= s.length() || s.charAt(idx[0]) != '"') {
            throw new VerifyException("invalid manifest JSON");
        }
        idx[0]++;
        StringBuilder out = new StringBuilder();
        while (idx[0] < s.length()) {
            char c = s.charAt(idx[0]++);
            if (c == '"') {
                return out.toString();
            }
            if (c == '\\') {
                if (idx[0] >= s.length()) {
                    throw new VerifyException("invalid manifest JSON");
                }
                char esc = s.charAt(idx[0]++);
                if (esc == 'u') {
                    if (idx[0] + 4 > s.length()) {
                        throw new VerifyException("invalid manifest JSON");
                    }
                    try {
                        out.append((char) Integer.parseInt(s.substring(idx[0], idx[0] + 4), 16));
                    } catch (NumberFormatException exc) {
                        throw new VerifyException("invalid manifest JSON");
                    }
                    idx[0] += 4;
                } else if (esc == 'n') {
                    out.append('\n');
                } else if (esc == 'r') {
                    out.append('\r');
                } else if (esc == 't') {
                    out.append('\t');
                } else if (esc == 'b') {
                    out.append('\b');
                } else if (esc == 'f') {
                    out.append('\f');
                } else if (esc == '"' || esc == '\\' || esc == '/') {
                    out.append(esc);
                } else {
                    throw new VerifyException("invalid manifest JSON");
                }
            } else {
                out.append(c);
            }
        }
        throw new VerifyException("invalid manifest JSON");
    }

    private static void skipWs(String s, int[] idx) {
        while (idx[0] < s.length() && Character.isWhitespace(s.charAt(idx[0]))) {
            idx[0]++;
        }
    }

    private static String toHex(byte[] raw) {
        char[] chars = new char[raw.length * 2];
        char[] digits = "0123456789abcdef".toCharArray();
        for (int i = 0; i < raw.length; i++) {
            int v = raw[i] & 0xFF;
            chars[i * 2] = digits[v >>> 4];
            chars[i * 2 + 1] = digits[v & 0x0F];
        }
        return new String(chars);
    }

    private static Set<String> setOf(String... values) {
        return new HashSet<>(Arrays.asList(values));
    }

    private static File createJobDir(File baseRoot) throws IOException {
        File parent = baseRoot.getAbsoluteFile().getParentFile();
        if (parent == null) {
            throw new IOException("Invalid private verify root");
        }
        File base = new File(parent.getCanonicalFile(), baseRoot.getName());
        if (!base.equals(base.getCanonicalFile()) || (!base.isDirectory() && !base.mkdir())) {
            throw new IOException("Cannot create private verify root");
        }
        File job = new File(base, "job-" + UUID.randomUUID());
        if (!job.mkdir()) {
            throw new IOException("Cannot create private verify job directory");
        }
        return job;
    }

    private static void cleanAbandoned(File baseRoot) throws IOException {
        if (!baseRoot.exists()) {
            return;
        }
        File parent = baseRoot.getAbsoluteFile().getParentFile();
        if (parent == null) {
            return;
        }
        File base = new File(parent.getCanonicalFile(), baseRoot.getName());
        if (!base.isDirectory() || !base.equals(base.getCanonicalFile())) {
            return;
        }
        File[] children = base.listFiles();
        if (children == null) {
            return;
        }
        for (File child : children) {
            if (child.getName().matches("job-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
                    && child.isDirectory()) {
                removeQuietly(child);
            }
        }
    }

    private static void removeQuietly(File file) {
        if (file == null || !file.exists()) {
            return;
        }
        try {
            if (file.isDirectory() && file.equals(file.getCanonicalFile())) {
                File[] children = file.listFiles();
                if (children != null) {
                    for (File child : children) {
                        removeQuietly(child);
                    }
                }
            }
        } catch (IOException ignored) {
            // Delete link as leaf if canonicalization fails.
        }
        //noinspection ResultOfMethodCallIgnored
        file.delete();
    }

    private void report(String message) {
        host.runOnUiThread(() -> {
            if (!host.isDestroyed() && !host.isFinishing()) {
                setBusy(false, message);
            }
        });
    }

    private void setBusy(boolean value, String message) {
        busy = value;
        button.setEnabled(!busy);
        status.setText(String.format(Locale.ROOT, "%s", message));
    }

    private static final class ManifestEntry {
        final long size;
        final String sha256;

        ManifestEntry(long size, String sha256) {
            this.size = size;
            this.sha256 = sha256;
        }
    }

    private static final class ManifestData {
        final int schemaVersion;
        final Map<String, ManifestEntry> files;

        ManifestData(int schemaVersion, Map<String, ManifestEntry> files) {
            this.schemaVersion = schemaVersion;
            this.files = files;
        }
    }

    private static final class VerifyException extends Exception {
        VerifyException(String message) {
            super(message);
        }
    }

    private static final class SizeLimitException extends Exception {}
}

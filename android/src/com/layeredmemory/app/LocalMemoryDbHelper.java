// SPDX-License-Identifier: MIT
package com.layeredmemory.app;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;

import java.util.ArrayList;
import java.util.List;

/**
 * On-device SQLite store for offline / standalone phone captures.
 * Pending rows stay unsynced until {@code Sync to Server} succeeds.
 */
public final class LocalMemoryDbHelper extends SQLiteOpenHelper {
    public static final String DATABASE_NAME = "layered_memory_mobile.db";
    private static final int DATABASE_VERSION = 2;

    public static final class Capture {
        public final long id;
        public final String question;
        public final String answer;
        public final String sourceKey;
        public final long createdAt;
        public final boolean synced;
        public final Long remotePointId;
        public final String lastError;

        Capture(
                long id,
                String question,
                String answer,
                String sourceKey,
                long createdAt,
                boolean synced,
                Long remotePointId,
                String lastError) {
            this.id = id;
            this.question = question;
            this.answer = answer;
            this.sourceKey = sourceKey;
            this.createdAt = createdAt;
            this.synced = synced;
            this.remotePointId = remotePointId;
            this.lastError = lastError;
        }
    }

    public LocalMemoryDbHelper(Context context) {
        super(context, DATABASE_NAME, null, DATABASE_VERSION);
    }

    @Override
    public void onCreate(SQLiteDatabase db) {
        db.execSQL(
                "CREATE TABLE captures ("
                        + "id INTEGER PRIMARY KEY AUTOINCREMENT,"
                        + "question TEXT NOT NULL,"
                        + "answer TEXT NOT NULL,"
                        + "source_key TEXT NOT NULL,"
                        + "created_at INTEGER NOT NULL,"
                        + "synced INTEGER NOT NULL DEFAULT 0,"
                        + "remote_point_id INTEGER,"
                        + "last_error TEXT"
                        + ")");
        db.execSQL("CREATE INDEX idx_captures_synced ON captures(synced, id)");
    }

    @Override
    public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
        if (oldVersion < 2) {
            db.execSQL("ALTER TABLE captures ADD COLUMN last_error TEXT");
        }
    }

    public long insertCapture(String question, String answer, String sourceKey) {
        ContentValues values = new ContentValues();
        values.put("question", question);
        values.put("answer", answer);
        values.put("source_key", sourceKey);
        values.put("created_at", System.currentTimeMillis());
        values.put("synced", 0);
        return getWritableDatabase().insertOrThrow("captures", null, values);
    }

    public List<Capture> search(String query) {
        String needle = query == null ? "" : query.trim();
        String sql =
                "SELECT id, question, answer, source_key, created_at, synced, remote_point_id, last_error "
                        + "FROM captures WHERE question LIKE ? OR answer LIKE ? OR source_key LIKE ? "
                        + "ORDER BY id DESC LIMIT 50";
        String like = "%" + needle + "%";
        return queryCaptures(sql, new String[] {like, like, like});
    }

    public List<Capture> listRecent() {
        return queryCaptures(
                "SELECT id, question, answer, source_key, created_at, synced, remote_point_id, last_error "
                        + "FROM captures ORDER BY id DESC LIMIT 50",
                null);
    }

    public List<Capture> listPending() {
        return queryCaptures(
                "SELECT id, question, answer, source_key, created_at, synced, remote_point_id, last_error "
                        + "FROM captures WHERE synced = 0 ORDER BY id ASC",
                null);
    }

    public int pendingCount() {
        return countWhere("synced = 0");
    }

    public int syncedCount() {
        return countWhere("synced = 1");
    }

    public int storedCount() {
        return countWhere(null);
    }

    public int failedCount() {
        return countWhere("synced = 0 AND last_error IS NOT NULL AND last_error != ''");
    }

    public void markSynced(long id, long remotePointId) {
        ContentValues values = new ContentValues();
        values.put("synced", 1);
        values.put("remote_point_id", remotePointId);
        values.putNull("last_error");
        getWritableDatabase().update("captures", values, "id = ?", new String[] {String.valueOf(id)});
    }

    public void markFailed(long id, String error) {
        ContentValues values = new ContentValues();
        values.put("last_error", error == null ? "sync failed" : error);
        getWritableDatabase().update("captures", values, "id = ?", new String[] {String.valueOf(id)});
    }

    public int clearSynced() {
        return getWritableDatabase().delete("captures", "synced = 1", null);
    }

    private int countWhere(String where) {
        String sql = "SELECT COUNT(*) FROM captures" + (where == null ? "" : " WHERE " + where);
        Cursor cursor = getReadableDatabase().rawQuery(sql, null);
        try {
            if (cursor.moveToFirst()) {
                return cursor.getInt(0);
            }
            return 0;
        } finally {
            cursor.close();
        }
    }

    private List<Capture> queryCaptures(String sql, String[] args) {
        List<Capture> out = new ArrayList<Capture>();
        Cursor cursor = getReadableDatabase().rawQuery(sql, args);
        try {
            while (cursor.moveToNext()) {
                Long remote = cursor.isNull(6) ? null : Long.valueOf(cursor.getLong(6));
                String lastError = cursor.isNull(7) ? null : cursor.getString(7);
                out.add(
                        new Capture(
                                cursor.getLong(0),
                                cursor.getString(1),
                                cursor.getString(2),
                                cursor.getString(3),
                                cursor.getLong(4),
                                cursor.getInt(5) != 0,
                                remote,
                                lastError));
            }
        } finally {
            cursor.close();
        }
        return out;
    }
}

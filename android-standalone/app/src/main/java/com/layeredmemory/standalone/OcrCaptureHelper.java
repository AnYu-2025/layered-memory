// SPDX-License-Identifier: MIT
package com.layeredmemory.standalone;

import android.Manifest;
import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Matrix;
import android.media.ExifInterface;
import android.net.Uri;
import android.os.Bundle;
import android.provider.MediaStore;
import android.speech.RecognizerIntent;
import android.util.Base64;

import androidx.core.content.FileProvider;

import com.google.mlkit.vision.common.InputImage;
import com.google.mlkit.vision.text.TextRecognition;
import com.google.mlkit.vision.text.TextRecognizer;
import com.google.mlkit.vision.text.chinese.ChineseTextRecognizerOptions;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Locale;

/**
 * Offline board/PPT Chinese OCR (ML Kit bundled model) and system speech-to-text
 * helper. Keeps temporary camera images inside app-private cache, deletes them
 * immediately after recognition, and never logs user content.
 */
final class OcrCaptureHelper {
    static final int REQUEST_CAMERA_OCR = 4101;
    static final int REQUEST_GALLERY_OCR = 4102;
    static final int REQUEST_VOICE_ASR = 4103;
    static final int REQUEST_CAMERA_PERMISSION = 4104;
    private static final String STATE_PENDING_PHOTO = "lm_ocr_pending_photo";

    interface Callback {
        void onCaptured(
                String sourceType, String sourceRef, String rawText, String thumbnailDataUrl);

        void onStatus(String message, String kind);
    }

    private final Activity activity;
    private final Callback callback;
    private File pendingPhoto;

    OcrCaptureHelper(Activity activity, Callback callback) {
        this.activity = activity;
        this.callback = callback;
    }

    void saveState(Bundle outState) {
        if (outState != null && pendingPhoto != null) {
            outState.putString(STATE_PENDING_PHOTO, pendingPhoto.getAbsolutePath());
        }
    }

    void restoreState(Bundle savedInstanceState) {
        if (savedInstanceState == null) {
            return;
        }
        String savedPath = savedInstanceState.getString(STATE_PENDING_PHOTO);
        if (savedPath == null || savedPath.isEmpty()) {
            return;
        }
        try {
            File dir = new File(activity.getCacheDir(), "ocr_captures");
            File candidate = new File(savedPath);
            String dirPrefix = dir.getCanonicalPath() + File.separator;
            String candidateCanonical = candidate.getCanonicalPath();
            if (candidateCanonical.startsWith(dirPrefix) && candidate.isFile()) {
                pendingPhoto = candidate;
            }
        } catch (IOException | RuntimeException ignored) {
            pendingPhoto = null;
        }
    }

    void sweepStaleCaptures() {
        try {
            File dir = new File(activity.getCacheDir(), "ocr_captures");
            if (!dir.isDirectory()) {
                return;
            }
            String activeCanonical = null;
            if (pendingPhoto != null) {
                try {
                    activeCanonical = pendingPhoto.getCanonicalPath();
                } catch (IOException ignored) {
                    activeCanonical = null;
                }
            }
            File[] files = dir.listFiles();
            if (files == null) {
                return;
            }
            for (File file : files) {
                if (file == null || !file.isFile()) {
                    continue;
                }
                String name = file.getName();
                if (!name.startsWith("board_") || !name.endsWith(".jpg")) {
                    continue;
                }
                try {
                    if (activeCanonical != null
                            && activeCanonical.equals(file.getCanonicalPath())) {
                        continue;
                    }
                } catch (IOException ignored) {
                    continue;
                }
                deleteQuietly(file);
            }
        } catch (RuntimeException ignored) {
            // Best-effort stale cache cleanup.
        }
    }

    void startCameraOcr() {
        if (activity.checkSelfPermission(Manifest.permission.CAMERA)
                != PackageManager.PERMISSION_GRANTED) {
            activity.requestPermissions(
                    new String[] {Manifest.permission.CAMERA},
                    REQUEST_CAMERA_PERMISSION);
            return;
        }
        launchCamera();
    }

    private void launchCamera() {
        try {
            File dir = new File(activity.getCacheDir(), "ocr_captures");
            if (!dir.exists() && !dir.mkdirs()) {
                callback.onStatus(activity.getString(R.string.ocr_cache_failed), "error");
                return;
            }
            deletePendingPhoto();
            File photo = File.createTempFile("board_", ".jpg", dir);
            pendingPhoto = photo;
            Uri uri = FileProvider.getUriForFile(
                    activity,
                    activity.getPackageName() + ".fileprovider",
                    photo);
            Intent intent = new Intent(MediaStore.ACTION_IMAGE_CAPTURE);
            intent.putExtra(MediaStore.EXTRA_OUTPUT, uri);
            intent.addFlags(Intent.FLAG_GRANT_WRITE_URI_PERMISSION
                    | Intent.FLAG_GRANT_READ_URI_PERMISSION);
            activity.startActivityForResult(intent, REQUEST_CAMERA_OCR);
        } catch (IOException | RuntimeException exc) {
            deletePendingPhoto();
            callback.onStatus(activity.getString(R.string.ocr_camera_unavailable), "warn");
        }
    }

    void startGalleryOcr() {
        try {
            Intent intent = new Intent(Intent.ACTION_GET_CONTENT);
            intent.setType("image/*");
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            activity.startActivityForResult(intent, REQUEST_GALLERY_OCR);
        } catch (RuntimeException exc) {
            callback.onStatus(activity.getString(R.string.ocr_gallery_unavailable), "warn");
        }
    }

    void startVoiceInput() {
        try {
            Intent intent = new Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH);
            intent.putExtra(
                    RecognizerIntent.EXTRA_LANGUAGE_MODEL,
                    RecognizerIntent.LANGUAGE_MODEL_FREE_FORM);
            intent.putExtra(RecognizerIntent.EXTRA_LANGUAGE, "zh-CN");
            intent.putExtra(RecognizerIntent.EXTRA_PREFER_OFFLINE, true);
            intent.putExtra(
                    RecognizerIntent.EXTRA_PROMPT,
                    activity.getString(R.string.ocr_voice_prompt));
            activity.startActivityForResult(intent, REQUEST_VOICE_ASR);
        } catch (RuntimeException exc) {
            callback.onStatus(activity.getString(R.string.ocr_voice_unavailable), "warn");
        }
    }

    void onRequestPermissionsResult(int requestCode, int[] grantResults) {
        if (requestCode != REQUEST_CAMERA_PERMISSION) {
            return;
        }
        if (grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
            launchCamera();
        } else {
            callback.onStatus(activity.getString(R.string.ocr_permission_denied), "warn");
        }
    }

    boolean onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode != REQUEST_CAMERA_OCR
                && requestCode != REQUEST_GALLERY_OCR
                && requestCode != REQUEST_VOICE_ASR) {
            return false;
        }
        if (resultCode != Activity.RESULT_OK) {
            if (requestCode == REQUEST_CAMERA_OCR) {
                deletePendingPhoto();
            }
            callback.onStatus(activity.getString(R.string.ocr_cancelled), "warn");
            return true;
        }
        if (requestCode == REQUEST_VOICE_ASR) {
            ArrayList<String> matches = data == null
                    ? null
                    : data.getStringArrayListExtra(RecognizerIntent.EXTRA_RESULTS);
            String transcript = (matches == null || matches.isEmpty() || matches.get(0) == null)
                    ? ""
                    : matches.get(0).trim();
            if (transcript.isEmpty()) {
                callback.onStatus(activity.getString(R.string.ocr_no_speech), "warn");
            } else {
                callback.onCaptured("asr_voice", "android-voice-asr", transcript, "");
            }
            return true;
        }
        if (requestCode == REQUEST_CAMERA_OCR) {
            File photo = pendingPhoto;
            pendingPhoto = null;
            if (photo == null || !photo.isFile() || photo.length() == 0) {
                deleteQuietly(photo);
                callback.onStatus(activity.getString(R.string.ocr_image_missing), "warn");
                return true;
            }
            runOfflineChineseOcr(Uri.fromFile(photo), photo, "android-camera-ocr");
            return true;
        }
        Uri uri = data == null ? null : data.getData();
        if (uri == null) {
            callback.onStatus(activity.getString(R.string.ocr_no_image_selected), "warn");
            return true;
        }
        runOfflineChineseOcr(uri, null, "android-gallery-ocr");
        return true;
    }

    private void runOfflineChineseOcr(Uri uri, File tempToDelete, String sourceRef) {
        callback.onStatus(activity.getString(R.string.ocr_running), "ok");
        final Context appContext = activity.getApplicationContext();
        new Thread(
                        () -> {
                            final InputImage image;
                            try {
                                image = InputImage.fromFilePath(appContext, uri);
                            } catch (IOException | RuntimeException exc) {
                                deleteQuietly(tempToDelete);
                                callback.onStatus(
                                        appContext.getString(R.string.ocr_read_failed), "error");
                                return;
                            }
                            final String thumbnailDataUrl = buildThumbnailDataUrl(appContext, uri);
                            activity.runOnUiThread(
                                    () -> processOcrWithThumbnail(
                                            image, tempToDelete, sourceRef, thumbnailDataUrl));
                        },
                        "lm-ocr-thumbnail")
                .start();
    }

    private void processOcrWithThumbnail(
            InputImage image, File tempToDelete, String sourceRef, String thumbnailDataUrl) {
        if (activity.isFinishing() || activity.isDestroyed()) {
            deleteQuietly(tempToDelete);
            return;
        }
        final TextRecognizer recognizer;
        try {
            recognizer = TextRecognition.getClient(
                    new ChineseTextRecognizerOptions.Builder().build());
        } catch (RuntimeException exc) {
            deleteQuietly(tempToDelete);
            callback.onStatus(activity.getString(R.string.ocr_failed), "error");
            return;
        }
        recognizer.process(image)
                .addOnSuccessListener(visionText -> {
                    if (activity.isFinishing() || activity.isDestroyed()) {
                        return;
                    }
                    String text = visionText == null ? "" : visionText.getText();
                    String cleaned = text == null ? "" : text.trim();
                    if (cleaned.isEmpty()) {
                        callback.onStatus(activity.getString(R.string.ocr_no_text), "warn");
                    } else {
                        String ref = String.format(
                                Locale.US, "%s-%d", sourceRef, System.currentTimeMillis() / 1000L);
                        callback.onCaptured("ocr_board", ref, cleaned, thumbnailDataUrl);
                    }
                })
                .addOnFailureListener(exc -> {
                    if (activity.isFinishing() || activity.isDestroyed()) {
                        return;
                    }
                    callback.onStatus(activity.getString(R.string.ocr_failed), "error");
                })
                .addOnCompleteListener(task -> {
                    try {
                        recognizer.close();
                    } catch (Throwable ignored) {
                        // Best-effort ML Kit recognizer cleanup.
                    }
                    deleteQuietly(tempToDelete);
                });
    }

    private static String buildThumbnailDataUrl(Context context, Uri uri) {
        final int maxDim = 640;
        final int maxBase64Len = 98_304;
        Bitmap sampled = null;
        Bitmap scaled = null;
        try {
            BitmapFactory.Options bounds = new BitmapFactory.Options();
            bounds.inJustDecodeBounds = true;
            try (InputStream is = context.getContentResolver().openInputStream(uri)) {
                if (is == null) {
                    return "";
                }
                BitmapFactory.decodeStream(is, null, bounds);
            }
            if (bounds.outWidth <= 0 || bounds.outHeight <= 0) {
                return "";
            }
            int sampleSize = 1;
            int halfW = bounds.outWidth / 2;
            int halfH = bounds.outHeight / 2;
            while ((halfW / sampleSize) >= maxDim || (halfH / sampleSize) >= maxDim) {
                sampleSize *= 2;
            }
            BitmapFactory.Options decodeOpts = new BitmapFactory.Options();
            decodeOpts.inSampleSize = sampleSize;
            try (InputStream is = context.getContentResolver().openInputStream(uri)) {
                if (is == null) {
                    return "";
                }
                sampled = BitmapFactory.decodeStream(is, null, decodeOpts);
            }
            if (sampled == null) {
                return "";
            }
            Bitmap oriented = applyExifOrientation(context, uri, sampled);
            if (oriented != sampled) {
                sampled.recycle();
                sampled = oriented;
            }
            int longest = Math.max(sampled.getWidth(), sampled.getHeight());
            Bitmap target = sampled;
            if (longest > maxDim) {
                float ratio = (float) maxDim / (float) longest;
                int w = Math.max(1, Math.round(sampled.getWidth() * ratio));
                int h = Math.max(1, Math.round(sampled.getHeight() * ratio));
                scaled = Bitmap.createScaledBitmap(sampled, w, h, true);
                target = scaled;
            }
            for (int quality : new int[] {70, 50}) {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                if (!target.compress(Bitmap.CompressFormat.JPEG, quality, out)) {
                    return "";
                }
                String encoded = Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP);
                if (encoded.length() <= maxBase64Len) {
                    return "data:image/jpeg;base64," + encoded;
                }
            }
            return "";
        } catch (IOException | RuntimeException | OutOfMemoryError ignored) {
            return "";
        } finally {
            if (scaled != null && scaled != sampled) {
                scaled.recycle();
            }
            if (sampled != null) {
                sampled.recycle();
            }
        }
    }

    private static Bitmap applyExifOrientation(Context context, Uri uri, Bitmap src) {
        int orientation = ExifInterface.ORIENTATION_NORMAL;
        try (InputStream is = context.getContentResolver().openInputStream(uri)) {
            if (is != null) {
                ExifInterface exif = new ExifInterface(is);
                orientation = exif.getAttributeInt(
                        ExifInterface.TAG_ORIENTATION, ExifInterface.ORIENTATION_NORMAL);
            }
        } catch (IOException | RuntimeException ignored) {
            return src;
        }
        Matrix matrix = new Matrix();
        switch (orientation) {
            case ExifInterface.ORIENTATION_FLIP_HORIZONTAL:
                matrix.setScale(-1f, 1f);
                break;
            case ExifInterface.ORIENTATION_ROTATE_180:
                matrix.setRotate(180f);
                break;
            case ExifInterface.ORIENTATION_FLIP_VERTICAL:
                matrix.setScale(1f, -1f);
                break;
            case ExifInterface.ORIENTATION_TRANSPOSE:
                matrix.setRotate(90f);
                matrix.postScale(-1f, 1f);
                break;
            case ExifInterface.ORIENTATION_ROTATE_90:
                matrix.setRotate(90f);
                break;
            case ExifInterface.ORIENTATION_TRANSVERSE:
                matrix.setRotate(-90f);
                matrix.postScale(-1f, 1f);
                break;
            case ExifInterface.ORIENTATION_ROTATE_270:
                matrix.setRotate(270f);
                break;
            default:
                return src;
        }
        try {
            Bitmap rotated = Bitmap.createBitmap(
                    src, 0, 0, src.getWidth(), src.getHeight(), matrix, true);
            return rotated == null ? src : rotated;
        } catch (RuntimeException | OutOfMemoryError ignored) {
            return src;
        }
    }

    void cleanup() {
        deletePendingPhoto();
    }

    private void deletePendingPhoto() {
        File photo = pendingPhoto;
        pendingPhoto = null;
        deleteQuietly(photo);
    }

    private static void deleteQuietly(File file) {
        if (file != null && file.exists()) {
            //noinspection ResultOfMethodCallIgnored
            file.delete();
        }
    }
}

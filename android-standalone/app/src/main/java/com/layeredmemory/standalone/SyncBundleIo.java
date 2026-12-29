// SPDX-License-Identifier: MIT
package com.layeredmemory.standalone;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

/**
 * Bounded streaming helpers for offline sync-bundle documents.
 * Host-testable: no Android APIs, never logs payload bytes.
 */
final class SyncBundleIo {
    static final int MAX_BUNDLE_BYTES = 1_048_576;
    private static final int CHUNK = 8192;

    private SyncBundleIo() {}

    static final class BundleIoException extends IOException {
        BundleIoException(String message) {
            super(message);
        }
    }

    static byte[] readBounded(InputStream in) throws IOException {
        return readBounded(in, MAX_BUNDLE_BYTES);
    }

    static byte[] readBounded(InputStream in, int maxBytes) throws IOException {
        if (in == null) {
            throw new BundleIoException("sync bundle stream is missing");
        }
        if (maxBytes < 1) {
            throw new BundleIoException("sync bundle size limit is invalid");
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(CHUNK, maxBytes));
        byte[] buf = new byte[CHUNK];
        int total = 0;
        int n;
        while ((n = in.read(buf)) != -1) {
            if (n == 0) {
                continue;
            }
            if (total > maxBytes - n) {
                throw new BundleIoException(
                        "sync bundle payload exceeds " + maxBytes + " bytes");
            }
            out.write(buf, 0, n);
            total += n;
        }
        return out.toByteArray();
    }

    static String decodeUtf8(byte[] raw) throws IOException {
        return decodeUtf8(raw, MAX_BUNDLE_BYTES);
    }

    static String decodeUtf8(byte[] raw, int maxBytes) throws IOException {
        if (raw == null) {
            throw new BundleIoException("sync bundle payload is missing");
        }
        if (raw.length > maxBytes) {
            throw new BundleIoException(
                    "sync bundle payload exceeds " + maxBytes + " bytes");
        }
        for (byte value : raw) {
            if (value == 0) {
                throw new BundleIoException("sync bundle payload contains NUL bytes");
            }
        }
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            return decoder.decode(ByteBuffer.wrap(raw)).toString();
        } catch (CharacterCodingException exc) {
            throw new BundleIoException("sync bundle payload is not valid UTF-8");
        }
    }

    static String readUtf8(InputStream in) throws IOException {
        return decodeUtf8(readBounded(in));
    }

    static byte[] encodeUtf8(String text) throws IOException {
        return encodeUtf8(text, MAX_BUNDLE_BYTES);
    }

    static byte[] encodeUtf8(String text, int maxBytes) throws IOException {
        if (text == null) {
            throw new BundleIoException("sync bundle payload is missing");
        }
        if (text.indexOf('\0') >= 0) {
            throw new BundleIoException("sync bundle payload contains NUL bytes");
        }
        byte[] raw = text.getBytes(StandardCharsets.UTF_8);
        if (raw.length > maxBytes) {
            throw new BundleIoException(
                    "sync bundle payload exceeds " + maxBytes + " bytes");
        }
        return raw;
    }

    static void writeUtf8(OutputStream out, String text) throws IOException {
        if (out == null) {
            throw new BundleIoException("sync bundle destination is missing");
        }
        byte[] raw = encodeUtf8(text);
        out.write(raw);
        out.flush();
    }
}

// SPDX-License-Identifier: MIT
package com.layeredmemory.standalone;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/** Host-side checks for bounded UTF-8 sync-bundle document I/O. */
public final class SyncBundleIoTest {
    private static int failures;

    public static void main(String[] args) throws Exception {
        testRoundTrip();
        testRejectsOversizeStream();
        testRejectsInvalidUtf8();
        testRejectsNulBytes();
        testRejectsOversizeWrite();
        if (failures != 0) {
            throw new AssertionError(failures + " SyncBundleIo checks failed");
        }
        System.out.println("SyncBundleIoTest OK");
    }

    private static void testRoundTrip() throws Exception {
        String text = "{\"format_version\":1,\"note\":\"午饭选猪脚饭\"}\n";
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        SyncBundleIo.writeUtf8(out, text);
        String decoded = SyncBundleIo.readUtf8(new ByteArrayInputStream(out.toByteArray()));
        check(text.equals(decoded), "round-trip UTF-8");
    }

    private static void testRejectsOversizeStream() throws Exception {
        byte[] raw = new byte[SyncBundleIo.MAX_BUNDLE_BYTES + 1];
        try {
            SyncBundleIo.readBounded(new ByteArrayInputStream(raw));
            check(false, "oversize stream should fail");
        } catch (SyncBundleIo.BundleIoException expected) {
            check(expected.getMessage().contains("exceeds"), "oversize message");
        }
    }

    private static void testRejectsInvalidUtf8() throws Exception {
        byte[] raw = new byte[] {(byte) 0xC3, 0x28};
        try {
            SyncBundleIo.decodeUtf8(raw);
            check(false, "invalid UTF-8 should fail");
        } catch (SyncBundleIo.BundleIoException expected) {
            check(expected.getMessage().contains("UTF-8"), "utf-8 message");
        }
    }

    private static void testRejectsNulBytes() throws Exception {
        byte[] raw = "abc\0def".getBytes(StandardCharsets.UTF_8);
        try {
            SyncBundleIo.decodeUtf8(raw);
            check(false, "NUL bytes should fail");
        } catch (SyncBundleIo.BundleIoException expected) {
            check(expected.getMessage().contains("NUL"), "nul message");
        }
    }

    private static void testRejectsOversizeWrite() throws Exception {
        StringBuilder huge = new StringBuilder(SyncBundleIo.MAX_BUNDLE_BYTES + 8);
        for (int i = 0; i < SyncBundleIo.MAX_BUNDLE_BYTES + 1; i++) {
            huge.append('a');
        }
        try {
            SyncBundleIo.encodeUtf8(huge.toString());
            check(false, "oversize write should fail");
        } catch (SyncBundleIo.BundleIoException expected) {
            check(expected.getMessage().contains("exceeds"), "oversize write message");
        }
    }

    private static void check(boolean condition, String label) {
        if (!condition) {
            failures += 1;
            System.err.println("FAIL " + label);
        }
    }
}

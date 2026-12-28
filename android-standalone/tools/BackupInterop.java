// SPDX-License-Identifier: MIT
package com.layeredmemory.standalone;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/** Host-side test driver for the production Android backup writer. */
public final class BackupInterop {
    public static void main(String[] args) throws Exception {
        if (args.length != 2) throw new IllegalArgumentException("Expected input and output paths");
        File source = new File(args[0]);
        File output = new File(args[1]);
        if (output.exists()) throw new IOException("Expected a fresh output path");
        checkValidation(source, output);

        BufferedReader stdin = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        String line = stdin.readLine();
        if (line == null || stdin.readLine() != null) throw new IOException("Expected one password line");
        char[] password = line.toCharArray();
        try {
            BackupEncryption.encrypt(source, output, password);
            long expected = source.length() + 8 + 16 + 12 + 16;
            if (output.length() != expected) throw new AssertionError("Unexpected envelope length");
            try {
                BackupEncryption.encrypt(source, output, password);
                throw new AssertionError("Replaced an existing backup");
            } catch (IOException expectedCollision) {
                if (output.length() != expected) throw new AssertionError("Damaged an existing backup");
            }
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private static void checkValidation(File source, File output) throws IOException {
        if (!BackupEncryption.isValidPassword("é".repeat(2048).toCharArray())) {
            throw new AssertionError("Rejected the 4096-byte limit");
        }
        for (String invalid : new String[]{"", " \t", "a\nb", "a\rb", "bad\ud800", "é".repeat(2048) + "!"}) {
            char[] chars = invalid.toCharArray();
            if (BackupEncryption.isValidPassword(chars)) throw new AssertionError("Accepted invalid input");
            try {
                BackupEncryption.encrypt(source, output, chars);
                throw new AssertionError("Encrypted with an invalid password");
            } catch (GeneralSecurityException expected) {
                if (output.exists()) throw new AssertionError("Published invalid backup");
            }
        }
    }
}

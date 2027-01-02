// SPDX-License-Identifier: MIT
package com.layeredmemory.standalone;

import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.modes.GCMModeCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.bouncycastle.crypto.params.KeyParameter;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharsetEncoder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

/** Writer for the v1 envelope in layered_memory.backup_crypto. */
final class BackupEncryption {
    private static final byte[] MAGIC = {'L', 'M', 'B', 'E', 'N', 'C', 1, '\n'};
    private static final byte[] ZIP_MAGIC = {'P', 'K', 3, 4};
    static final int HEADER_BYTES = MAGIC.length + 16 + 12;
    static final int TAG_BYTES = 16;
    private static final int MAX_PASSWORD_BYTES = 4096;
    private static final long MAX_PLAINTEXT = (1L << 36) - 32;

    private BackupEncryption() {}

    static boolean isEncryptedHeader(byte[] head) {
        if (head == null || head.length < MAGIC.length) return false;
        for (int i = 0; i < MAGIC.length; i++) {
            if (head[i] != MAGIC[i]) return false;
        }
        return true;
    }

    static boolean isZipHeader(byte[] head) {
        if (head == null || head.length < ZIP_MAGIC.length) return false;
        for (int i = 0; i < ZIP_MAGIC.length; i++) {
            if (head[i] != ZIP_MAGIC[i]) return false;
        }
        return true;
    }

    static boolean isValidPassword(char[] password) {
        byte[] encoded = passwordBytes(password);
        if (encoded == null) return false;
        Arrays.fill(encoded, (byte) 0);
        return true;
    }

    // Preserve spaces and Unicode exactly. The desktop password file is one line.
    private static byte[] passwordBytes(char[] password) {
        if (password == null || password.length > MAX_PASSWORD_BYTES) return null;
        boolean blank = true;
        for (char ch : password) {
            if (ch == '\r' || ch == '\n') return null;
            if (!Character.isWhitespace(ch) && !Character.isSpaceChar(ch)) blank = false;
        }
        if (blank) return null;

        // Reject malformed UTF-16 or overflow without silently replacing characters.
        CharsetEncoder encoder = StandardCharsets.UTF_8.newEncoder();
        ByteBuffer bytes = ByteBuffer.allocate(MAX_PASSWORD_BYTES);
        try {
            if (!encoder.encode(CharBuffer.wrap(password), bytes, true).isUnderflow()
                    || !encoder.flush(bytes).isUnderflow()) return null;
            return Arrays.copyOf(bytes.array(), bytes.position());
        } finally {
            Arrays.fill(bytes.array(), (byte) 0);
        }
    }

    /** Both paths are in a private job directory. The caller clears password. */
    static void encrypt(File plaintext, File encrypted, char[] password)
            throws IOException, GeneralSecurityException {
        long size = plaintext.length();
        if (!plaintext.isFile() || size <= 0 || size > MAX_PLAINTEXT) {
            throw new IOException("Invalid backup size");
        }
        byte[] encoded = passwordBytes(password);
        if (encoded == null) throw new GeneralSecurityException("Invalid backup password");
        boolean created = false;
        boolean complete = false;
        try {
            created = encrypted.createNewFile();
            if (!created) throw new IOException("Backup destination already exists");
            try (FileInputStream in = new FileInputStream(plaintext);
                 FileOutputStream out = new FileOutputStream(encrypted)) {
                byte[] salt = new byte[16];
                byte[] nonce = new byte[12];
                SecureRandom random = new SecureRandom();
                random.nextBytes(salt);
                random.nextBytes(nonce);
                byte[] header = ByteBuffer.allocate(MAGIC.length + salt.length + nonce.length)
                        .put(MAGIC).put(salt).put(nonce).array();
                GCMModeCipher cipher = newCipher(true, encoded, salt, nonce, header);
                out.write(header);
                writePayload(in, out, size, cipher);
            }
            complete = true;
        } catch (OutOfMemoryError insufficientHeap) {
            // Let the Argon2 allocation leave scope before reporting a failure.
            // The v1 format fixes the memory cost at 64 MiB.
            throw new GeneralSecurityException("Insufficient memory for backup encryption", insufficientHeap);
        } finally {
            Arrays.fill(encoded, (byte) 0);
            if (created && !complete) encrypted.delete();
        }
    }

    /**
     * Authenticate and decrypt a v1 .lmb archive into a private temp file.
     * The caller owns both files and clears password. Deletes plaintext on any error.
     */
    static void decrypt(File encrypted, File plaintext, char[] password)
            throws IOException, GeneralSecurityException {
        long fileSize = encrypted.length();
        if (!encrypted.isFile() || fileSize <= HEADER_BYTES + TAG_BYTES) {
            throw new GeneralSecurityException("Invalid encrypted backup size");
        }
        long expectedPlain = fileSize - HEADER_BYTES - TAG_BYTES;
        if (expectedPlain <= 0 || expectedPlain > MAX_PLAINTEXT) {
            throw new GeneralSecurityException("Invalid encrypted backup size");
        }
        byte[] encoded = passwordBytes(password);
        if (encoded == null) throw new GeneralSecurityException("Invalid backup password");
        byte[] header = new byte[HEADER_BYTES];
        byte[] salt = new byte[16];
        byte[] nonce = new byte[12];
        boolean created = false;
        boolean complete = false;
        try {
            created = plaintext.createNewFile();
            if (!created) throw new IOException("Plaintext staging file already exists");
            try (FileInputStream in = new FileInputStream(encrypted);
                 FileOutputStream out = new FileOutputStream(plaintext)) {
                int read = 0;
                while (read < header.length) {
                    int n = in.read(header, read, header.length - read);
                    if (n < 0) throw new GeneralSecurityException("Incomplete backup header");
                    read += n;
                }
                if (!isEncryptedHeader(header)) {
                    throw new GeneralSecurityException("Unknown encrypted backup header");
                }
                System.arraycopy(header, MAGIC.length, salt, 0, salt.length);
                System.arraycopy(header, MAGIC.length + salt.length, nonce, 0, nonce.length);
                GCMModeCipher cipher = newCipher(false, encoded, salt, nonce, header);
                readPayload(in, out, fileSize - HEADER_BYTES, expectedPlain, cipher);
            }
            complete = true;
        } catch (OutOfMemoryError insufficientHeap) {
            throw new GeneralSecurityException("Insufficient memory for backup verification", insufficientHeap);
        } finally {
            Arrays.fill(encoded, (byte) 0);
            Arrays.fill(header, (byte) 0);
            Arrays.fill(salt, (byte) 0);
            Arrays.fill(nonce, (byte) 0);
            if (created && !complete) plaintext.delete();
        }
    }

    private static GCMModeCipher newCipher(boolean forEncryption, byte[] password, byte[] salt,
                                           byte[] nonce, byte[] header)
            throws GeneralSecurityException {
        Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withSalt(salt).withMemoryAsKB(65536).withIterations(3).withParallelism(4)
                .build();
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        byte[] key = new byte[32];
        try {
            generator.init(params);
            generator.generateBytes(password, key);
            // Some Android GCM providers buffer all input until doFinal. Use
            // the lightweight streaming API without changing installed providers.
            GCMModeCipher cipher = GCMBlockCipher.newInstance(AESEngine.newInstance());
            KeyParameter secret = new KeyParameter(key);
            try {
                cipher.init(forEncryption, new AEADParameters(secret, 128, nonce, header));
                return cipher;
            } finally {
                Arrays.fill(secret.getKey(), (byte) 0);
            }
        } finally {
            Arrays.fill(key, (byte) 0);
            Arrays.fill(password, (byte) 0);
            params.clear();
        }
    }

    private static void readPayload(FileInputStream in, FileOutputStream out,
                                    long expectedCipherWithTag, long expectedPlain,
                                    GCMModeCipher cipher)
            throws IOException, GeneralSecurityException {
        byte[] buf = new byte[64 * 1024];
        byte[] plain = new byte[Math.max(cipher.getOutputSize(buf.length), buf.length + 64)];
        long remaining = expectedCipherWithTag;
        long written = 0;
        try {
            int count;
            while ((count = in.read(buf)) != -1) {
                remaining -= count;
                if (remaining < 0) throw new GeneralSecurityException("Backup grew during verification");
                int n = cipher.processBytes(buf, 0, count, plain, 0);
                if (n > 0) {
                    written += n;
                    if (written > expectedPlain) {
                        throw new GeneralSecurityException("Decrypted backup exceeded expected size");
                    }
                    out.write(plain, 0, n);
                }
            }
            if (remaining != 0) throw new GeneralSecurityException("Incomplete encrypted backup");
            int finalBytes = cipher.doFinal(plain, 0);
            if (finalBytes > 0) {
                written += finalBytes;
                if (written > expectedPlain) {
                    throw new GeneralSecurityException("Decrypted backup exceeded expected size");
                }
                out.write(plain, 0, finalBytes);
            }
            if (written != expectedPlain) {
                throw new GeneralSecurityException("Decrypted backup length mismatch");
            }
        } catch (InvalidCipherTextException failure) {
            throw new GeneralSecurityException("Backup authentication failed", failure);
        } finally {
            Arrays.fill(buf, (byte) 0);
            Arrays.fill(plain, (byte) 0);
        }
    }

    private static void writePayload(FileInputStream in, FileOutputStream out, long expected,
                                     GCMModeCipher cipher)
            throws IOException, GeneralSecurityException {
        byte[] plain = new byte[64 * 1024];
        byte[] sealed = new byte[cipher.getOutputSize(plain.length)];
        try {
            int count;
            while ((count = in.read(plain)) != -1) {
                expected -= count;
                if (expected < 0) throw new IOException("Backup grew during encryption");
                out.write(sealed, 0, cipher.processBytes(plain, 0, count, sealed, 0));
            }
            if (expected != 0) throw new IOException("Backup truncated during encryption");
            out.write(sealed, 0, cipher.doFinal(sealed, 0));  // Includes the 16-byte tag.
        } catch (InvalidCipherTextException failure) {
            throw new GeneralSecurityException("Cannot finish backup encryption", failure);
        } finally {
            Arrays.fill(plain, (byte) 0);
            Arrays.fill(sealed, (byte) 0);
        }
    }
}

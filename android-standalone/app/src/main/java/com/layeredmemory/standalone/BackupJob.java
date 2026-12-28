// SPDX-License-Identifier: MIT
package com.layeredmemory.standalone;

import java.io.DataInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.UUID;

/** Private export staging. Only a sealed, ready-to-copy job can escape create(). */
final class BackupJob {
    interface Prepare {
        long run(File directory) throws Exception;
    }

    interface Document {
        OutputStream openOutput() throws IOException;
        InputStream openInput() throws IOException;
    }

    private final File sealed;
    private final long length;

    private BackupJob(File sealed) {
        this.sealed = sealed;
        length = sealed.length();
    }

    static BackupJob create(File root, Prepare prepare, char[] password) throws Exception {
        File directory = null;
        try {
            if (!BackupEncryption.isValidPassword(password)) {
                throw new GeneralSecurityException("Invalid backup password");
            }
            File job = new File(checkedRoot(root), "job-" + UUID.randomUUID());
            if (!job.mkdir()) throw new IOException("Cannot create backup directory");
            directory = job;
            long expected = prepare.run(directory);
            File plain = new File(directory, "snapshot.zip");
            if (expected <= 0 || !regular(plain, expected) || children(directory).length != 1) {
                throw new IOException("Unexpected backup staging contents");
            }
            File sealed = new File(directory, "backup.lmb");
            BackupEncryption.encrypt(plain, sealed, password);
            if (!plain.delete() || children(directory).length != 1 || sealed.length() == 0) {
                throw new IOException("Could not clear private staging files");
            }
            return new BackupJob(sealed);
        } catch (Exception | Error failure) {
            if (directory != null) {
                try {
                    removeTree(directory);
                } catch (IOException cleanup) {
                    failure.addSuppressed(cleanup);
                }
            }
            throw failure;
        } finally {
            if (password != null) Arrays.fill(password, '\0');
        }
    }

    void publish(Document document) throws IOException {
        if (!regular(sealed, length)) throw new IOException("Missing or changed private backup");
        byte[] buffer = new byte[64 * 1024];
        try (InputStream source = new FileInputStream(sealed);
             OutputStream out = document.openOutput()) {
            if (out == null) throw new IOException("Document provider cannot write");
            int n;
            while ((n = source.read(buffer)) != -1) out.write(buffer, 0, n);
        }

        // Providers may commit on close. Reopen and compare at most length + 1
        // bytes, even if the provider returns an unbounded stream.
        byte[] received = new byte[buffer.length];
        try (DataInputStream source = new DataInputStream(new FileInputStream(sealed));
             InputStream result = document.openInput()) {
            if (result == null) throw new IOException("Document provider cannot read");
            long remaining = length;
            while (remaining > 0) {
                int n = result.read(received, 0, (int) Math.min(remaining, received.length));
                if (n <= 0) throw new IOException("Incomplete document");
                source.readFully(buffer, 0, n);
                for (int i = 0; i < n; i++) {
                    if (received[i] != buffer[i]) throw new IOException("Document differs from backup");
                }
                remaining -= n;
            }
            if (result.read() != -1) throw new IOException("Unexpected trailing document data");
        }
    }

    void discard() throws IOException {
        removeTree(sealed.getParentFile());
    }

    private static boolean regular(File file, long size) throws IOException {
        return file.isFile() && file.equals(file.getCanonicalFile()) && file.length() == size;
    }

    // The host calls this once at process startup, before accepting any jobs.
    static void cleanAbandoned(File root) throws IOException {
        if (!root.exists()) return;
        for (File child : children(checkedRoot(root))) {
            if (child.getName().matches("job-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
                    && child.isDirectory()) {
                removeTree(child);
            }
        }
    }

    private static File checkedRoot(File root) throws IOException {
        File parent = root.getAbsoluteFile().getParentFile();
        if (parent == null) throw new IOException("Invalid private storage root");
        File base = new File(parent.getCanonicalFile(), root.getName());
        if (!base.equals(base.getCanonicalFile()) || (!base.isDirectory() && !base.mkdir())) {
            throw new IOException("Cannot use private storage root");
        }
        return base;
    }

    private static File[] children(File directory) throws IOException {
        File[] files = directory.listFiles();
        if (files == null) throw new IOException("Cannot inspect staging directory");
        return files;
    }

    private static void removeTree(File file) throws IOException {
        // Paths start at a canonical root. Delete links as leaves.
        if (file.isDirectory() && file.equals(file.getCanonicalFile())) {
            for (File child : children(file)) removeTree(child);
        }
        if (!file.delete() && file.exists()) throw new IOException("Cannot clear private backup data");
    }
}

// SPDX-License-Identifier: MIT
package com.layeredmemory.standalone;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Comparator;
import java.util.UUID;

/** Host tests for private staging and storage providers which fail silently. */
public final class BackupJobTest {
    private static final byte[] SOURCE = new byte[131073];

    public static void main(String[] args) throws Exception {
        Path temp = Files.createTempDirectory("lm-export-");
        try {
            File root = temp.resolve("backup-exports").toFile();
            BackupJob.cleanAbandoned(root);
            checkPublication(root);
            checkPreparationFailure(root, dir -> stage(dir) - 1);
            checkPreparationFailure(root, dir -> 0);
            checkPreparationFailure(root, dir -> {
                Files.createDirectories(dir.toPath().resolve("scratch/inner"));
                stage(dir);
                throw new IOException("injected failure");
            });
            checkCleanup(root, temp);
        } finally {
            try (var paths = Files.walk(temp)) {
                for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) Files.delete(path);
            }
        }
    }

    private static long stage(File dir) throws IOException {
        Files.write(dir.toPath().resolve("snapshot.zip"), SOURCE);
        return SOURCE.length;
    }

    private static void checkPreparationFailure(File root, BackupJob.Prepare prepare) throws Exception {
        char[] password = "test".toCharArray();
        try {
            BackupJob.create(root, prepare, password);
            throw new AssertionError("Accepted invalid staging");
        } catch (IOException expected) {
            if (root.list().length != 0 || !Arrays.equals(password, new char[password.length])) {
                throw new AssertionError("Preparation left private data behind");
            }
        }
    }

    private static void checkPublication(File root) throws Exception {
        char[] password = "test".toCharArray();
        BackupJob job = BackupJob.create(root, BackupJobTest::stage, password);
        try {
            File[] contents = root.listFiles()[0].listFiles();
            if (contents.length != 1 || !contents[0].getName().equals("backup.lmb")
                    || !Arrays.equals(password, new char[password.length])) {
                throw new AssertionError("Private staging not cleared before publication");
            }
            MemoryDocument good = new MemoryDocument();
            job.publish(good);
            byte[] bytes = good.output.toByteArray();
            if (!Arrays.equals(bytes, Files.readAllBytes(contents[0].toPath()))
                    || !Arrays.equals(Arrays.copyOf(bytes, 8), new byte[]{'L','M','B','E','N','C',1,10})) {
                throw new AssertionError("Unexpected document contents");
            }
            for (String fault : new String[]{"short", "long", "changed", "close", "noReader", "noWriter"}) {
                MemoryDocument bad = new MemoryDocument();
                bad.fault = fault;
                try {
                    job.publish(bad);
                    throw new AssertionError("Ignored provider fault " + fault);
                } catch (IOException expected) {
                    // A partial or unreadable export must never be reported as saved.
                }
            }
        } finally {
            job.discard();
            job.discard();
        }
        if (root.list().length != 0) throw new AssertionError("Job not removed");
    }

    private static final class MemoryDocument implements BackupJob.Document {
        String fault = "";
        boolean closed;
        final ByteArrayOutputStream output = new ByteArrayOutputStream() {
            @Override public void close() throws IOException {
                closed = true;
                if (fault.equals("close")) throw new IOException("cannot commit");
                super.close();
            }
        };

        @Override public OutputStream openOutput() {
            return fault.equals("noWriter") ? null : output;
        }

        @Override public InputStream openInput() {
            if (!closed) throw new AssertionError("Read before close");
            if (fault.equals("noReader")) return null;
            byte[] bytes = output.toByteArray();
            if (fault.equals("changed")) bytes[65537] ^= 1;
            if (fault.equals("short")) bytes = Arrays.copyOf(bytes, bytes.length - 1);
            if (fault.equals("long")) bytes = Arrays.copyOf(bytes, bytes.length + 1);
            return new ByteArrayInputStream(bytes) {
                @Override public int read(byte[] b, int off, int len) {
                    return super.read(b, off, Math.min(len, 1009));
                }
            };
        }
    }

    private static void checkCleanup(File root, Path temp) throws Exception {
        Path outside = Files.createDirectory(temp.resolve("outside"));
        Path keep = Files.writeString(outside.resolve("keep"), "untouched");
        checkPreparationFailure(root, dir -> {
            Files.createSymbolicLink(dir.toPath().resolve("snapshot.zip"), keep);
            return Files.size(keep);
        });
        Path unrelated = Files.createDirectory(root.toPath().resolve("job-unrelated"));
        Path stale = Files.createDirectory(root.toPath().resolve("job-" + UUID.randomUUID()));
        Files.createSymbolicLink(stale.resolve("nested"), outside);
        Files.createSymbolicLink(root.toPath().resolve("job-" + UUID.randomUUID()), outside);
        stage(stale.toFile());
        BackupJob.cleanAbandoned(root);
        if (Files.exists(stale) || !Files.isDirectory(unrelated) || !Files.readString(keep).equals("untouched")) {
            throw new AssertionError("Cleanup exceeded its private job scope");
        }
    }
}

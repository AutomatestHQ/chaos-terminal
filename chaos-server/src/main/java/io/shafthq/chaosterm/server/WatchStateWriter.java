package io.shafthq.chaosterm.server;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;

/**
 * Atomic writer for {@code watch-state.json} next to the hook-signals directory. ChaosEngine and
 * ChaosControl read this file to apply unattended step/cost caps when no phone is watching.
 */
public final class WatchStateWriter {

    public static final String FILE_NAME = "watch-state.json";
    private static final Set<PosixFilePermission> FILE_PERMS =
            EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);

    private final Path watchStateFile;

    public WatchStateWriter(Path signalsDirectory) {
        Path signals = Objects.requireNonNull(signalsDirectory, "signalsDirectory")
                .toAbsolutePath()
                .normalize();
        Path parent = signals.getParent();
        this.watchStateFile = (parent == null ? signals : parent).resolve(FILE_NAME);
    }

    public Path watchStateFile() {
        return watchStateFile;
    }

    public synchronized void write(String sessionId, boolean watched, long updatedAtMs) throws IOException {
        String clean = HookSignalReader.sanitizeSessionId(sessionId);
        if (clean.isEmpty()) {
            throw new IOException("sessionId is required");
        }
        Path parent = watchStateFile.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        String json = "{\"sessionId\":\""
                + escape(clean)
                + "\",\"watched\":"
                + (watched ? "true" : "false")
                + ",\"updatedAtMs\":"
                + updatedAtMs
                + "}\n";
        Path tmp = watchStateFile.resolveSibling(FILE_NAME + ".tmp");
        Files.write(
                tmp,
                json.getBytes(StandardCharsets.UTF_8),
                StandardOpenOption.CREATE,
                StandardOpenOption.TRUNCATE_EXISTING,
                StandardOpenOption.WRITE);
        try {
            Files.setPosixFilePermissions(tmp, FILE_PERMS);
        } catch (UnsupportedOperationException ignored) {
            // Non-POSIX filesystems keep the default mode.
        }
        try {
            Files.move(tmp, watchStateFile, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException ex) {
            Files.move(tmp, watchStateFile, StandardCopyOption.REPLACE_EXISTING);
        }
        try {
            Files.setPosixFilePermissions(watchStateFile, PosixFilePermissions.fromString("rw-------"));
        } catch (UnsupportedOperationException ignored) {
            // Non-POSIX filesystems keep the default mode.
        }
    }

    private static String escape(String raw) {
        return raw.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}

package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.VoicePttFrames;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayDeque;
import java.util.Objects;
import java.util.Set;

/**
 * Forwards framed voice PTT payloads to a ChaosControl {@code 0700} IPC directory without blocking
 * PTY stdout writer threads. Overflow drops the oldest queued chunk.
 */
public final class VoiceIpcForwarder {

    public static final int MAX_QUEUE = 32;

    private final Path ipcDir;
    private final ArrayDeque<String> queue = new ArrayDeque<>();
    private int dropped;

    public VoiceIpcForwarder(Path ipcDir) {
        this.ipcDir = Objects.requireNonNull(ipcDir, "ipcDir");
    }

    public void requireSecureDirectory() throws IOException {
        if (!Files.isDirectory(ipcDir, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("voice IPC directory missing");
        }
        try {
            Set<PosixFilePermission> perms = Files.getPosixFilePermissions(ipcDir, LinkOption.NOFOLLOW_LINKS);
            if (perms.contains(PosixFilePermission.GROUP_READ)
                    || perms.contains(PosixFilePermission.GROUP_WRITE)
                    || perms.contains(PosixFilePermission.GROUP_EXECUTE)
                    || perms.contains(PosixFilePermission.OTHERS_READ)
                    || perms.contains(PosixFilePermission.OTHERS_WRITE)
                    || perms.contains(PosixFilePermission.OTHERS_EXECUTE)) {
                throw new IOException("voice IPC directory must be 0700");
            }
        } catch (UnsupportedOperationException ignored) {
            // Windows POSIX view unavailable; fail closed on missing directory only.
        }
    }

    public synchronized boolean offer(String frameJson) {
        VoicePttFrames.decode(frameJson);
        if (queue.size() >= MAX_QUEUE) {
            queue.pollFirst();
            dropped++;
        }
        queue.addLast(frameJson);
        return true;
    }

    public synchronized String poll() {
        return queue.pollFirst();
    }

    public synchronized int droppedCount() {
        return dropped;
    }

    public synchronized int queuedCount() {
        return queue.size();
    }

    public void persistHeadForTest() throws IOException {
        requireSecureDirectory();
        String head;
        synchronized (this) {
            head = queue.peekFirst();
        }
        if (head == null) {
            return;
        }
        Path out = ipcDir.resolve("voice-ptt.json");
        Files.write(out, head.getBytes(StandardCharsets.UTF_8));
    }
}

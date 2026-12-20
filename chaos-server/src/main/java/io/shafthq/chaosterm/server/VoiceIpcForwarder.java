package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.VoicePttFrames;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.ArrayDeque;
import java.util.List;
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

    /**
     * Creates a unique IPC directory owned by the current user with owner-only permissions.
     * Fails closed when a private directory cannot be created or verified.
     */
    public static Path createPrivateIpcDirectory() throws IOException {
        Path baseTmp = Path.of(System.getProperty("java.io.tmpdir", "/tmp")).toAbsolutePath().normalize();
        boolean posix = ServerRetrospectiveStore.supportsPosix(baseTmp);
        FileAttribute<?>[] attrs = posix
                ? new FileAttribute<?>[] {
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
                }
                : new FileAttribute<?>[0];
        Path dir = Files.createTempDirectory(baseTmp, "chaosterm-voice-ipc-", attrs)
                .toAbsolutePath()
                .normalize();
        try {
            if (Files.isSymbolicLink(dir) || !Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("voice IPC path must be a private directory");
            }
            if (posix) {
                try {
                    Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"));
                } catch (UnsupportedOperationException ex) {
                    throw new IOException("voice IPC directory POSIX permissions unavailable", ex);
                }
            } else {
                applyOwnerOnlyAcl(dir);
            }
            requireCurrentUserOwner(dir);
            new VoiceIpcForwarder(dir).requireSecureDirectory();
            return dir;
        } catch (IOException | RuntimeException ex) {
            deleteQuietly(dir);
            if (ex instanceof IOException ioe) {
                throw ioe;
            }
            throw new IOException("voice IPC directory is not private", ex);
        }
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

    public synchronized void clear() {
        queue.clear();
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

    private static void applyOwnerOnlyAcl(Path dir) throws IOException {
        AclFileAttributeView aclView =
                Files.getFileAttributeView(dir, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (aclView == null) {
            throw new IOException("voice IPC directory does not support owner-only permissions");
        }
        UserPrincipal owner = aclView.getOwner();
        if (owner == null) {
            throw new IOException("voice IPC directory owner cannot be verified");
        }
        aclView.setAcl(List.of(DesktopConsoleMirrorServer.buildOwnerOnlyAclEntry(owner, true)));
        for (AclEntry entry : aclView.getAcl()) {
            if (entry.type() == AclEntryType.ALLOW
                    && !sameUser(entry.principal().getName(), owner.getName())
                    && !sameUser(entry.principal().getName(), System.getProperty("user.name", ""))) {
                throw new IOException("voice IPC directory ACL must be owner-only");
            }
        }
    }

    private static void requireCurrentUserOwner(Path dir) throws IOException {
        UserPrincipal owner;
        try {
            owner = Files.getOwner(dir, LinkOption.NOFOLLOW_LINKS);
        } catch (UnsupportedOperationException ex) {
            throw new IOException("voice IPC directory owner cannot be verified", ex);
        }
        if (owner == null || owner.getName() == null || owner.getName().isBlank()) {
            throw new IOException("voice IPC directory owner cannot be verified");
        }
        String user = System.getProperty("user.name", "");
        if (user.isBlank() || !sameUser(owner.getName(), user)) {
            throw new IOException("voice IPC directory must be owned by the current user");
        }
    }

    static boolean sameUser(String principalName, String userName) {
        if (principalName == null || userName == null || principalName.isBlank() || userName.isBlank()) {
            return false;
        }
        if (principalName.equalsIgnoreCase(userName)) {
            return true;
        }
        String lowerPrincipal = principalName.toLowerCase();
        String lowerUser = userName.toLowerCase();
        return lowerPrincipal.endsWith("\\" + lowerUser) || lowerPrincipal.endsWith("/" + lowerUser);
    }

    private static void deleteQuietly(Path dir) {
        try {
            if (dir != null) {
                Files.deleteIfExists(dir);
            }
        } catch (IOException ignored) {
        }
    }
}

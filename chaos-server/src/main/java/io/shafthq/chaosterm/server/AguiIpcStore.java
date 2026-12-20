package io.shafthq.chaosterm.server;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Owner-only AG-UI interrupt inbox and resume outbox. Mobile clients cannot inject interrupts;
 * the daemon ingests hub-written interrupt files and writes verified resumes for ChaosHub.
 */
public final class AguiIpcStore {

    public static final int MAX_FILE_CHARS = 16_384;
    public static final String ENV_IPC_DIR = "CHAOSTERM_AGUI_IPC_DIR";

    private final Path inboxDir;
    private final Path outboxDir;

    public AguiIpcStore(Path inboxDir, Path outboxDir) {
        this.inboxDir = Objects.requireNonNull(inboxDir, "inboxDir");
        this.outboxDir = Objects.requireNonNull(outboxDir, "outboxDir");
    }

    public static AguiIpcStore createPrivateStore() throws IOException {
        Path root = resolveRoot();
        ensurePrivateDir(root);
        Path inbox = root.resolve("agui-inbox");
        Path outbox = root.resolve("agui-outbox");
        ensurePrivateDir(inbox);
        ensurePrivateDir(outbox);
        return new AguiIpcStore(inbox, outbox);
    }

    static Path resolveRoot() throws IOException {
        String override = System.getenv(ENV_IPC_DIR);
        if (override != null && !override.isBlank()) {
            return Path.of(override.trim()).toAbsolutePath().normalize();
        }
        String home = System.getProperty("user.home", "");
        if (home == null || home.isBlank()) {
            throw new IOException("AG-UI IPC home directory is required");
        }
        return Path.of(home, ".chaosterm", "agui-ipc").toAbsolutePath().normalize();
    }

    public Path inboxDir() {
        return inboxDir;
    }

    public Path outboxDir() {
        return outboxDir;
    }

    public List<String> drainInbox() throws IOException {
        requirePrivateDir(inboxDir);
        List<String> out = new ArrayList<>();
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(inboxDir, "*.interrupt.json")) {
            for (Path file : stream) {
                if (Files.isSymbolicLink(file) || !Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                    continue;
                }
                String json = Files.readString(file, StandardCharsets.UTF_8);
                Files.deleteIfExists(file);
                if (json != null && !json.isBlank() && json.length() <= MAX_FILE_CHARS) {
                    out.add(json);
                }
            }
        }
        return out;
    }

    public Path writeResume(String resumeJson) throws IOException {
        return writeOutbox("resume", resumeJson);
    }

    public Path writeReviewConfirm(String reviewJson) throws IOException {
        return writeOutbox("review", reviewJson);
    }

    private Path writeOutbox(String kind, String json) throws IOException {
        requirePrivateDir(outboxDir);
        if (json == null || json.isBlank() || json.length() > MAX_FILE_CHARS) {
            throw new IOException("AG-UI outbox payload rejected");
        }
        Path file = outboxDir.resolve(kind + "-" + UUID.randomUUID() + ".json");
        Files.writeString(
                file,
                json,
                StandardCharsets.UTF_8,
                StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE);
        boolean posix = outboxDir.getFileSystem().supportedFileAttributeViews().contains("posix");
        if (posix) {
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
        }
        return file;
    }

    public static void writeInboxInterrupt(Path inboxDir, String json) throws IOException {
        requirePrivateDir(inboxDir);
        Path file = inboxDir.resolve(UUID.randomUUID() + ".interrupt.json");
        FileAttribute<?>[] attrs =
                inboxDir.getFileSystem().supportedFileAttributeViews().contains("posix")
                        ? new FileAttribute<?>[] {
                            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
                        }
                        : new FileAttribute<?>[0];
        Files.writeString(file, json, StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        if (attrs.length > 0) {
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
        }
    }

    static void ensurePrivateDir(Path dir) throws IOException {
        Files.createDirectories(dir);
        if (Files.isSymbolicLink(dir) || !Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("AG-UI IPC path must be a private directory");
        }
        boolean posix = dir.getFileSystem().supportedFileAttributeViews().contains("posix");
        if (posix) {
            Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"));
        }
        requirePrivateDir(dir);
    }

    static void requirePrivateDir(Path dir) throws IOException {
        if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(dir)) {
            throw new IOException("AG-UI IPC directory missing");
        }
        try {
            Set<PosixFilePermission> perms = Files.getPosixFilePermissions(dir, LinkOption.NOFOLLOW_LINKS);
            if (perms.contains(PosixFilePermission.GROUP_READ)
                    || perms.contains(PosixFilePermission.GROUP_WRITE)
                    || perms.contains(PosixFilePermission.GROUP_EXECUTE)
                    || perms.contains(PosixFilePermission.OTHERS_READ)
                    || perms.contains(PosixFilePermission.OTHERS_WRITE)
                    || perms.contains(PosixFilePermission.OTHERS_EXECUTE)) {
                throw new IOException("AG-UI IPC directory must be 0700");
            }
        } catch (UnsupportedOperationException ignored) {
            // Windows POSIX view unavailable; fail closed on a missing directory only.
        }
    }
}

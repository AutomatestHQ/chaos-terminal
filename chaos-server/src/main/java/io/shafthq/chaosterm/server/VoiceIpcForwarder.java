package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.VoicePttFrames;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.ArrayDeque;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Forwards framed voice PTT payloads to a ChaosControl {@code 0700} IPC directory without blocking
 * PTY stdout writer threads. Overflow drops the oldest queued chunk. Supports optional local
 * {@code 0 MiB} GPU VRAM CPU STT preview staging (Silero VAD + Parakeet TDT, Moonshine firewalled).
 */
public final class VoiceIpcForwarder {

    public static final int MAX_QUEUE = 32;
    public static final int MAX_AUDIO_PAYLOAD_BYTES = VoicePttFrames.MAX_OPUS_CHUNK_BYTES * MAX_QUEUE;
    public static final int MAX_GPU_VRAM_MIB = 0;
    public static final String DEFAULT_VAD_MODEL = "silero-vad-v6.2";
    public static final String DEFAULT_STT_MODEL = "parakeet-tdt-0.6b-v3";

    @FunctionalInterface
    public interface VoiceSttProvider {
        String transcribe(String sessionId, byte[] audioBytes) throws IOException;
    }

    public record SttEngineDescriptor(String vadModel, String sttModel, int gpuVramMib) {}

    public static final SttEngineDescriptor DEFAULT_CPU_ENGINE =
            new SttEngineDescriptor(DEFAULT_VAD_MODEL, DEFAULT_STT_MODEL, MAX_GPU_VRAM_MIB);

    private final Path ipcDir;
    private final ArrayDeque<String> queue = new ArrayDeque<>();
    private int dropped;
    private volatile VoiceSttProvider sttProvider;
    private volatile SttEngineDescriptor sttDescriptor = DEFAULT_CPU_ENGINE;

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
                applyOwnerOnlyAcl(dir, true);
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

    public static boolean isAllowedCpuSttDescriptor(SttEngineDescriptor descriptor) {
        if (descriptor == null || descriptor.gpuVramMib() != MAX_GPU_VRAM_MIB) {
            return false;
        }
        String vad = descriptor.vadModel() == null ? "" : descriptor.vadModel().trim().toLowerCase(Locale.ROOT);
        String stt = descriptor.sttModel() == null ? "" : descriptor.sttModel().trim().toLowerCase(Locale.ROOT);
        if (vad.isEmpty() || stt.isEmpty()) {
            return false;
        }
        if (vad.contains("moonshine") || stt.contains("moonshine")) {
            return false;
        }
        return vad.startsWith("silero-vad") && stt.startsWith("parakeet");
    }

    public void attachSttProvider(SttEngineDescriptor descriptor, VoiceSttProvider provider) {
        if (!isAllowedCpuSttDescriptor(descriptor)) {
            throw new IllegalArgumentException(
                    "STT engine must be 0-MiB VRAM CPU Silero VAD + Parakeet (Moonshine firewalled)");
        }
        this.sttDescriptor = descriptor;
        this.sttProvider = Objects.requireNonNull(provider, "provider");
    }

    public SttEngineDescriptor sttDescriptor() {
        return sttDescriptor;
    }

    /**
     * Transcribes bounded PTT audio via the attached CPU-only STT provider and returns a
     * {@link VoicePttFrames#TYPE_TRANSCRIPT_PREVIEW} wire frame with zero raw CR/LF bytes.
     */
    public String transcribeToPreviewFrame(String sessionId, byte[] audioBytes, long seq) throws IOException {
        requireSecureDirectory();
        VoiceSttProvider provider = this.sttProvider;
        if (provider == null) {
            throw new IOException("local CPU STT provider is not configured");
        }
        if (audioBytes == null || audioBytes.length == 0 || audioBytes.length > MAX_AUDIO_PAYLOAD_BYTES) {
            throw new IllegalArgumentException("voice audio payload size out of bounds");
        }
        String rawTranscript = provider.transcribe(sessionId, audioBytes);
        String safePreview = VoicePttFrames.sanitizeStagedTranscript(rawTranscript);
        String frameJson = VoicePttFrames.encode(
                new VoicePttFrames.Frame(
                        VoicePttFrames.TYPE_TRANSCRIPT_PREVIEW,
                        sessionId,
                        Math.max(1L, seq),
                        new byte[0],
                        safePreview));
        stageTranscriptPreviewFile(frameJson);
        return frameJson;
    }

    public Path stageTranscriptPreviewFile(String frameJson) throws IOException {
        requireSecureDirectory();
        VoicePttFrames.Frame decoded = VoicePttFrames.decode(frameJson);
        if (!VoicePttFrames.TYPE_TRANSCRIPT_PREVIEW.equals(decoded.type())) {
            throw new IllegalArgumentException("expected VOICE_TRANSCRIPT_PREVIEW frame");
        }
        Path out = ipcDir.resolve("voice-transcript-preview.json");
        if (Files.isSymbolicLink(out)) {
            throw new IOException("refusing symlinked voice preview file");
        }
        boolean posix = ServerRetrospectiveStore.supportsPosix(ipcDir);
        FileAttribute<?>[] attrs = posix
                ? new FileAttribute<?>[] {
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
                }
                : new FileAttribute<?>[0];
        Path tmp = Files.createTempFile(ipcDir, ".voice-transcript-preview-", ".tmp", attrs);
        boolean moved = false;
        try {
            if (!posix) {
                applyOwnerOnlyAcl(tmp, false);
            }
            Files.write(
                    tmp,
                    frameJson.getBytes(StandardCharsets.UTF_8),
                    StandardOpenOption.WRITE,
                    StandardOpenOption.TRUNCATE_EXISTING,
                    LinkOption.NOFOLLOW_LINKS);
            try {
                Files.move(tmp, out, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException ignored) {
                Files.move(tmp, out, StandardCopyOption.REPLACE_EXISTING);
            }
            moved = true;
            return out;
        } finally {
            if (!moved) {
                deleteQuietly(tmp);
            }
        }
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

    private static void applyOwnerOnlyAcl(Path path, boolean isDirectory) throws IOException {
        AclFileAttributeView aclView =
                Files.getFileAttributeView(path, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (aclView == null) {
            throw new IOException("voice IPC path does not support owner-only permissions");
        }
        UserPrincipal owner = aclView.getOwner();
        if (owner == null) {
            throw new IOException("voice IPC path owner cannot be verified");
        }
        aclView.setAcl(List.of(DesktopConsoleMirrorServer.buildOwnerOnlyAclEntry(owner, isDirectory)));
        for (AclEntry entry : aclView.getAcl()) {
            if (entry.type() == AclEntryType.ALLOW
                    && !sameUser(entry.principal().getName(), owner.getName())
                    && !sameUser(entry.principal().getName(), System.getProperty("user.name", ""))) {
                throw new IOException("voice IPC path ACL must be owner-only");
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

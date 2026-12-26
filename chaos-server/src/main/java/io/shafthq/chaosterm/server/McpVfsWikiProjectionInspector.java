package io.shafthq.chaosterm.server;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.FileSystemLoopException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.NotDirectoryException;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Clean-room read-only MCP VFS and 4-Pillar Living Wiki shelf inspector for paired Android clients.
 *
 * <p>Supports strictly read-only inspection operations ({@code vfs.catalog}, {@code vfs.search},
 * {@code vfs.read_note}) over mTLS 1.3 with bounded {@code <= 48 KiB} JSON wire frames, zero
 * Android kernel FUSE requirement, constant-time SHA-256 verification for
 * {@code io.modelcontextprotocol/skills} manifests, and zero accidental tool execution.
 */
public final class McpVfsWikiProjectionInspector {

    public static final int MAX_FRAME_BYTES = 48 * 1024;
    public static final int MAX_APPROVALS = 1;
    public static final int MID_RUN_APPROVALS_ALLOWED = 0;
    public static final int POST_RUN_APPROVALS_ALLOWED = 0;
    public static final long MAX_CATALOG_BYTES = 64L * 1024 * 1024;
    public static final int MAX_PROJECTED_NODES = 262_144;
    public static final double DEFAULT_DISCOVERY_TIMEOUT_SECONDS = 5.0;
    public static final double DEFAULT_TOOL_TIMEOUT_SECONDS = 5.0;
    public static final int MAX_SEARCH_QUERY_CHARS = 512;
    public static final int MAX_ITEM_ID_CHARS = 256;
    public static final int MAX_ITEM_TITLE_CHARS = 512;
    public static final String SHA256_PREFIX = "sha256:";

    public static final Set<String> ALLOWED_READONLY_OPS = Set.of(
            "vfs.catalog",
            "vfs.search",
            "vfs.read_note"
    );
    public static final List<String> WIKI_PILLARS = List.of(
            "01_business-domain",
            "02_product",
            "03_technical",
            "04_decisions"
    );
    public static final List<String> LEASE_JSON_FIELDS = List.of(
            "lease_id",
            "approvals_granted",
            "mid_run_approvals",
            "post_run_approvals",
            "catalog_budget_bytes",
            "projected_node_cap",
            "read_only_mount",
            "allowed_mutating_tools",
            "per_server_timeout_seconds",
            "tool_timeout_seconds"
    );

    private static final int FRAME_ENVELOPE_BYTES = 128;
    private static final int ITEM_FIXED_OVERHEAD_BYTES = 96;
    private static final int READ_BUFFER_BYTES = 8192;
    private static final Set<String> SKILL_KINDS = Set.of(
            "skill",
            "skills",
            "io.modelcontextprotocol/skills"
    );
    private static final Set<String> WINDOWS_RESERVED_STEMS = Set.of(
            "con", "prn", "aux", "nul",
            "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
            "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9"
    );
    private static final Pattern SAFE_KIND = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}$");
    private static final Pattern LOWER_HEX_64 = Pattern.compile("^[0-9a-f]{64}$");
    private static final Pattern SAFE_NOTE_NAME = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\\.md$");

    /** Parity contract mirroring ChaosControl {@code McpVfsMountLease} (read-only companion). */
    public record WikiLeaseContract(
            String leaseId,
            int approvalsGranted,
            int midRunApprovals,
            int postRunApprovals,
            long catalogBudgetBytes,
            int projectedNodeCap,
            boolean readOnlyMount,
            Set<String> allowedMutatingTools,
            double perServerTimeoutSeconds,
            double toolTimeoutSeconds
    ) {
        public WikiLeaseContract {
            leaseId = requireNonBlank(leaseId, "lease_id");
            allowedMutatingTools = allowedMutatingTools == null ? Set.of() : Set.copyOf(allowedMutatingTools);
            if (approvalsGranted != MAX_APPROVALS
                    || midRunApprovals != MID_RUN_APPROVALS_ALLOWED
                    || postRunApprovals != POST_RUN_APPROVALS_ALLOWED) {
                throw new SecurityException("Lease must satisfy MAX_APPROVALS=1 and 0 mid/post-run approvals");
            }
            if (catalogBudgetBytes <= 0L || catalogBudgetBytes > MAX_CATALOG_BYTES) {
                throw new IllegalArgumentException("catalog_budget_bytes outside (0, MAX_CATALOG_BYTES]");
            }
            if (projectedNodeCap <= 0 || projectedNodeCap > MAX_PROJECTED_NODES) {
                throw new IllegalArgumentException("projected_node_cap outside (0, MAX_PROJECTED_NODES]");
            }
            if (!readOnlyMount || !allowedMutatingTools.isEmpty()) {
                throw new SecurityException("Companion inspector requires read_only_mount=true and no mutating tools");
            }
            if (!Double.isFinite(perServerTimeoutSeconds) || perServerTimeoutSeconds <= 0.0
                    || !Double.isFinite(toolTimeoutSeconds) || toolTimeoutSeconds <= 0.0) {
                throw new IllegalArgumentException("Lease timeouts must be finite and positive");
            }
        }

        public static WikiLeaseContract defaultReadOnly(String leaseId) {
            return new WikiLeaseContract(
                    leaseId,
                    MAX_APPROVALS,
                    MID_RUN_APPROVALS_ALLOWED,
                    POST_RUN_APPROVALS_ALLOWED,
                    MAX_CATALOG_BYTES,
                    MAX_PROJECTED_NODES,
                    true,
                    Set.of(),
                    DEFAULT_DISCOVERY_TIMEOUT_SECONDS,
                    DEFAULT_TOOL_TIMEOUT_SECONDS
            );
        }
    }

    /**
     * Catalog entry. Callers ingesting untrusted skill bytes must construct verified skill entries
     * through {@link #verifiedSkill(String, String, String, String, byte[])} so SHA-256 parity is
     * checked with constant-time {@link MessageDigest#isEqual(byte[], byte[])}.
     */
    public record CatalogItem(
            String kind,
            String id,
            String title,
            String sha256Digest,
            long byteSize,
            boolean verified
    ) {
        public CatalogItem {
            kind = requireNonBlank(kind, "kind");
            if (!SAFE_KIND.matcher(kind).matches()) {
                throw new IllegalArgumentException("Unsafe catalog item kind");
            }
            id = requireBoundedText(id, "id", MAX_ITEM_ID_CHARS);
            title = requireBoundedText(title, "title", MAX_ITEM_TITLE_CHARS);
            sha256Digest = sha256Digest == null ? "" : sha256Digest;
            rejectLoneSurrogates(sha256Digest, "sha256Digest");
            if (byteSize < 0L) {
                throw new IllegalArgumentException("byteSize must be non-negative: " + byteSize);
            }
            if (verified && isSkillKind(kind) && !isWellFormedSha256Digest(sha256Digest)) {
                throw new IllegalArgumentException("Verified skill item requires valid sha256 digest");
            }
        }
    }

    /**
     * Bounded inspection response frame. For {@code vfs.read_note}, {@code payloadBytes} is raw
     * UTF-8 content bytes (with escaped JSON envelope guaranteed {@code <= MAX_FRAME_BYTES}); for
     * {@code vfs.catalog} and {@code vfs.search}, {@code payloadBytes} is worst-case JSON-escaped
     * item bytes excluding the fixed {@code 128}-byte envelope.
     */
    public record InspectionFrame(
            String op,
            boolean toolExecutionTriggered,
            boolean truncated,
            int payloadBytes,
            String content,
            List<CatalogItem> items
    ) {
        public InspectionFrame {
            op = requireNonBlank(op, "op");
            assertReadOnlyOp(op);
            if (toolExecutionTriggered) {
                throw new IllegalStateException("Inspector must never trigger tool execution");
            }
            if (payloadBytes < 0 || payloadBytes > MAX_FRAME_BYTES) {
                throw new IllegalArgumentException("Frame payload outside [0, MAX_FRAME_BYTES]: " + payloadBytes);
            }
            content = content == null ? "" : content;
            rejectLoneSurrogates(content, "content");
            items = items == null ? List.of() : List.copyOf(items);
            if ("vfs.read_note".equals(op)) {
                if (!items.isEmpty()) {
                    throw new IllegalArgumentException("vfs.read_note frame must not contain catalog items");
                }
                long rawContentBytes = content.getBytes(StandardCharsets.UTF_8).length;
                long wireBytes = FRAME_ENVELOPE_BYTES + jsonEscapedUtf8Bytes(content);
                if (wireBytes > MAX_FRAME_BYTES) {
                    throw new IllegalArgumentException("Frame wire size exceeds MAX_FRAME_BYTES: " + wireBytes);
                }
                if (payloadBytes < rawContentBytes) {
                    throw new IllegalArgumentException("payloadBytes under-reports content size");
                }
            } else {
                if (!content.isEmpty()) {
                    throw new IllegalArgumentException(op + " frame must not contain note content");
                }
                long wireBytes = FRAME_ENVELOPE_BYTES;
                for (CatalogItem item : items) {
                    if (isSkillKind(item.kind()) && !item.verified()) {
                        throw new SecurityException("Unverified skill item forbidden in inspection frame");
                    }
                    wireBytes += itemWireBytes(item);
                }
                if (wireBytes > MAX_FRAME_BYTES) {
                    throw new IllegalArgumentException("Catalog frame wire size exceeds MAX_FRAME_BYTES: " + wireBytes);
                }
                long itemBytes = wireBytes - FRAME_ENVELOPE_BYTES;
                if (payloadBytes < itemBytes) {
                    throw new IllegalArgumentException("payloadBytes under-reports catalog frame size");
                }
            }
        }
    }

    private final Path wikiRoot;
    private final List<CatalogItem> mountedItems;
    private final WikiLeaseContract lease;

    public McpVfsWikiProjectionInspector(Path wikiRoot, List<CatalogItem> mountedItems) {
        this(wikiRoot, mountedItems, WikiLeaseContract.defaultReadOnly("default-readonly"));
    }

    public McpVfsWikiProjectionInspector(Path wikiRoot, List<CatalogItem> mountedItems, WikiLeaseContract lease) {
        if (wikiRoot == null) {
            throw new IllegalArgumentException("wikiRoot must not be null");
        }
        if (lease == null) {
            throw new IllegalArgumentException("lease must not be null");
        }
        for (Path segment : wikiRoot) {
            if ("..".equals(segment.toString())) {
                throw new SecurityException("Parent traversal rejected in wikiRoot");
            }
        }
        this.wikiRoot = wikiRoot.toAbsolutePath().normalize();
        if (Files.isSymbolicLink(this.wikiRoot)) {
            throw new SecurityException("Symlink wikiRoot blocked");
        }
        List<CatalogItem> copy = mountedItems == null ? List.of() : List.copyOf(mountedItems);
        if (copy.size() > lease.projectedNodeCap()) {
            throw new IllegalArgumentException("mountedItems exceeds lease projected_node_cap: " + copy.size());
        }
        long catalogBytes = 0L;
        for (CatalogItem item : copy) {
            if (item.byteSize() > lease.catalogBudgetBytes() - catalogBytes) {
                throw new IllegalArgumentException("mountedItems exceeds lease catalog_budget_bytes");
            }
            catalogBytes += item.byteSize();
        }
        this.mountedItems = copy;
        this.lease = lease;
    }

    public WikiLeaseContract lease() {
        return lease;
    }

    public static String sha256Prefixed(byte[] bytes) {
        if (bytes == null) {
            throw new IllegalArgumentException("bytes must not be null");
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(bytes);
            return SHA256_PREFIX + HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public static boolean verifySkillDigest(String expectedDigest, byte[] payload) {
        if (payload == null || !isWellFormedSha256Digest(expectedDigest)) {
            return false;
        }
        byte[] expectedBytes = expectedDigest.getBytes(StandardCharsets.UTF_8);
        byte[] actualBytes = sha256Prefixed(payload).getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(expectedBytes, actualBytes);
    }

    public static CatalogItem verifiedSkill(String kind, String id, String title, String expectedDigest, byte[] payload) {
        if (!isSkillKind(kind)) {
            throw new IllegalArgumentException("Expected skill kind");
        }
        if (!verifySkillDigest(expectedDigest, payload)) {
            throw new SecurityException("Skill manifest SHA-256 verification failed");
        }
        return new CatalogItem(kind, id, title, expectedDigest, payload.length, true);
    }

    public static void assertReadOnlyOp(String op) {
        if (op == null || !ALLOWED_READONLY_OPS.contains(op)) {
            throw new SecurityException("Disallowed non-readonly VFS inspector op: " + sanitizeLabel(op));
        }
    }

    public InspectionFrame catalog() {
        return boundedListFrame("vfs.catalog", null);
    }

    public InspectionFrame search(String query) {
        if (query != null && query.length() > MAX_SEARCH_QUERY_CHARS) {
            throw new IllegalArgumentException("Search query exceeds MAX_SEARCH_QUERY_CHARS");
        }
        String normalized = query == null ? "" : query.trim().toLowerCase(Locale.ROOT);
        return boundedListFrame("vfs.search", normalized);
    }

    private InspectionFrame boundedListFrame(String op, String lowerQuery) {
        assertReadOnlyOp(op);
        List<CatalogItem> selected = new ArrayList<>();
        long usedBytes = FRAME_ENVELOPE_BYTES;
        boolean truncated = false;
        for (CatalogItem item : mountedItems) {
            if (isSkillKind(item.kind()) && !item.verified()) {
                continue;
            }
            if (lowerQuery != null && !lowerQuery.isEmpty()) {
                boolean hit = item.id().toLowerCase(Locale.ROOT).contains(lowerQuery)
                        || item.title().toLowerCase(Locale.ROOT).contains(lowerQuery);
                if (!hit) {
                    continue;
                }
            }
            long cost = itemWireBytes(item);
            if (usedBytes + cost > MAX_FRAME_BYTES) {
                truncated = true;
                break;
            }
            usedBytes += cost;
            selected.add(item);
        }
        int payloadBytes = selected.isEmpty() ? 0 : (int) (usedBytes - FRAME_ENVELOPE_BYTES);
        return new InspectionFrame(op, false, truncated, payloadBytes, "", selected);
    }

    /**
     * Reads a UTF-8 Markdown note strictly confined to the 4 canonical wiki pillars.
     *
     * <p>On Linux/POSIX filesystems supporting {@link SecureDirectoryStream}, walks
     * {@code wikiRoot -> pillar -> noteFilename} via {@code openat} + {@code NOFOLLOW_LINKS} dirfd
     * pinning. Note: JDK 17 stdlib does not expose POSIX {@code O_NONBLOCK} or raw {@code fstat(fd)}
     * without JNI, so regular-file checks run before and after opening with {@code fileKey()} match.
     */
    public InspectionFrame readNote(String pillar, String noteFilename) throws IOException {
        assertReadOnlyOp("vfs.read_note");
        if (pillar == null || !WIKI_PILLARS.contains(pillar)) {
            throw new SecurityException("Invalid wiki pillar: " + sanitizeLabel(pillar));
        }
        if (!isSafeNoteFilename(noteFilename)) {
            throw new SecurityException("Unsafe wiki note filename: " + sanitizeLabel(noteFilename));
        }
        if (Files.isSymbolicLink(wikiRoot)) {
            throw new SecurityException("Symlink wikiRoot blocked");
        }
        Path pillarDir = wikiRoot.resolve(pillar).normalize();
        if (!pillarDir.startsWith(wikiRoot) || Files.isSymbolicLink(pillarDir)) {
            throw new SecurityException("Pillar traversal or symlink blocked: " + pillar);
        }
        Path notePath = pillarDir.resolve(noteFilename).normalize();
        if (!notePath.startsWith(pillarDir) || Files.isSymbolicLink(notePath)) {
            throw new SecurityException("Note traversal or symlink blocked: " + noteFilename);
        }
        Path realRoot = wikiRoot.toRealPath();
        int maxContentBytes = MAX_FRAME_BYTES - FRAME_ENVELOPE_BYTES;
        byte[] raw = readNotePinned(pillarDir, notePath, realRoot, pillar, noteFilename, maxContentBytes + 1);
        boolean truncated = raw.length > maxContentBytes;
        byte[] slice = truncated ? truncateUtf8(raw, maxContentBytes) : raw;
        String content = decodeStrictUtf8(slice, pillar + "/" + noteFilename);
        if (FRAME_ENVELOPE_BYTES + jsonEscapedUtf8Bytes(content) > MAX_FRAME_BYTES) {
            truncated = true;
            slice = trimToJsonWireBudget(slice, content, maxContentBytes, pillar + "/" + noteFilename);
            content = decodeStrictUtf8(slice, pillar + "/" + noteFilename);
        }
        return new InspectionFrame(
                "vfs.read_note",
                false,
                truncated,
                slice.length,
                content,
                Collections.emptyList()
        );
    }

    private byte[] readNotePinned(
            Path pillarDir,
            Path notePath,
            Path realRoot,
            String pillar,
            String noteFilename,
            int maxBytes
    ) throws IOException {
        DirectoryStream<Path> rootStream;
        try {
            rootStream = Files.newDirectoryStream(wikiRoot);
        } catch (NoSuchFileException e) {
            throw new IOException("Wiki note not found: " + pillar + "/" + noteFilename, e);
        }
        try (DirectoryStream<Path> openedRoot = rootStream) {
            if (openedRoot instanceof SecureDirectoryStream<Path> rootSds) {
                return readViaSecureDirectoryStream(rootSds, pillarDir, notePath, realRoot, pillar, noteFilename, maxBytes);
            }
        }
        return readViaReverifiedFallback(pillarDir, notePath, realRoot, pillar, noteFilename, maxBytes);
    }

    private byte[] readViaSecureDirectoryStream(
            SecureDirectoryStream<Path> rootSds,
            Path pillarDir,
            Path notePath,
            Path realRoot,
            String pillar,
            String noteFilename,
            int maxBytes
    ) throws IOException {
        Path pillarName = Path.of(pillar);
        Path noteName = Path.of(noteFilename);
        SecureDirectoryStream<Path> pillarSds;
        try {
            pillarSds = rootSds.newDirectoryStream(pillarName, LinkOption.NOFOLLOW_LINKS);
        } catch (NoSuchFileException e) {
            throw new IOException("Wiki note not found: " + pillar + "/" + noteFilename, e);
        } catch (FileSystemLoopException | NotDirectoryException e) {
            throw new SecurityException("Pillar traversal or symlink blocked: " + pillar, e);
        }
        try (SecureDirectoryStream<Path> pinnedPillar = pillarSds) {
            BasicFileAttributes attrsBefore = readPinnedRegular(pinnedPillar, noteName, pillar, noteFilename);
            assertSingleLink(notePath, noteFilename);
            assertPathNotEscaped(pillarDir, notePath, realRoot, pillar, noteFilename);
            SeekableByteChannel channel;
            try {
                channel = pinnedPillar.newByteChannel(
                        noteName, Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS));
            } catch (NoSuchFileException e) {
                throw new IOException("Wiki note not found: " + pillar + "/" + noteFilename, e);
            } catch (FileSystemLoopException e) {
                throw new SecurityException("Symlink note blocked: " + noteFilename, e);
            }
            try (SeekableByteChannel ch = channel) {
                BasicFileAttributes attrsAfter = readPinnedRegular(pinnedPillar, noteName, pillar, noteFilename);
                verifySameFileKey(attrsBefore, attrsAfter, noteFilename);
                assertSingleLink(notePath, noteFilename);
                assertPathNotEscaped(pillarDir, notePath, realRoot, pillar, noteFilename);
                return drainBounded(ch, maxBytes);
            }
        }
    }

    private byte[] readViaReverifiedFallback(
            Path pillarDir,
            Path notePath,
            Path realRoot,
            String pillar,
            String noteFilename,
            int maxBytes
    ) throws IOException {
        BasicFileAttributes attrsBefore = readRegularNoFollow(notePath, pillar, noteFilename);
        assertPathNotEscaped(pillarDir, notePath, realRoot, pillar, noteFilename);
        try (FileChannel channel = FileChannel.open(notePath, Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS))) {
            assertPathNotEscaped(pillarDir, notePath, realRoot, pillar, noteFilename);
            BasicFileAttributes attrsAfter = readRegularNoFollow(notePath, pillar, noteFilename);
            verifySameFileKey(attrsBefore, attrsAfter, noteFilename);
            return drainBounded(channel, maxBytes);
        } catch (NoSuchFileException e) {
            throw new IOException("Wiki note not found: " + pillar + "/" + noteFilename, e);
        } catch (FileSystemLoopException e) {
            throw new SecurityException("Symlink note blocked: " + noteFilename, e);
        }
    }

    private BasicFileAttributes readPinnedRegular(
            SecureDirectoryStream<Path> pinnedPillar,
            Path noteName,
            String pillar,
            String noteFilename
    ) throws IOException {
        BasicFileAttributes attrs;
        try {
            BasicFileAttributeView view = pinnedPillar.getFileAttributeView(
                    noteName, BasicFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            if (view == null) {
                throw new SecurityException("Missing file attribute view for note: " + noteFilename);
            }
            attrs = view.readAttributes();
        } catch (NoSuchFileException e) {
            throw new IOException("Wiki note not found: " + pillar + "/" + noteFilename, e);
        }
        if (attrs.isSymbolicLink() || !attrs.isRegularFile()) {
            throw new SecurityException("Non-regular or symlink note blocked: " + noteFilename);
        }
        return attrs;
    }

    private void assertPathNotEscaped(
            Path pillarDir,
            Path notePath,
            Path realRoot,
            String pillar,
            String noteFilename
    ) throws IOException {
        if (Files.isSymbolicLink(wikiRoot) || Files.isSymbolicLink(pillarDir) || Files.isSymbolicLink(notePath)) {
            throw new SecurityException("Note traversal or symlink blocked: " + noteFilename);
        }
        Path expectedReal = realRoot.resolve(pillar).resolve(noteFilename);
        if (!notePath.toRealPath().equals(expectedReal)) {
            throw new SecurityException("Note path escaped wiki root via symlink: " + noteFilename);
        }
        // Check with NOFOLLOW_LINKS against wikiRoot using the same option so OS ancestor
        // symlinks (e.g. macOS /var -> /private/var) canonicalize identically while any symlink
        // swap at wikiRoot, pillarDir, or notePath still fails closed.
        Path expectedNoFollow = wikiRoot.toRealPath(LinkOption.NOFOLLOW_LINKS).resolve(pillar).resolve(noteFilename);
        Path realNoteNoFollow = notePath.toRealPath(LinkOption.NOFOLLOW_LINKS);
        if (!realNoteNoFollow.equals(expectedNoFollow)) {
            throw new SecurityException("Note path escaped wiki root via symlink: " + noteFilename);
        }
    }

    private static void verifySameFileKey(BasicFileAttributes before, BasicFileAttributes after, String noteFilename) {
        Object beforeKey = before.fileKey();
        Object afterKey = after.fileKey();
        if (beforeKey != null && !beforeKey.equals(afterKey)) {
            throw new SecurityException("Note inode changed during open: " + noteFilename);
        }
    }

    private static BasicFileAttributes readRegularNoFollow(Path notePath, String pillar, String noteFilename)
            throws IOException {
        BasicFileAttributes attrs;
        try {
            attrs = Files.readAttributes(notePath, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        } catch (NoSuchFileException e) {
            throw new IOException("Wiki note not found: " + pillar + "/" + noteFilename, e);
        }
        if (attrs.isSymbolicLink() || !attrs.isRegularFile()) {
            throw new SecurityException("Non-regular or symlink note blocked: " + noteFilename);
        }
        assertSingleLink(notePath, noteFilename);
        return attrs;
    }

    private static void assertSingleLink(Path notePath, String noteFilename) throws IOException {
        try {
            Map<String, Object> unix = Files.readAttributes(notePath, "unix:nlink", LinkOption.NOFOLLOW_LINKS);
            Object nlink = unix.get("nlink");
            if (nlink instanceof Number n && n.longValue() != 1L) {
                throw new SecurityException("Hardlinked note blocked: " + noteFilename);
            }
        } catch (UnsupportedOperationException ignored) {
            // Non-POSIX filesystems lack unix:nlink.
        }
    }

    private static byte[] drainBounded(SeekableByteChannel channel, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(READ_BUFFER_BYTES, maxBytes));
        ByteBuffer buf = ByteBuffer.allocate(Math.min(READ_BUFFER_BYTES, maxBytes));
        int total = 0;
        while (total < maxBytes) {
            buf.clear();
            buf.limit(Math.min(buf.capacity(), maxBytes - total));
            int n = channel.read(buf);
            if (n < 0) {
                break;
            }
            out.write(buf.array(), 0, n);
            total += n;
        }
        return out.toByteArray();
    }

    private static byte[] trimToJsonWireBudget(byte[] utf8Bytes, String fullText, int maxWirePayload, String label)
            throws IOException {
        int lo = 0;
        int hi = fullText.length();
        while (lo < hi) {
            int mid = (lo + hi + 1) >>> 1;
            int candLen = mid;
            if (mid > 0 && mid < fullText.length() && Character.isHighSurrogate(fullText.charAt(mid - 1))) {
                candLen = mid - 1;
            }
            if (jsonEscapedUtf8Bytes(fullText.substring(0, candLen)) <= maxWirePayload) {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        int cut = lo;
        if (cut > 0 && cut < fullText.length() && Character.isHighSurrogate(fullText.charAt(cut - 1))) {
            cut--;
        }
        byte[] fitted = fullText.substring(0, cut).getBytes(StandardCharsets.UTF_8);
        if (fitted.length > utf8Bytes.length) {
            throw new IOException("UTF-8 budget trim overflow for " + label);
        }
        return fitted;
    }

    private static String decodeStrictUtf8(byte[] bytes, String label) throws IOException {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException e) {
            throw new IOException("Invalid UTF-8 in wiki note: " + label, e);
        }
    }

    private static byte[] truncateUtf8(byte[] raw, int maxBytes) {
        int end = Math.min(raw.length, maxBytes);
        if (end < raw.length) {
            int steps = 0;
            while (end > 0 && steps < 3 && (raw[end] & 0xC0) == 0x80) {
                if ((raw[end - 1] & 0x80) == 0) {
                    break;
                }
                end--;
                steps++;
            }
        }
        byte[] out = new byte[end];
        System.arraycopy(raw, 0, out, 0, end);
        return out;
    }

    private static long itemWireBytes(CatalogItem item) {
        return jsonEscapedUtf8Bytes(item.kind())
                + jsonEscapedUtf8Bytes(item.id())
                + jsonEscapedUtf8Bytes(item.title())
                + jsonEscapedUtf8Bytes(item.sha256Digest())
                + Long.toString(item.byteSize()).length()
                + (item.verified() ? 4L : 5L)
                + ITEM_FIXED_OVERHEAD_BYTES;
    }

    private static long jsonEscapedUtf8Bytes(String value) {
        long total = 0L;
        for (int i = 0; i < value.length(); ) {
            int cp = value.codePointAt(i);
            i += Character.charCount(cp);
            if (cp == '"' || cp == '\\' || cp == '\b' || cp == '\f' || cp == '\n' || cp == '\r' || cp == '\t') {
                total += 2L;
            } else if (cp < 0x20) {
                total += 6L;
            } else if (cp <= 0x7F) {
                total += 1L;
            } else if (cp <= 0x7FF) {
                total += 2L;
            } else if (cp <= 0xFFFF) {
                total += 3L;
            } else {
                total += 4L;
            }
        }
        return total;
    }

    private static boolean isSafeNoteFilename(String noteFilename) {
        if (noteFilename == null || !SAFE_NOTE_NAME.matcher(noteFilename).matches()) {
            return false;
        }
        String stem = noteFilename.substring(0, noteFilename.length() - 3).toLowerCase(Locale.ROOT);
        int dot = stem.indexOf('.');
        String baseStem = dot >= 0 ? stem.substring(0, dot) : stem;
        return !WINDOWS_RESERVED_STEMS.contains(baseStem);
    }

    private static boolean isSkillKind(String kind) {
        return kind != null && SKILL_KINDS.contains(kind.toLowerCase(Locale.ROOT));
    }

    private static boolean isWellFormedSha256Digest(String digest) {
        if (digest == null || !digest.startsWith(SHA256_PREFIX)) {
            return false;
        }
        return LOWER_HEX_64.matcher(digest.substring(SHA256_PREFIX.length())).matches();
    }

    private static void rejectLoneSurrogates(String value, String field) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= value.length() || !Character.isLowSurrogate(value.charAt(i + 1))) {
                    throw new IllegalArgumentException(field + " contains lone surrogate");
                }
                i++;
            } else if (Character.isLowSurrogate(c)) {
                throw new IllegalArgumentException(field + " contains lone surrogate");
            }
        }
    }

    private static String requireBoundedText(String value, String field, int maxChars) {
        String clean = requireNonBlank(value, field);
        if (clean.length() > maxChars) {
            throw new IllegalArgumentException(field + " exceeds length cap: " + maxChars);
        }
        rejectLoneSurrogates(clean, field);
        return clean;
    }

    private static String sanitizeLabel(String raw) {
        if (raw == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder(Math.min(raw.length(), 48));
        for (int i = 0; i < raw.length() && sb.length() < 48; i++) {
            char c = raw.charAt(i);
            sb.append((c >= 0x20 && c < 0x7F) ? c : '?');
        }
        return sb.toString();
    }

    private static String requireNonBlank(String value, String field) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(field + " must not be blank");
        }
        return value;
    }
}

package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.FilePasteWireProtocol;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Comparator;
import java.util.stream.Stream;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

/**
 * Pure-JVM E2E unit tests for Epic 2 (Wave 2/3) calling production code directly:
 * local shell attachment staging, CWE-023 canonical confinement, filename sanitization,
 * injection token formatting, symlink-safe session/all purge, UI invariants, and offline
 * quick-add routing predicate.
 */
public final class LocalShellUiAndFileStageTest {
    private Path tempCacheRoot;
    private Path outsideDir;

    @BeforeMethod
    public void setUp() throws IOException {
        tempCacheRoot = Files.createTempDirectory("ct-e2-stage-test-");
        outsideDir = Files.createTempDirectory("ct-e2-outside-test-");
    }

    @AfterMethod
    public void tearDown() throws IOException {
        deleteQuietly(tempCacheRoot);
        deleteQuietly(outsideDir);
    }

    private static void deleteQuietly(Path root) throws IOException {
        if (root == null || (!Files.exists(root) && !Files.isSymbolicLink(root))) {
            return;
        }
        try (Stream<Path> walk = Files.walk(root)) {
            walk.sorted(Comparator.reverseOrder())
                    .forEach(
                            p -> {
                                try {
                                    Files.deleteIfExists(p);
                                } catch (IOException ignored) {
                                }
                            });
        }
    }

    private static File stage(
            File cacheRoot, String sessionId, String name, byte[] payload, long maxBytes)
            throws IOException {
        return AndroidRichFilePasteController.stageLocalShellAttachmentStream(
                cacheRoot, sessionId, name, new ByteArrayInputStream(payload), maxBytes);
    }

    private static String readAndroidMainSource(String fileName) throws IOException {
        Path p = Paths.get("src/main/java/io/shafthq/chaosterm/android", fileName).toAbsolutePath();
        if (!Files.isRegularFile(p)) {
            p =
                    Paths.get("android-app/src/main/java/io/shafthq/chaosterm/android", fileName)
                            .toAbsolutePath();
        }
        return Files.readString(p, StandardCharsets.UTF_8);
    }

    @Test
    public void testStageAndCollisionDeduplication() throws IOException {
        File cache = tempCacheRoot.toFile();
        byte[] a = "alpha".getBytes(StandardCharsets.UTF_8);
        byte[] b = "beta".getBytes(StandardCharsets.UTF_8);
        File f1 = stage(cache, "local:1", "report.txt", a, 1024);
        File f2 = stage(cache, "local:1", "report.txt", b, 1024);
        assertThat(f1).isFile();
        assertThat(f2).isFile();
        assertThat(f1.getName()).isEqualTo("report.txt");
        assertThat(f2.getName()).isEqualTo("report_1.txt");
        assertThat(Files.readString(f1.toPath(), StandardCharsets.UTF_8)).isEqualTo("alpha");
        assertThat(Files.readString(f2.toPath(), StandardCharsets.UTF_8)).isEqualTo("beta");
    }

    @Test
    public void testCwe023TraversalAndFilenameSanitization() throws IOException {
        File cache = tempCacheRoot.toFile();
        File canonBase =
                new File(cache, AndroidRichFilePasteController.LOCAL_ATTACHMENTS_SUBDIR)
                        .getCanonicalFile();
        File staged =
                stage(
                        cache,
                        "local:../../escape",
                        "../../dir/..hidden name\0.sh",
                        "echo ok".getBytes(StandardCharsets.UTF_8),
                        1024);
        String canonStaged = staged.getCanonicalPath();
        assertThat(canonStaged)
                .as("Staged file must stay inside confined local-attachments root")
                .startsWith(canonBase.getPath() + File.separator);
        assertThat(staged.getName()).doesNotContain("..").doesNotContain("/");
        assertThat(AndroidRichFilePasteController.sanitizeLocalSessionDirName(".."))
                .isEqualTo("local-default");
        assertThat(AndroidRichFilePasteController.sanitizeLocalSessionDirName("."))
                .isEqualTo("local-default");
        assertThat(AndroidRichFilePasteController.sanitizeLocalSessionDirName(null))
                .isEqualTo("local-default");
        assertThat(AndroidRichFilePasteController.sanitizeLocalSessionDirName("a..b"))
                .isEqualTo("local-default");
        assertThat(AndroidRichFilePasteController.sanitizeLocalSessionDirName("local:1"))
                .isNotEqualTo(
                        AndroidRichFilePasteController.sanitizeLocalSessionDirName("local_1"));
        String prefix58 = "local:" + "a".repeat(52);
        assertThat(AndroidRichFilePasteController.sanitizeLocalSessionDirName(prefix58 + "X"))
                .isNotEqualTo(
                        AndroidRichFilePasteController.sanitizeLocalSessionDirName(prefix58 + "Y"));
        // Verify owner-only 0700 permissions on all 3 confined dirs & 0600 on staged file (POSIX hosts)
        if (java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            Path stagedPath = staged.toPath();
            assertThat(Files.getPosixFilePermissions(stagedPath))
                    .containsExactlyInAnyOrder(
                            java.nio.file.attribute.PosixFilePermission.OWNER_READ,
                            java.nio.file.attribute.PosixFilePermission.OWNER_WRITE);
            for (Path dir :
                    new Path[] {
                        stagedPath.getParent(),
                        stagedPath.getParent().getParent(),
                        stagedPath.getParent().getParent().getParent()
                    }) {
                assertThat(Files.getPosixFilePermissions(dir))
                        .containsExactlyInAnyOrder(
                                java.nio.file.attribute.PosixFilePermission.OWNER_READ,
                                java.nio.file.attribute.PosixFilePermission.OWNER_WRITE,
                                java.nio.file.attribute.PosixFilePermission.OWNER_EXECUTE);
            }
        }
        assertThat(AndroidRichFilePasteController.sanitizeLocalAttachmentName("..."))
                .isEqualTo("attachment.bin");
        assertThat(AndroidRichFilePasteController.sanitizeLocalAttachmentName("..\\..\\evil.txt"))
                .isEqualTo("evil.txt");
        assertThatThrownBy(
                        () ->
                                AndroidRichFilePasteController.resolveConfinedLocalDir(
                                        null, "local:1"))
                .isInstanceOf(IOException.class);
    }

    @Test
    public void testMaxBytesCapDeletesPartialFileAndRejectsNullStream() throws IOException {
        File cache = tempCacheRoot.toFile();
        assertThatThrownBy(() -> stage(cache, "local:cap", "big.bin", new byte[2048], 1024))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("1024");
        File dir = AndroidRichFilePasteController.resolveConfinedLocalDir(cache, "local:cap");
        File[] remaining = dir.listFiles();
        assertThat(remaining == null ? 0 : remaining.length).isZero();

        assertThatThrownBy(
                        () ->
                                AndroidRichFilePasteController.stageLocalShellAttachmentStream(
                                        cache, "local:cap", "null.bin", null, 1024))
                .isInstanceOf(IOException.class);
    }

    @Test
    public void testFormatLocalShellAttachmentTokenModes() {
        assertThat(
                        AndroidRichFilePasteController.formatLocalShellAttachmentToken(
                                "/data/cache/file's.txt", FilePasteWireProtocol.FORMAT_SHELL_PATH))
                .isEqualTo("'/data/cache/file'\"'\"'s.txt'");
        assertThat(
                        AndroidRichFilePasteController.formatLocalShellAttachmentToken(
                                "/data/cache/notes.md", FilePasteWireProtocol.FORMAT_AGENT_AT_PATH))
                .isEqualTo("@/data/cache/notes.md");
        assertThat(
                        AndroidRichFilePasteController.formatLocalShellAttachmentToken(
                                "/data/cache/notes.md", FilePasteWireProtocol.FORMAT_STAGE_ONLY))
                .isEmpty();
        assertThat(
                        AndroidRichFilePasteController.formatLocalShellAttachmentToken(
                                "", FilePasteWireProtocol.FORMAT_SHELL_PATH))
                .isEmpty();
        assertThat(
                        AndroidRichFilePasteController.formatLocalShellAttachmentToken(
                                "/data/cache/a.txt", null))
                .isEqualTo("'/data/cache/a.txt'");
    }

    @Test
    public void testPurgeSessionAndAllLeaveSiblingsAndOutsideFilesIntact() throws IOException {
        File cache = tempCacheRoot.toFile();
        File siblingOutsideCache = new File(cache, "keep-me.txt");
        Files.writeString(siblingOutsideCache.toPath(), "keep", StandardCharsets.UTF_8);

        File s1File = stage(cache, "local:s1", "one.txt", "1".getBytes(StandardCharsets.UTF_8), 64);
        File s2File = stage(cache, "local:s2", "two.txt", "2".getBytes(StandardCharsets.UTF_8), 64);

        int removedS1 =
                AndroidRichFilePasteController.purgeLocalShellSessionAttachments(cache, "local:s1");
        assertThat(removedS1).isEqualTo(1);
        assertThat(s1File).doesNotExist();
        assertThat(s2File).isFile();
        assertThat(siblingOutsideCache).isFile();

        int removedAll = AndroidRichFilePasteController.purgeAllLocalShellAttachments(cache);
        assertThat(removedAll).isEqualTo(1);
        assertThat(s2File).doesNotExist();
        assertThat(siblingOutsideCache).isFile();
        assertThat(Files.readString(siblingOutsideCache.toPath(), StandardCharsets.UTF_8))
                .isEqualTo("keep");
    }

    @Test
    public void testSymlinkConfinementAndNonFollowingPurge() throws IOException {
        File cache = tempCacheRoot.toFile();
        Path secretFile = outsideDir.resolve("secret.txt");
        Files.writeString(secretFile, "do-not-delete", StandardCharsets.UTF_8);

        // 1. Symlink inside a real session dir pointing outside must not be followed on purge.
        File staged =
                stage(cache, "local:sym", "ok.txt", "ok".getBytes(StandardCharsets.UTF_8), 64);
        Path childSym = staged.getParentFile().toPath().resolve("escape-dir-link");
        Files.createSymbolicLink(childSym, outsideDir);
        int removed =
                AndroidRichFilePasteController.purgeLocalShellSessionAttachments(
                        cache, "local:sym");
        assertThat(removed).isEqualTo(2);
        assertThat(childSym).doesNotExist();
        assertThat(secretFile).exists();
        assertThat(Files.readString(secretFile, StandardCharsets.UTF_8)).isEqualTo("do-not-delete");

        // 2. Session dir itself replaced by a symlink must fail confinement & unlink safely.
        Path base =
                tempCacheRoot.resolve(AndroidRichFilePasteController.LOCAL_ATTACHMENTS_SUBDIR);
        Files.createDirectories(base);
        String sanitizedEscape =
                AndroidRichFilePasteController.sanitizeLocalSessionDirName("local_escape");
        Path sessionSym = base.resolve(sanitizedEscape);
        Files.createSymbolicLink(sessionSym, outsideDir);
        assertThatThrownBy(
                        () ->
                                AndroidRichFilePasteController.resolveConfinedLocalDir(
                                        cache, "local_escape"))
                .isInstanceOf(SecurityException.class);
        AndroidRichFilePasteController.purgeLocalShellSessionAttachments(cache, "local_escape");
        assertThat(Files.isSymbolicLink(sessionSym)).isFalse();
        assertThat(secretFile).exists();

        // 3. local-attachments root itself replaced by a symlink must fail confinement & unlink safely.
        deleteQuietly(base);
        Files.createSymbolicLink(base, outsideDir);
        assertThatThrownBy(
                        () ->
                                AndroidRichFilePasteController.resolveConfinedLocalDir(
                                        cache, "local:1"))
                .isInstanceOf(SecurityException.class);
        AndroidRichFilePasteController.purgeAllLocalShellAttachments(cache);
        assertThat(Files.isSymbolicLink(base)).isFalse();
        assertThat(secretFile).exists();

        // 4. Parent chaos-terminal/ segment replaced by a symlink must fail confinement & unlink safely.
        Path parentDir =
                tempCacheRoot.resolve(AndroidRichFilePasteController.LOCAL_ATTACHMENTS_PARENT_DIR);
        deleteQuietly(parentDir);
        Files.createSymbolicLink(parentDir, outsideDir);
        assertThatThrownBy(
                        () ->
                                AndroidRichFilePasteController.resolveConfinedLocalDir(
                                        cache, "local:1"))
                .isInstanceOf(SecurityException.class);
        assertThat(
                        AndroidRichFilePasteController.purgeLocalShellSessionAttachments(
                                cache, "local:1"))
                .isZero();
        AndroidRichFilePasteController.purgeAllLocalShellAttachments(cache);
        assertThat(Files.isSymbolicLink(parentDir)).isFalse();
        assertThat(secretFile).exists();
    }

    @Test
    public void testKeyDockAndViewportUiInvariants() throws IOException {
        String keyDock = readAndroidMainSource("TerminalKeyDockController.java");
        assertThat(keyDock)
                .contains("primaryKeyStripScroll.setHorizontalFadingEdgeEnabled(true);")
                .contains("primaryKeyStripScroll.setFadingEdgeLength(dp(PRIMARY_STRIP_FADING_EDGE_DP));")
                .contains("primaryKeyStripScroll.setClipToPadding(false);")
                .contains("dp(PRIMARY_STRIP_END_PADDING_DP), 0, dp(PRIMARY_STRIP_END_PADDING_DP), 0")
                .contains("computeFadingEdgeStrength(canScrollHorizontally(-1))")
                .contains("computeFadingEdgeStrength(canScrollHorizontally(1))")
                .contains("primaryStripDivider.setBackgroundColor(pal.divider);")
                .contains(
                        "boolean isLocalSession = LocalDeviceShellSession.isLocalSessionId(host.activeSessionId());")
                .contains("lastIsLocalSession == isLocalSession")
                .contains("lastIsLocalSession = isLocalSession;")
                .contains("lastHasAttachments != (count > 0) || lastIsLocalSession != isLocalSession");

        String viewport = readAndroidMainSource("ViewportScrollAndZoomController.java");
        assertThat(viewport)
                .contains("coords.inLiveViewport()")
                .contains("!host.isRawInputMode()")
                .contains("host.focusAndShowSoftKeyboard();");
    }

    @Test
    public void testOfflineQuickNewRoutesToLocal() {
        assertThat(MainActivity.shouldRouteQuickNewToLocal(false)).isTrue();
        assertThat(MainActivity.shouldRouteQuickNewToLocal(true)).isFalse();
    }
}

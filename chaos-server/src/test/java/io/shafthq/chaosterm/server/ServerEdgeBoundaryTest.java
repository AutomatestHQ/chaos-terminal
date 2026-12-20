package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.SensitiveTokenRedactor;
import io.shafthq.chaosterm.core.StrictJson;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.HookSignal;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileSystemException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Cross-OS focused edge-case unit tests for {@link ServerRetrospectiveStore},
 * {@link BoundedProcessRunner}, and {@link HookSignalReader}.
 */
public final class ServerEdgeBoundaryTest {

    public static final class ChildHelperMain {
        public static void main(String[] args) throws Exception {
            if (args.length == 0) {
                return;
            }
            switch (args[0]) {
                case "echo" -> System.out.print("CLEAN_CHILD_OK");
                case "flood" -> System.out.print("X".repeat(2_048));
                case "wait" -> {
                    Path sentinel = Path.of(args[1]);
                    Path tmpSentinel = sentinel.resolveSibling(
                            sentinel.getFileName() + ".tmp." + ProcessHandle.current().pid());
                    Files.writeString(
                            tmpSentinel,
                            Long.toString(ProcessHandle.current().pid()),
                            StandardCharsets.UTF_8);
                    try {
                        Files.move(
                                tmpSentinel,
                                sentinel,
                                StandardCopyOption.ATOMIC_MOVE,
                                StandardCopyOption.REPLACE_EXISTING);
                    } catch (AtomicMoveNotSupportedException e) {
                        Files.move(tmpSentinel, sentinel, StandardCopyOption.REPLACE_EXISTING);
                    }
                    new CountDownLatch(1).await(30L, TimeUnit.SECONDS);
                }
                default -> System.exit(2);
            }
        }
    }

    private static List<String> childJavaArgv(String... helperArgs) {
        String javaBin = ProcessHandle.current().info().command().orElse("java");
        String cp = System.getProperty("java.class.path");
        List<String> argv = new java.util.ArrayList<>();
        argv.add(javaBin);
        argv.add("-cp");
        argv.add(cp);
        argv.add(ChildHelperMain.class.getName());
        argv.addAll(List.of(helperArgs));
        return argv;
    }

    private static boolean supportsPosix() {
        return FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
    }

    private static boolean isWindowsHost() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
    }

    private static boolean tryCreateSymlink(Path link, Path target) throws IOException {
        try {
            Files.createSymbolicLink(link, target);
            return true;
        } catch (UnsupportedOperationException | FileSystemException e) {
            if (isWindowsHost()) {
                return false;
            }
            throw e;
        }
    }

    @Test
    public void serverRetrospectiveStore_rejectsSymlinksAndTruncatesOversizedRecords() throws Exception {
        Path tmp = Files.createTempDirectory("chaosterm-retro-edge-");
        try {
            // 1. Symlink state directory rejected (mandatory on POSIX; best-effort on non-elevated Windows)
            Path realDir = tmp.resolve("real-state");
            Files.createDirectories(realDir);
            Path symDir = tmp.resolve("sym-state");
            Path outsideFile = tmp.resolve("outside.ndjson");
            Files.writeString(outsideFile, "do-not-touch\n", StandardCharsets.UTF_8);
            if (tryCreateSymlink(symDir, realDir)) {
                Assert.expectThrows(SecurityException.class, () -> new ServerRetrospectiveStore(symDir));

                // 2. Symlink active log file rejected
                Path activeDir = tmp.resolve("active-sym-state");
                ServerRetrospectiveStore activeSymStore = new ServerRetrospectiveStore(activeDir);
                Files.createSymbolicLink(activeSymStore.activeLogPath(), outsideFile);
                Assert.expectThrows(
                        SecurityException.class,
                        () -> activeSymStore.record("INFO", "CAT", "CODE", "detail", 1_765_000_000_000L));
                Assert.assertEquals(Files.readString(outsideFile, StandardCharsets.UTF_8), "do-not-touch\n");

                // 3. Symlink rotated log file rejected
                Path rotDir = tmp.resolve("rot-sym-state");
                ServerRetrospectiveStore rotSymStore = new ServerRetrospectiveStore(rotDir, 512L, 8);
                Files.createSymbolicLink(rotSymStore.rotatedLogPath(), outsideFile);
                Assert.expectThrows(
                        SecurityException.class,
                        () -> rotSymStore.record("INFO", "CAT", "CODE", "detail", 1_765_000_000_000L));

                // 4. writeAtomicOwnerOnlyText rejects symlink target
                Path symTarget = tmp.resolve("atomic-link.txt");
                Files.createSymbolicLink(symTarget, outsideFile);
                Assert.expectThrows(
                        SecurityException.class,
                        () -> ServerRetrospectiveStore.writeAtomicOwnerOnlyText(symTarget, "overwrite"));
            }

            // 5. Oversized token & detail truncation + redaction + rotation
            Path validDir = tmp.resolve("valid-state");
            ServerRetrospectiveStore store = new ServerRetrospectiveStore(validDir, 512L, 4);
            String longLevel = "L".repeat(80);
            String longCategory = "C".repeat(80);
            String longCode = "K".repeat(80);
            String hugeDetail = "Bearer synthetic-secret-value-123456 " + "word ".repeat(2_000);
            store.record(longLevel, longCategory, longCode, hugeDetail, 1_765_000_001_000L);

            List<String> lines = Files.readAllLines(store.activeLogPath(), StandardCharsets.UTF_8);
            Assert.assertEquals(lines.size(), 1);
            Map<String, Object> parsed = StrictJson.parseObject(lines.get(0), 16_384, 8);
            Assert.assertEquals(((String) parsed.get("level")).length(), 48);
            Assert.assertEquals(((String) parsed.get("category")).length(), 48);
            Assert.assertEquals(((String) parsed.get("code")).length(), 48);
            String savedDetail = (String) parsed.get("detail");
            Assert.assertTrue(
                    savedDetail.length() <= SensitiveTokenRedactor.DEFAULT_MAX_OUTPUT_CHARS,
                    "Detail must stay capped at " + SensitiveTokenRedactor.DEFAULT_MAX_OUTPUT_CHARS);
            Assert.assertTrue(savedDetail.contains("<truncated>"), "Oversized detail must carry <truncated>");
            Assert.assertFalse(savedDetail.contains("synthetic-secret-value-123456"));

            // Force rotation (> 512 bytes)
            for (int i = 0; i < 6; i++) {
                store.record("INFO", "ROT", "EV" + i, "payload-" + "p".repeat(120), 1_765_000_002_000L + i);
            }
            Assert.assertTrue(Files.isRegularFile(store.rotatedLogPath()), "Expected rotated .1 log file");
            Assert.assertEquals(store.recentEventSummaries(10).size(), 4, "Memory ring must cap at 4");
            if (supportsPosix()) {
                Assert.assertEquals(
                        PosixFilePermissions.toString(Files.getPosixFilePermissions(store.activeLogPath())),
                        "rw-------");
                Assert.assertEquals(
                        PosixFilePermissions.toString(Files.getPosixFilePermissions(store.rotatedLogPath())),
                        "rw-------");
            }
        } finally {
            deleteRecursively(tmp);
        }
    }

    @Test
    public void boundedProcessRunner_cleanReturnTruncationTimeoutAndInterruptCleanup() throws Exception {
        // 1. Clean return
        Optional<BoundedProcessRunner.ProcessResult> clean =
                BoundedProcessRunner.run(childJavaArgv("echo"), 10_000L, 4_096);
        Assert.assertTrue(clean.isPresent());
        Assert.assertTrue(clean.get().isSuccess());
        Assert.assertEquals(clean.get().exitCode(), 0);
        Assert.assertEquals(clean.get().stdout(), "CLEAN_CHILD_OK");
        Assert.assertFalse(clean.get().timedOut());
        Assert.assertFalse(clean.get().truncated());

        // 2. Output truncation cap (minimum effective cap is 256 bytes)
        Optional<BoundedProcessRunner.ProcessResult> flood =
                BoundedProcessRunner.run(childJavaArgv("flood"), 10_000L, 256);
        Assert.assertTrue(flood.isPresent());
        Assert.assertTrue(flood.get().isSuccess());
        Assert.assertTrue(flood.get().truncated());
        Assert.assertEquals(flood.get().stdout().length(), 256);

        // 3. Thread-interrupt destroys child and preserves interrupt flag
        Path tmp = Files.createTempDirectory("chaosterm-runner-int-");
        try {
            Path sentinel = tmp.resolve("child-started");
            AtomicReference<Optional<BoundedProcessRunner.ProcessResult>> resultRef =
                    new AtomicReference<>();
            AtomicBoolean interruptedFlag = new AtomicBoolean(false);
            Thread runnerThread =
                    new Thread(
                            () -> {
                                Optional<BoundedProcessRunner.ProcessResult> r =
                                        BoundedProcessRunner.run(
                                                childJavaArgv("wait", sentinel.toString()),
                                                30_000L,
                                                1_024);
                                resultRef.set(r);
                                interruptedFlag.set(Thread.currentThread().isInterrupted());
                            },
                            "bounded-runner-interrupt-test");
            runnerThread.start();
            AtomicReference<Long> childPidRef = new AtomicReference<>();
            TestWaitHelper.awaitConditionOrFail(
                    () -> {
                        if (!Files.isRegularFile(sentinel)) {
                            return false;
                        }
                        try {
                            String raw = Files.readString(sentinel, StandardCharsets.UTF_8).trim();
                            if (raw.isEmpty()) {
                                return false;
                            }
                            childPidRef.set(Long.parseLong(raw));
                            return true;
                        } catch (IOException | NumberFormatException e) {
                            return false;
                        }
                    },
                    10_000L,
                    15L,
                    "Child JVM helper did not create startup sentinel");

            long childPid = childPidRef.get();
            long startNs = System.nanoTime();
            runnerThread.interrupt();
            runnerThread.join(10_000L);
            long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;

            Assert.assertFalse(runnerThread.isAlive(), "Interrupted runner thread must exit promptly");
            Assert.assertTrue(elapsedMs < 10_000L, "Expected fast termination on interrupt, took " + elapsedMs + "ms");
            Assert.assertEquals(resultRef.get(), Optional.empty());
            Assert.assertTrue(interruptedFlag.get(), "Interrupted status must be preserved on return");
            TestWaitHelper.awaitConditionOrFail(
                    () -> ProcessHandle.of(childPid).map(ph -> !ph.isAlive()).orElse(true),
                    5_000L,
                    25L,
                    "Interrupted child JVM PID " + childPid + " must terminate after destroyForcibly()");

            // 4. Timeout path destroys long child and reports timedOut=true
            Path timeoutSentinel = tmp.resolve("child-timeout");
            Optional<BoundedProcessRunner.ProcessResult> timedOut =
                    BoundedProcessRunner.run(
                            childJavaArgv("wait", timeoutSentinel.toString()), 200L, 1_024);
            Assert.assertTrue(timedOut.isPresent());
            Assert.assertTrue(timedOut.get().timedOut());
            Assert.assertFalse(timedOut.get().isSuccess());
            Assert.assertEquals(timedOut.get().exitCode(), -1);
        } finally {
            deleteRecursively(tmp);
        }
    }

    @Test
    public void hookSignalReader_epochBoundariesTransientWriteGraceAndPermissionEdges() throws Exception {
        Path tmp = Files.createTempDirectory("chaosterm-hook-boundary-");
        try {
            HookSignalReader reader = new HookSignalReader(tmp);

            // 1. 10-digit epoch normalization boundaries
            Assert.assertEquals(HookSignalReader.normalizeEpochTimestampToMillis(999_999_999L), 999_999_999L);
            Assert.assertEquals(HookSignalReader.normalizeEpochTimestampToMillis(1_000_000_000L), 1_000_000_000_000L);
            Assert.assertEquals(HookSignalReader.normalizeEpochTimestampToMillis(9_999_999_999L), 9_999_999_999_000L);
            Assert.assertEquals(HookSignalReader.normalizeEpochTimestampToMillis(10_000_000_000L), 10_000_000_000L);

            long secTs = 1_765_000_000L;
            HookSignal fromTimestampMs = HookSignalReader.parseStrictJson(
                    "{\"state\":\"working\",\"timestampMs\":" + secTs + "}");
            Assert.assertEquals(fromTimestampMs.timestampMs(), secTs * 1000L);
            Assert.assertFalse(HookSignalReader.parseStrictJson("{\"state\":\"working\",\"timestampMs\":0}").isPresent());

            // 2. Field validation errors
            Assert.expectThrows(
                    IllegalArgumentException.class,
                    () -> HookSignalReader.parseStrictJson("{\"state\":123,\"timestampMs\":1765000000000}"));
            Assert.expectThrows(
                    IllegalArgumentException.class,
                    () -> HookSignalReader.parseStrictJson("{\"state\":\"working\",\"activeSubagents\":-1,\"timestampMs\":1765000000000}"));
            Assert.expectThrows(
                    IllegalArgumentException.class,
                    () -> HookSignalReader.parseStrictJson("{\"state\":\"working\",\"activeSubagents\":10001,\"timestampMs\":1765000000000}"));
            Assert.expectThrows(
                    IllegalArgumentException.class,
                    () -> HookSignalReader.parseStrictJson("{\"state\":\"working\",\"activeSubagents\":1.5,\"timestampMs\":1765000000000}"));

            // 3. Session ID sanitization edge cases
            Assert.assertEquals(HookSignalReader.sanitizeSessionId(null), "");
            Assert.assertEquals(HookSignalReader.sanitizeSessionId("   "), "");
            Assert.assertEquals(HookSignalReader.sanitizeSessionId("."), "");
            Assert.assertEquals(HookSignalReader.sanitizeSessionId(".."), "");
            Assert.assertEquals(HookSignalReader.sanitizeSessionId("a..b"), "");

            // 4. Empty file and directory collision rejected
            Files.write(tmp.resolve("empty.json"), new byte[0]);
            Assert.assertFalse(reader.readSignal("empty", secTs * 1000L).isPresent());
            Files.createDirectories(tmp.resolve("dir-sess.json"));
            Assert.assertFalse(reader.readSignal("dir-sess", secTs * 1000L).isPresent());

            // 5. Transient malformed write inside grace window (<50ms) MUST NOT poison negative cache
            long nowMs = System.currentTimeMillis();
            Path transientFile = tmp.resolve("transient.json");
            String validSameLen =
                    "{\"state\":\"working\",\"timestampMs\":" + nowMs + "}";
            String badSameLen = "{" + " ".repeat(validSameLen.length() - 1);
            Assert.assertEquals(badSameLen.length(), validSameLen.length());
            FileTime freshMtime = FileTime.fromMillis(nowMs);
            Files.writeString(transientFile, badSameLen, StandardCharsets.UTF_8);
            Files.setLastModifiedTime(transientFile, freshMtime);
            Assert.assertFalse(reader.readSignal("transient", nowMs).isPresent());

            Files.writeString(transientFile, validSameLen, StandardCharsets.UTF_8);
            Files.setLastModifiedTime(transientFile, freshMtime);
            HookSignal recovered = reader.readSignal("transient", nowMs);
            Assert.assertTrue(recovered.isPresent(), "Fresh malformed write must not poison negative cache");
            Assert.assertEquals(recovered.state(), "working");

            // 6. Stale malformed write (>50ms old) IS negatively cached until forgetSession or metadata change
            long staleNow = nowMs - 5_000L;
            Path staleFile = tmp.resolve("stale-bad.json");
            String validStale = "{\"state\":\"working\",\"timestampMs\":" + staleNow + "}";
            String badStale = "{" + " ".repeat(validStale.length() - 1);
            Assert.assertEquals(badStale.length(), validStale.length());
            FileTime staleMtime = FileTime.fromMillis(staleNow);
            Files.writeString(staleFile, badStale, StandardCharsets.UTF_8);
            Files.setLastModifiedTime(staleFile, staleMtime);
            Assert.assertFalse(reader.readSignal("stale-bad", nowMs).isPresent());

            Files.writeString(staleFile, validStale, StandardCharsets.UTF_8);
            Files.setLastModifiedTime(staleFile, staleMtime);
            Assert.assertFalse(
                    reader.readSignal("stale-bad", nowMs).isPresent(),
                    "Stale malformed write with unchanged (fileKey, mtime, size) should remain negatively cached");
            reader.forgetSession("stale-bad");
            Assert.assertTrue(
                    reader.readSignal("stale-bad", nowMs).isPresent(),
                    "forgetSession must clear negative cache entry");

            // 7. Unreadable POSIX 0000 file returns none (skipped if running as root)
            if (supportsPosix()) {
                Path unreadable = tmp.resolve("unreadable.json");
                Files.writeString(unreadable, validSameLen, StandardCharsets.UTF_8);
                Files.setPosixFilePermissions(unreadable, PosixFilePermissions.fromString("---------"));
                try {
                    if (!Files.isReadable(unreadable)) {
                        Assert.assertFalse(reader.readSignal("unreadable", nowMs).isPresent());
                    }
                } finally {
                    Files.setPosixFilePermissions(unreadable, PosixFilePermissions.fromString("rw-------"));
                }
            }
        } finally {
            deleteRecursively(tmp);
        }
    }

    private static void deleteRecursively(Path root) throws IOException {
        if (root == null || !Files.exists(root)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(root)) {
            walk.sorted(Comparator.reverseOrder()).forEach(path -> {
                try {
                    Files.deleteIfExists(path);
                } catch (IOException ignored) {
                }
            });
        }
    }
}

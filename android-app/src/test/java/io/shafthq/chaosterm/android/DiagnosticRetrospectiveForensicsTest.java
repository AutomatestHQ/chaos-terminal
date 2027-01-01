package io.shafthq.chaosterm.android;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public class DiagnosticRetrospectiveForensicsTest {

    @Test
    public void testActionableCrashSurvivesRepeatedForceStopEvictionAndRendersStateSummary() {
        List<DiagnosticRetrospectiveStore.HistoricalExitRecord> exits = new ArrayList<>();
        for (int i = 0; i < 7; i++) {
            exits.add(
                    new DiagnosticRetrospectiveStore.HistoricalExitRecord(
                            1_798_784_373_752L - (i * 10_000L),
                            10, // REASON_USER_REQUESTED ([FORCE STOP])
                            0,
                            100,
                            23_000 + i,
                            48_120L,
                            112_400L,
                            "[FORCE STOP] stop io.shafthq.chaosterm.android due to from pid "
                                    + (15_000 + i),
                            "app=ct;sess=remote;theme=dark;grid=53x33",
                            Collections.emptyList()));
        }
        // Older native crash at slot #11 (would be evicted under old maxNum=5 cap).
        exits.add(
                new DiagnosticRetrospectiveStore.HistoricalExitRecord(
                        1_798_760_000_000L,
                        5, // REASON_CRASH_NATIVE
                        11,
                        100,
                        19_999,
                        64_000L,
                        140_000L,
                        "signal 11 (SIGSEGV), code 1 (SEGV_MAPERR) in RenderThread",
                        DiagnosticRetrospectiveStore.decodeProcessStateSummaryBytes(
                                "app=ct;sess=remote;theme=dark;grid=53x29"
                                        .getBytes(StandardCharsets.UTF_8)),
                        List.of("<binary-proto-tombstone bytes=4096>")));

        StringBuilder sb = new StringBuilder();
        DiagnosticRetrospectiveStore.formatHistoricalExitsSection(exits, exits.size(), sb);
        String rendered = sb.toString();

        Assertions.assertThat(rendered.contains("REASON_CRASH_NATIVE(5)")).isTrue();
        Assertions.assertThat(rendered.contains("pid=19999 pssKb=64000 rssKb=140000")).isTrue();
        Assertions.assertThat(rendered.contains("state=app=ct;sess=remote;theme=dark;grid=53x29"))
                .isTrue();
        Assertions.assertThat(rendered.contains("trace: <binary-proto-tombstone bytes=4096>"))
                .isTrue();
    }

    @Test
    public void testBinaryTombstoneMarkerSyncCrashPersistRecentCrashesHeaderAndCodeCachePurge()
            throws Exception {
        byte[] binaryProto = new byte[160];
        for (int i = 0; i < binaryProto.length; i++) {
            binaryProto[i] = (byte) (i % 7);
        }
        List<String> lines =
                DiagnosticRetrospectiveStore.extractSanitizedTombstoneHeaderLines(
                        new ByteArrayInputStream(binaryProto), 8, 512);
        Assertions.assertThat(lines).containsExactly("<binary-proto-tombstone bytes=160>");

        Path tmpRoot = Files.createTempDirectory("ct-forensics-e3-");
        try {
            Path filesDir = Files.createDirectories(tmpRoot.resolve("files"));
            Path codeCacheDir = Files.createDirectories(tmpRoot.resolve("code_cache"));
            Path sessionCache = filesDir.resolve("session_cache_v3.json");
            Files.writeString(sessionCache, "{\"version\":3}", StandardCharsets.UTF_8);
            Files.writeString(
                    codeCacheDir.resolve("skia_shader_01.bin"), "corrupt", StandardCharsets.UTF_8);
            Path nestedJit = Files.createDirectories(codeCacheDir.resolve("oat"));
            Files.writeString(nestedJit.resolve("jit.prof"), "corrupt", StandardCharsets.UTF_8);

            int purged =
                    DiagnosticRetrospectiveStore.purgeDirectoryContentsOnly(codeCacheDir.toFile());
            Assertions.assertThat(purged).isGreaterThanOrEqualTo(2);
            Assertions.assertThat(Files.isRegularFile(sessionCache))
                    .as("Code cache self-healing must never delete session_cache_v3.json")
                    .isTrue();
            File[] remainingCodeCache = codeCacheDir.toFile().listFiles();
            Assertions.assertThat(remainingCodeCache == null ? 0 : remainingCodeCache.length)
                    .isZero();

            DiagnosticRetrospectiveStore store =
                    new DiagnosticRetrospectiveStore(filesDir.toFile());
            store.recordThrowable(
                    1_798_784_000_000L,
                    "uncaught_crash",
                    "main",
                    new IllegalStateException("ForegroundServiceDidNotStartInTimeException"));
            Assertions.assertThat(store.persistSynchronouslyForCrash(0L)).isTrue();

            DiagnosticRetrospectiveStore reloaded =
                    new DiagnosticRetrospectiveStore(filesDir.toFile());
            String report = reloaded.buildRedactedDiagnosticReport(null, "INTERNET_E2EE", 132L);
            Assertions.assertThat(report.contains("--- Recent Uncaught Crashes (1) ---")).isTrue();
            Assertions.assertThat(
                            report.contains("ForegroundServiceDidNotStartInTimeException"))
                    .isTrue();
        } finally {
            try (var stream = Files.walk(tmpRoot)) {
                stream.sorted((a, b) -> b.compareTo(a))
                        .forEach(
                                p -> {
                                    try {
                                        Files.deleteIfExists(p);
                                    } catch (Exception ignored) {
                                    }
                                });
            }
        }
    }
}

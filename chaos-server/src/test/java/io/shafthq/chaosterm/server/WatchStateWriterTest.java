package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.SessionSummary;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.NoSuchElementException;
import java.util.UUID;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class WatchStateWriterTest {

    @Test
    public void writesAtomicWatchStateJsonBesideSignalsDir() throws Exception {
        Path tmp = Files.createTempDirectory("chaosterm-watch");
        Path signals = tmp.resolve("signals");
        Files.createDirectories(signals);
        WatchStateWriter writer = new WatchStateWriter(signals);
        writer.write("sess-9", false, 99L);
        Path file = tmp.resolve("watch-state.json");
        Assertions.assertThat(Files.isRegularFile(file)).isTrue();
        String json = Files.readString(file, StandardCharsets.UTF_8);
        Assertions.assertThat(json.contains("\"sessionId\":\"sess-9\"")).isTrue();
        Assertions.assertThat(json.contains("\"watched\":false")).isTrue();
        Assertions.assertThat(json.contains("\"updatedAtMs\":99")).isTrue();
    }

    @Test(groups = "posix-pty")
    public void writeSessionWatchStateRequiresLiveSession() throws Exception {
        Path tmp = Files.createTempDirectory("chaosterm-watch-live");
        Path signals = tmp.resolve("signals");
        Files.createDirectories(signals);
        String sock =
                "chaosterm-watch-" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        try (PtySessionManager mgr =
                new PtySessionManager(
                        false, sock, new LinuxProcTreeInspector(), new HookSignalReader(signals))) {
            try {
                mgr.writeSessionWatchState("missing-session", true, 1L);
                Assertions.fail("unknown session must not write watch state");
            } catch (NoSuchElementException expected) {
                Assertions.assertThat(Files.exists(tmp.resolve("watch-state.json"))).isFalse();
            }
            SessionSummary started =
                    mgr.startSession("watch-live", null, 80, 24, "/bin/sh", "PTY", false);
            mgr.writeSessionWatchState(started.sessionId(), true, 42L);
            String json =
                    Files.readString(tmp.resolve("watch-state.json"), StandardCharsets.UTF_8);
            Assertions.assertThat(json.contains("\"watched\":true")).as("%s", json).isTrue();
            Assertions.assertThat(json.contains("\"updatedAtMs\":42")).as("%s", json).isTrue();
        }
    }
}

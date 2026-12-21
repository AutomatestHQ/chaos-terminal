package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.testng.Assert;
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
        Assert.assertTrue(Files.isRegularFile(file));
        String json = Files.readString(file, StandardCharsets.UTF_8);
        Assert.assertTrue(json.contains("\"sessionId\":\"sess-9\""));
        Assert.assertTrue(json.contains("\"watched\":false"));
        Assert.assertTrue(json.contains("\"updatedAtMs\":99"));
    }
}

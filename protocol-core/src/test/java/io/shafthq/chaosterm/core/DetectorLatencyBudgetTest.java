package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.TerminalAgentStateDetector.AgentKind;
import io.shafthq.chaosterm.core.TerminalAgentStateDetector.ProcSnapshot;
import java.nio.charset.StandardCharsets;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * T16a wall-clock gate. Kept out of the class-parallel suite so the 0.5 ms
 * {@code evaluate()} budget is measured without sibling-class CPU contention.
 */
public final class DetectorLatencyBudgetTest {

    @Test
    public void detectorShadowBufferLatencyAndMemoryBudget() {
        AnsiTerminalBuffer shadow = new AnsiTerminalBuffer(100, 32, 64);
        TerminalAgentStateDetector det = new TerminalAgentStateDetector(shadow);
        ProcSnapshot proc = new ProcSnapshot(100L, 200L, "claude", AgentKind.CLAUDE, "claude", 0, "", false, 0L);

        byte[] chunk = ("\u001B[32m✔\u001B[0m Compiling module & verifying UTF-8 العربية ── line payload\r\n")
                .getBytes(StandardCharsets.UTF_8);
        int iterations = (1024 * 1024) / chunk.length + 1;
        long now = 1_000L;
        for (int i = 0; i < iterations; i++) {
            det.onPtyOutput(chunk, 0, chunk.length, now);
            now += 5L;
        }
        Assertions.assertThat(shadow.snapshotLines().size() <= 64).as("%s", "Shadow buffer exceeded 64-line cap: " + shadow.snapshotLines().size()).isTrue();
        Assertions.assertThat(shadow.snapshotViewportPlainLines().size()).isEqualTo(32);

        for (int i = 0; i < 30; i++) {
            det.evaluate(proc, now + i * 10L);
        }
        long t0 = System.nanoTime();
        for (int i = 0; i < 200; i++) {
            det.evaluate(proc, now + 500L + i * 10L);
        }
        double avgMs = (System.nanoTime() - t0) / 1_000_000.0 / 200.0;
        Assertions.assertThat(avgMs < 0.5).as("%s", "evaluate() average latency exceeded 0.5ms budget: " + avgMs + " ms").isTrue();
    }
}

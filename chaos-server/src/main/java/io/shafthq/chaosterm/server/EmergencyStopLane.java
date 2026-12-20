package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.EmergencyStopFrames;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Priority control-lane for {@code CC_EMERGENCY_STOP}. Bumps generation independently of PTY stdout
 * saturation and records ACK latency against the 12 ms budget.
 */
public final class EmergencyStopLane {

    private final AtomicLong generationEpoch = new AtomicLong(0L);

    public long generationEpoch() {
        return generationEpoch.get();
    }

    public EmergencyStopFrames.Ack accept(EmergencyStopFrames.Stop stop, long startedNs, long nowNs) {
        long epoch = EmergencyStopFrames.bumpGeneration(generationEpoch);
        long latencyMs = Math.max(0L, (nowNs - startedNs) / 1_000_000L);
        return new EmergencyStopFrames.Ack(stop.requestId(), stop.nonce(), epoch, latencyMs, "");
    }
}

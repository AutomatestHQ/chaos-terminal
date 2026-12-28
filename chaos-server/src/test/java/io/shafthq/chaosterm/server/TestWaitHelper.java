package io.shafthq.chaosterm.server;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;
import org.assertj.core.api.Assertions;

/**
 * Shared monotonic-deadline polling helper for deterministic {@code chaos-server} TestNG suites.
 * Uses {@link System#nanoTime()} and {@link LockSupport#parkNanos(long)} with interrupt propagation.
 */
final class TestWaitHelper {

    private TestWaitHelper() {
    }

    static boolean awaitCondition(BooleanSupplier condition, long timeoutMs, long pollMs)
            throws InterruptedException {
        long timeoutNs = TimeUnit.MILLISECONDS.toNanos(Math.max(0L, timeoutMs));
        long startNs = System.nanoTime();
        long pollNs = TimeUnit.MILLISECONDS.toNanos(Math.max(1L, pollMs));
        while (true) {
            if (condition.getAsBoolean()) {
                return true;
            }
            long elapsedNs = System.nanoTime() - startNs;
            long remainingNs = timeoutNs - elapsedNs;
            if (remainingNs <= 0L) {
                return condition.getAsBoolean();
            }
            if (Thread.interrupted()) {
                throw new InterruptedException("Interrupted while awaiting test condition");
            }
            LockSupport.parkNanos(Math.min(pollNs, remainingNs));
            if (Thread.interrupted()) {
                throw new InterruptedException("Interrupted while awaiting test condition");
            }
        }
    }

    static void awaitConditionOrFail(
            BooleanSupplier condition, long timeoutMs, long pollMs, String failureMessage)
            throws InterruptedException {
        Assertions.assertThat(awaitCondition(condition, timeoutMs, pollMs)).as("%s", failureMessage).isTrue();
    }

    static void holdWhile(
            BooleanSupplier invariant,
            long durationMs,
            long pollMs,
            Supplier<String> failureMessage)
            throws InterruptedException {
        long durationNs = TimeUnit.MILLISECONDS.toNanos(Math.max(0L, durationMs));
        long startNs = System.nanoTime();
        long pollNs = TimeUnit.MILLISECONDS.toNanos(Math.max(1L, pollMs));
        while (true) {
            if (!invariant.getAsBoolean()) {
                Assertions.fail(failureMessage.get());
            }
            long elapsedNs = System.nanoTime() - startNs;
            long remainingNs = durationNs - elapsedNs;
            if (remainingNs <= 0L) {
                return;
            }
            if (Thread.interrupted()) {
                throw new InterruptedException("Interrupted while holding test invariant");
            }
            LockSupport.parkNanos(Math.min(pollNs, remainingNs));
            if (Thread.interrupted()) {
                throw new InterruptedException("Interrupted while holding test invariant");
            }
        }
    }
}

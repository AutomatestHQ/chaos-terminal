package io.shafthq.chaosterm.server;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;
import org.testng.Assert;

/**
 * Shared monotonic-deadline polling helper for deterministic {@code chaos-server} TestNG suites.
 * Uses {@link System#nanoTime()} and {@link LockSupport#parkNanos(long)} with interrupt propagation.
 */
final class TestWaitHelper {

    private TestWaitHelper() {
    }

    static boolean awaitCondition(BooleanSupplier condition, long timeoutMs, long pollMs)
            throws InterruptedException {
        long deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.max(0L, timeoutMs));
        long pollNs = TimeUnit.MILLISECONDS.toNanos(Math.max(1L, pollMs));
        while (true) {
            if (condition.getAsBoolean()) {
                return true;
            }
            long remainingNs = deadlineNs - System.nanoTime();
            if (remainingNs <= 0L) {
                return condition.getAsBoolean();
            }
            if (Thread.currentThread().isInterrupted()) {
                throw new InterruptedException("Interrupted while awaiting test condition");
            }
            LockSupport.parkNanos(Math.min(pollNs, remainingNs));
            if (Thread.currentThread().isInterrupted()) {
                throw new InterruptedException("Interrupted while awaiting test condition");
            }
        }
    }

    static void awaitConditionOrFail(
            BooleanSupplier condition, long timeoutMs, long pollMs, String failureMessage)
            throws InterruptedException {
        Assert.assertTrue(awaitCondition(condition, timeoutMs, pollMs), failureMessage);
    }

    static void holdWhile(
            BooleanSupplier invariant,
            long durationMs,
            long pollMs,
            Supplier<String> failureMessage)
            throws InterruptedException {
        long deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.max(0L, durationMs));
        long pollNs = TimeUnit.MILLISECONDS.toNanos(Math.max(1L, pollMs));
        while (true) {
            if (!invariant.getAsBoolean()) {
                Assert.fail(failureMessage.get());
            }
            long remainingNs = deadlineNs - System.nanoTime();
            if (remainingNs <= 0L) {
                return;
            }
            if (Thread.currentThread().isInterrupted()) {
                throw new InterruptedException("Interrupted while holding test invariant");
            }
            LockSupport.parkNanos(Math.min(pollNs, remainingNs));
            if (Thread.currentThread().isInterrupted()) {
                throw new InterruptedException("Interrupted while holding test invariant");
            }
        }
    }
}

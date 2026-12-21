package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.function.LongSupplier;

/**
 * Bounded, ordered queue of OSC 52 clipboard writes. Identical payloads (SHA-256 of the UTF-8 text)
 * arriving within {@link #DEDUPE_WINDOW_NANOS} of the last accepted write are dropped, so a TUI that
 * re-emits the same copy on every redraw does not spam the host clipboard. Not thread-safe on its own;
 * callers hold the owning buffer's monitor.
 */
public final class Osc52ClipboardArbiter {

    public static final long DEDUPE_WINDOW_NANOS = 500_000_000L;
    public static final int MAX_PENDING_WRITES = 16;

    /** One accepted clipboard write; {@code sequence} is strictly increasing per arbiter. */
    public record ClipboardWrite(String selection, String text, long sequence) {}

    private final LongSupplier nanoClock;
    private final ArrayDeque<ClipboardWrite> pending = new ArrayDeque<>(MAX_PENDING_WRITES);
    private byte[] lastDigest = null;
    private long lastAcceptedNanos = 0L;
    private long sequenceCounter = 0L;

    public Osc52ClipboardArbiter(LongSupplier nanoClock) {
        if (nanoClock == null) {
            throw new IllegalArgumentException("nanoClock must not be null");
        }
        this.nanoClock = nanoClock;
    }

    /** Returns {@code true} when the write was enqueued, {@code false} when deduplicated. */
    public boolean offer(String selection, String text) {
        if (text == null) {
            return false;
        }
        byte[] digest = sha256(text);
        long now = nanoClock.getAsLong();
        if (lastDigest != null
                && (now - lastAcceptedNanos) < DEDUPE_WINDOW_NANOS
                && MessageDigest.isEqual(lastDigest, digest)) {
            return false;
        }
        lastDigest = digest;
        lastAcceptedNanos = now;
        while (pending.size() >= MAX_PENDING_WRITES) {
            pending.pollFirst();
        }
        pending.addLast(new ClipboardWrite(selection == null ? "c" : selection, text, ++sequenceCounter));
        return true;
    }

    public List<ClipboardWrite> drain() {
        if (pending.isEmpty()) {
            return Collections.emptyList();
        }
        List<ClipboardWrite> out = new ArrayList<>(pending);
        pending.clear();
        return Collections.unmodifiableList(out);
    }

    public int pendingCount() {
        return pending.size();
    }

    /** Drops queued writes and the dedupe memory; the sequence stays monotonic. */
    public void reset() {
        pending.clear();
        lastDigest = null;
        lastAcceptedNanos = 0L;
    }

    private static byte[] sha256(String text) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}

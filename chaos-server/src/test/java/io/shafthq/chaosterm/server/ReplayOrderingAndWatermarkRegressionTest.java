package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.SessionSummary;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.LockSupport;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public class ReplayOrderingAndWatermarkRegressionTest {

    private static Path resolveServerSource(String relativePath) {
        Path moduleLocal = Path.of("src/main/java").resolve(relativePath);
        if (Files.isRegularFile(moduleLocal)) {
            return moduleLocal;
        }
        return Path.of("chaos-server/src/main/java").resolve(relativePath);
    }

    @Test
    public void missingSessionDoesNotInvokeAtomicCompletionCallbacks() {
        try (PtySessionManager mgr = new PtySessionManager()) {
            AtomicBoolean invoked = new AtomicBoolean(false);
            PtySessionManager.SessionOutputListener noop = (sid, bytes, isReplay) -> {};

            Assertions.assertThat(
                            mgr.replayScrollbackOnlyOutcome(
                                            "nonexistent-session-id",
                                            null,
                                            65536,
                                            noop,
                                            completed -> invoked.set(true))
                                    .subscribed())
                    .isFalse();
            Assertions.assertThat(
                            mgr.subscribeWithTailReplayOutcome(
                                            "nonexistent-session-id",
                                            65536,
                                            noop,
                                            completed -> invoked.set(true))
                                    .subscribed())
                    .isFalse();
            Assertions.assertThat(
                            mgr.subscribeIfAbsentWithTailReplayOutcome(
                                            "nonexistent-session-id",
                                            65536,
                                            noop,
                                            completed -> invoked.set(true))
                                    .subscribed())
                    .isFalse();
            Assertions.assertThat(
                            mgr.subscribeFromResumeWatermark(
                                            "nonexistent-session-id",
                                            0L,
                                            65536,
                                            noop,
                                            completed -> invoked.set(true))
                                    .subscribed())
                    .isFalse();
            Assertions.assertThat(invoked.get()).isFalse();
        }
    }

    @Test
    public void enqueueAuthSnapshotDoesNotEmitPrematureReplayCompleteBeforeReplacement()
            throws Exception {
        String wsSrc =
                Files.readString(
                        resolveServerSource("io/shafthq/chaosterm/server/MtlsWebSocketServer.java"));
        Assertions.assertThat(wsSrc).doesNotContain("if (inFlightReplaySessions.contains(sid))");
        Assertions.assertThat(wsSrc)
                .contains(
                        "completed -> enqueueReplayCompleteMarker(sid, completed.truncated(), completed.endOffset())");
    }

    @Test
    public void atomicReplayCompleteUnderOutputLockPrecedesConcurrentLiveOutput() throws Exception {
        try (PtySessionManager mgr = new PtySessionManager()) {
            SessionSummary session =
                    mgr.startSession(
                            "replay-lock-order",
                            "/tmp",
                            80,
                            24,
                            "/bin/sh",
                            "PTY",
                            false);
            String sid = session.sessionId();
            try {
                mgr.sendInput(
                        sid,
                        "printf 'SEED_LINE_001\\nSEED_LINE_002\\n'\n"
                                .getBytes(StandardCharsets.UTF_8));
                long seedDeadline = System.currentTimeMillis() + 5000L;
                while (System.currentTimeMillis() < seedDeadline
                        && mgr.currentOutputWatermark(sid) < 25L) {
                    LockSupport.parkNanos(15_000_000L);
                }
                Assertions.assertThat(mgr.currentOutputWatermark(sid)).isGreaterThanOrEqualTo(25L);

                // Phase 1: subscribeWithTailReplayOutcome with deterministic concurrent live writer.
                // Feeder waits until onCompleteUnderLock holds outputLock, then emits live PTY bytes
                // immediately while the callback parks briefly. outputLock MUST serialize live chunks
                // strictly after COMPLETE.
                List<String> events = Collections.synchronizedList(new ArrayList<>());
                AtomicLong completeEndOffset = new AtomicLong(-1L);
                CountDownLatch callbackEntered = new CountDownLatch(1);
                CountDownLatch sawLiveAfterComplete = new CountDownLatch(1);

                Thread phase1Feeder =
                        new Thread(
                                () -> {
                                    try {
                                        if (callbackEntered.await(5, TimeUnit.SECONDS)) {
                                            mgr.sendInput(
                                                    sid,
                                                    "printf 'PHASE1_LIVE_01\\nPHASE1_LIVE_02\\n'\n"
                                                            .getBytes(StandardCharsets.UTF_8));
                                        }
                                    } catch (Exception ignored) {
                                    }
                                },
                                "replay-order-phase1-feeder");
                phase1Feeder.setDaemon(true);
                phase1Feeder.start();

                PtySessionManager.SessionOutputListener listener =
                        new PtySessionManager.SessionOutputListener() {
                            @Override
                            public void onOutput(String s, byte[] chunk, boolean isReplay) {
                                onOutputWatermarked(s, chunk, isReplay, false, -1L, -1L);
                            }

                            @Override
                            public void onOutputWatermarked(
                                    String s,
                                    byte[] chunk,
                                    boolean isReplay,
                                    boolean partialReplay,
                                    long startOffset,
                                    long endOffset) {
                                if (isReplay) {
                                    events.add("REPLAY:" + startOffset + ":" + endOffset);
                                } else {
                                    events.add("LIVE:" + startOffset + ":" + endOffset);
                                    if (completeEndOffset.get() >= 0L) {
                                        sawLiveAfterComplete.countDown();
                                    }
                                }
                            }
                        };

                PtySessionManager.SubscribeReplayOutcome outcome =
                        mgr.subscribeWithTailReplayOutcome(
                                sid,
                                65536,
                                listener,
                                completed -> {
                                    callbackEntered.countDown();
                                    LockSupport.parkNanos(30_000_000L);
                                    completeEndOffset.set(completed.endOffset());
                                    events.add("COMPLETE:" + completed.endOffset());
                                });

                Assertions.assertThat(outcome.subscribed()).isTrue();
                Assertions.assertThat(completeEndOffset.get()).isEqualTo(outcome.endOffset());
                Assertions.assertThat(sawLiveAfterComplete.await(5, TimeUnit.SECONDS)).isTrue();
                phase1Feeder.join(2000L);

                // Phase 2: replayScrollbackOnlyOutcome with watermark + deterministic live writer
                // competing during onCompleteUnderLock.
                long replayStartMark = Math.max(0L, completeEndOffset.get() - 10L);
                List<String> attachEvents = Collections.synchronizedList(new ArrayList<>());
                AtomicLong attachCompleteOffset = new AtomicLong(-1L);
                CountDownLatch attachCallbackEntered = new CountDownLatch(1);
                CountDownLatch sawAttachLiveAfterComplete = new CountDownLatch(1);

                Thread phase2Feeder =
                        new Thread(
                                () -> {
                                    try {
                                        if (attachCallbackEntered.await(5, TimeUnit.SECONDS)) {
                                            mgr.sendInput(
                                                    sid,
                                                    "printf 'PHASE2_LIVE_01\\nPHASE2_LIVE_02\\n'\n"
                                                            .getBytes(StandardCharsets.UTF_8));
                                        }
                                    } catch (Exception ignored) {
                                    }
                                },
                                "replay-order-phase2-feeder");
                phase2Feeder.setDaemon(true);
                phase2Feeder.start();

                PtySessionManager.SessionOutputListener attachListener =
                        new PtySessionManager.SessionOutputListener() {
                            @Override
                            public void onOutput(String s, byte[] chunk, boolean isReplay) {
                                onOutputWatermarked(s, chunk, isReplay, false, -1L, -1L);
                            }

                            @Override
                            public void onOutputWatermarked(
                                    String s,
                                    byte[] chunk,
                                    boolean isReplay,
                                    boolean partialReplay,
                                    long startOffset,
                                    long endOffset) {
                                attachEvents.add(
                                        (isReplay ? "REPLAY:" : "DELTA_OR_LIVE:")
                                                + startOffset
                                                + ":"
                                                + endOffset);
                                if (!isReplay
                                        && attachCompleteOffset.get() >= 0L
                                        && startOffset >= attachCompleteOffset.get()) {
                                    sawAttachLiveAfterComplete.countDown();
                                }
                            }
                        };

                PtySessionManager.SubscribeReplayOutcome attachOutcome =
                        mgr.replayScrollbackOnlyOutcome(
                                sid,
                                replayStartMark,
                                65536,
                                attachListener,
                                completed -> {
                                    attachCallbackEntered.countDown();
                                    LockSupport.parkNanos(30_000_000L);
                                    attachCompleteOffset.set(completed.endOffset());
                                    attachEvents.add("COMPLETE:" + completed.endOffset());
                                });

                Assertions.assertThat(attachOutcome.subscribed()).isTrue();
                Assertions.assertThat(attachCompleteOffset.get())
                        .isEqualTo(attachOutcome.endOffset());
                Assertions.assertThat(sawAttachLiveAfterComplete.await(5, TimeUnit.SECONDS))
                        .isTrue();
                phase2Feeder.join(2000L);

                // Verify ordering invariant on subscribeWithTailReplayOutcome:
                // Every event before COMPLETE must be REPLAY (never LIVE), and every LIVE event
                // must appear strictly after COMPLETE with startOffset >= completeEndOffset.
                List<String> snapshot;
                synchronized (events) {
                    snapshot = new ArrayList<>(events);
                }
                int completeIdx = -1;
                for (int i = 0; i < snapshot.size(); i++) {
                    if (snapshot.get(i).startsWith("COMPLETE:")) {
                        completeIdx = i;
                        break;
                    }
                }
                Assertions.assertThat(completeIdx).isGreaterThanOrEqualTo(0);
                for (int i = 0; i < completeIdx; i++) {
                    Assertions.assertThat(snapshot.get(i))
                            .as("Live chunk raced ahead of SESSION_REPLAY_COMPLETE: " + snapshot)
                            .startsWith("REPLAY:");
                }
                for (int i = completeIdx + 1; i < snapshot.size(); i++) {
                    String ev = snapshot.get(i);
                    Assertions.assertThat(ev).startsWith("LIVE:");
                    String[] parts = ev.split(":");
                    long startOff = Long.parseLong(parts[1]);
                    Assertions.assertThat(startOff).isGreaterThanOrEqualTo(completeEndOffset.get());
                }

                // Verify ordering invariant on replayScrollbackOnlyOutcome with watermark:
                // No chunk with startOffset >= attachCompleteOffset may precede COMPLETE.
                List<String> attachSnap;
                synchronized (attachEvents) {
                    attachSnap = new ArrayList<>(attachEvents);
                }
                int attachCompleteIdx = -1;
                for (int i = 0; i < attachSnap.size(); i++) {
                    if (attachSnap.get(i).startsWith("COMPLETE:")) {
                        attachCompleteIdx = i;
                        break;
                    }
                }
                Assertions.assertThat(attachCompleteIdx).isGreaterThanOrEqualTo(0);
                for (int i = 0; i < attachCompleteIdx; i++) {
                    String[] parts = attachSnap.get(i).split(":");
                    long endOff = Long.parseLong(parts[2]);
                    if (endOff >= 0L) {
                        Assertions.assertThat(endOff)
                                .as("Live chunk raced ahead of attach COMPLETE: " + attachSnap)
                                .isLessThanOrEqualTo(attachCompleteOffset.get());
                    }
                }
            } finally {
                mgr.stopSession(sid, true);
            }
        }
    }
}

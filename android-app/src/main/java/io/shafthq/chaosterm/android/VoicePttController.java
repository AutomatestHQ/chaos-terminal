package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.VoicePttFrames;
import java.util.ArrayList;
import java.util.List;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;

/**
 * Push-to-talk state machine. Emits zero audio frames while released, enforces a 15s VAD silence
 * cutoff, and completes barge-in abort within 150 ms using an injected clock (no {@code Thread.sleep}).
 */
public final class VoicePttController {

    public static final long VAD_SILENCE_CUTOFF_MS = 15_000L;
    public static final long BARGE_IN_BUDGET_MS = 150L;
    public static final int MAX_EMITTED_FRAMES = 64;

    public enum State {
        IDLE,
        STREAMING,
        CUTOFF
    }

    private final BooleanSupplier permissionGranted;
    private final LongSupplier clockMs;
    private State state = State.IDLE;
    private long streamStartedAtMs;
    private long lastVoiceAtMs;
    private String activeSessionId = "";
    private String stagedSessionId = "";
    private String stagedTranscript = "";
    private long emittedTotalCount;
    private int emittedAudioChunks;
    private final List<String> emitted = new ArrayList<>();

    public VoicePttController(BooleanSupplier permissionGranted, LongSupplier clockMs) {
        this.permissionGranted = permissionGranted;
        this.clockMs = clockMs;
    }

    public State state() {
        return state;
    }

    public List<String> emittedFrames() {
        return new ArrayList<>(emitted);
    }

    public long emittedCount() {
        return emittedTotalCount;
    }

    public String lastEmittedFrame() {
        return emitted.isEmpty() ? null : emitted.get(emitted.size() - 1);
    }

    private void recordEmitted(String frameJson, boolean isAudioChunk) {
        emittedTotalCount++;
        if (isAudioChunk) {
            emittedAudioChunks++;
        }
        if (emitted.size() >= MAX_EMITTED_FRAMES) {
            emitted.remove(0);
        }
        emitted.add(frameJson);
    }

    public boolean press(String sessionId) {
        if (permissionGranted == null || !permissionGranted.getAsBoolean()) {
            state = State.IDLE;
            return false;
        }
        long now = clockMs.getAsLong();
        state = State.STREAMING;
        streamStartedAtMs = now;
        lastVoiceAtMs = now;
        activeSessionId = sessionId == null ? "" : sessionId.trim();
        recordEmitted(
                VoicePttFrames.encode(
                        new VoicePttFrames.Frame(
                                VoicePttFrames.TYPE_START, sessionId, emittedTotalCount + 1L, new byte[0], null)),
                false);
        return true;
    }

    public void onVoiceActivity() {
        if (state == State.STREAMING) {
            lastVoiceAtMs = clockMs.getAsLong();
        }
    }

    public boolean offerOpus(String sessionId, byte[] opus) {
        tick();
        if (state != State.STREAMING) {
            return false;
        }
        recordEmitted(
                VoicePttFrames.encode(
                        new VoicePttFrames.Frame(
                                VoicePttFrames.TYPE_CHUNK, sessionId, emittedTotalCount + 1L, opus, null)),
                true);
        return true;
    }

    public void release(String sessionId) {
        if (state == State.STREAMING) {
            recordEmitted(
                    VoicePttFrames.encode(
                            new VoicePttFrames.Frame(
                                    VoicePttFrames.TYPE_END, sessionId, emittedTotalCount + 1L, new byte[0], null)),
                    false);
        }
        state = State.IDLE;
    }

    /**
     * Fail-close audio capture abort on {@code ACTION_CANCEL}: emits {@code VOICE_BARGE_IN_ABORT}
     * (never {@code VOICE_PTT_END}) and clears any staged preview transcript.
     */
    public void cancel(String sessionId) {
        clearStagedTranscript();
        if (state == State.STREAMING) {
            bargeIn(sessionId);
        } else {
            state = State.IDLE;
        }
    }

    /**
     * Fail-close audio capture abort on {@code Activity.onPause()}: emits
     * {@code VOICE_BARGE_IN_ABORT} and clears any staged preview transcript.
     */
    public void onPause(String sessionId) {
        cancel(sessionId);
    }

    /**
     * Stages a recognized transcript bound to {@code sessionId} for mobile composer preview with
     * zero raw CR/LF bytes so speech never auto-executes a PTY command on button release.
     */
    public String stageTranscriptPreview(String sessionId, String rawTranscript) {
        String clean = VoicePttFrames.sanitizeStagedTranscript(rawTranscript);
        if (clean.isEmpty()) {
            clearStagedTranscript();
            return "";
        }
        stagedSessionId = sessionId == null ? "" : sessionId.trim();
        stagedTranscript = clean;
        return stagedTranscript;
    }

    public String stageTranscriptPreview(String rawTranscript) {
        return stageTranscriptPreview(activeSessionId, rawTranscript);
    }

    public String stagedTranscript() {
        return stagedTranscript;
    }

    public String stagedSessionId() {
        return stagedSessionId;
    }

    /**
     * Consumes the staged transcript only if {@code expectedSessionId} matches the bound session
     * (failing closed and discarding on mismatch to prevent cross-session command injection).
     */
    public String consumeStagedTranscript(String expectedSessionId, boolean sendWithNewline) {
        String current = stagedTranscript;
        String bound = stagedSessionId;
        clearStagedTranscript();
        if (current.isEmpty()) {
            return "";
        }
        String normalizedExpected = expectedSessionId == null ? "" : expectedSessionId.trim();
        if (!bound.isEmpty() && !bound.equals(normalizedExpected)) {
            return "";
        }
        return sendWithNewline ? (current + "\n") : current;
    }

    public String consumeStagedTranscript(boolean sendWithNewline) {
        return consumeStagedTranscript(stagedSessionId, sendWithNewline);
    }

    public void clearStagedTranscript() {
        stagedTranscript = "";
        stagedSessionId = "";
    }

    public boolean bargeIn(String sessionId) {
        long started = clockMs.getAsLong();
        if (state != State.STREAMING) {
            return false;
        }
        recordEmitted(
                VoicePttFrames.encode(
                        new VoicePttFrames.Frame(
                                VoicePttFrames.TYPE_BARGE_IN, sessionId, emittedTotalCount + 1L, new byte[0], null)),
                false);
        state = State.IDLE;
        return (clockMs.getAsLong() - started) <= BARGE_IN_BUDGET_MS;
    }

    public void tick() {
        if (state != State.STREAMING) {
            return;
        }
        long now = clockMs.getAsLong();
        if ((now - lastVoiceAtMs) >= VAD_SILENCE_CUTOFF_MS || (now - streamStartedAtMs) >= VAD_SILENCE_CUTOFF_MS) {
            state = State.CUTOFF;
        }
    }

    public int audioChunkCount() {
        return emittedAudioChunks;
    }
}

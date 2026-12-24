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
    private String stagedTranscript = "";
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

    public boolean press(String sessionId) {
        if (permissionGranted == null || !permissionGranted.getAsBoolean()) {
            state = State.IDLE;
            return false;
        }
        long now = clockMs.getAsLong();
        state = State.STREAMING;
        streamStartedAtMs = now;
        lastVoiceAtMs = now;
        emitted.add(VoicePttFrames.encode(
                new VoicePttFrames.Frame(VoicePttFrames.TYPE_START, sessionId, emitted.size() + 1L, new byte[0], null)));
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
        emitted.add(VoicePttFrames.encode(
                new VoicePttFrames.Frame(
                        VoicePttFrames.TYPE_CHUNK, sessionId, emitted.size() + 1L, opus, null)));
        return true;
    }

    public void release(String sessionId) {
        if (state == State.STREAMING) {
            emitted.add(VoicePttFrames.encode(
                    new VoicePttFrames.Frame(
                            VoicePttFrames.TYPE_END, sessionId, emitted.size() + 1L, new byte[0], null)));
        }
        state = State.IDLE;
    }

    /** Fail-close audio capture release on {@code ACTION_CANCEL}. */
    public void cancel(String sessionId) {
        release(sessionId);
    }

    /** Fail-close audio capture release on {@code Activity.onPause()}. */
    public void onPause(String sessionId) {
        release(sessionId);
    }

    /**
     * Stages a recognized transcript for mobile composer preview with zero raw CR/LF bytes so
     * speech never auto-executes a PTY command on button release.
     */
    public String stageTranscriptPreview(String rawTranscript) {
        stagedTranscript = VoicePttFrames.sanitizeStagedTranscript(rawTranscript);
        return stagedTranscript;
    }

    public String stagedTranscript() {
        return stagedTranscript;
    }

    /**
     * Consumes the staged transcript upon explicit {@code [Insert]} ({@code sendWithNewline=false})
     * or {@code [Send]} ({@code sendWithNewline=true}) confirmation.
     */
    public String consumeStagedTranscript(boolean sendWithNewline) {
        String current = stagedTranscript;
        stagedTranscript = "";
        if (current.isEmpty()) {
            return "";
        }
        return sendWithNewline ? (current + "\n") : current;
    }

    public void clearStagedTranscript() {
        stagedTranscript = "";
    }

    public boolean bargeIn(String sessionId) {
        long started = clockMs.getAsLong();
        if (state != State.STREAMING) {
            return false;
        }
        emitted.add(VoicePttFrames.encode(
                new VoicePttFrames.Frame(
                        VoicePttFrames.TYPE_BARGE_IN, sessionId, emitted.size() + 1L, new byte[0], null)));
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
        int n = 0;
        for (int i = 0; i < emitted.size(); i++) {
            if (VoicePttFrames.decode(emitted.get(i)).type().equals(VoicePttFrames.TYPE_CHUNK)) {
                n++;
            }
        }
        return n;
    }
}

package io.shafthq.chaosterm.core;

import java.util.concurrent.atomic.AtomicLong;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class VoicePttAndEmergencyStopTest {

    @Test
    public void voiceFramesRoundTripAndIdleEmitsZeroAudio() {
        VoicePttFrames.Frame start =
                new VoicePttFrames.Frame(VoicePttFrames.TYPE_START, "sid-1", 1L, new byte[0], null);
        Assertions.assertThat(VoicePttFrames.decode(VoicePttFrames.encode(start)).type()).isEqualTo(VoicePttFrames.TYPE_START);
        VoicePttFrames.Frame chunk =
                new VoicePttFrames.Frame(VoicePttFrames.TYPE_CHUNK, "sid-1", 2L, new byte[] {1, 2, 3, 4}, null);
        Assertions.assertThat(VoicePttFrames.decode(VoicePttFrames.encode(chunk)).opus().length).isEqualTo(4);
        Assertions.assertThat(VoicePttFrames.idleAudioFramesEmitted(false, 9)).isEqualTo(0);
        Assertions.assertThat(VoicePttFrames.idleAudioFramesEmitted(true, 2)).isEqualTo(2);
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> VoicePttFrames.encode(
                        new VoicePttFrames.Frame(VoicePttFrames.TYPE_CHUNK, "sid-1", 3L, new byte[0], null)));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> VoicePttFrames.encode(
                        new VoicePttFrames.Frame(
                                VoicePttFrames.TYPE_CHUNK,
                                "sid-1",
                                3L,
                                new byte[VoicePttFrames.MAX_OPUS_CHUNK_BYTES + 1],
                                null)));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> VoicePttFrames.decode("{\"type\":\"NOPE\"}"));
        String status = VoicePttFrames.encode(
                new VoicePttFrames.Frame(
                        VoicePttFrames.TYPE_STATUS,
                        "sid-1",
                        4L,
                        new byte[0],
                        "Authorization: Bearer tok_live_123"));
        Assertions.assertThat(status.contains("tok_live_123")).isFalse();

        String staged = VoicePttFrames.sanitizeStagedTranscript("git status\r\nrm -rf /\nAuthorization: Bearer tok_secret_9");
        Assertions.assertThat(staged.contains("\n")).isFalse();
        Assertions.assertThat(staged.contains("\r")).isFalse();
        Assertions.assertThat(staged.contains("tok_secret_9")).isFalse();
        String previewJson = VoicePttFrames.encode(
                new VoicePttFrames.Frame(
                        VoicePttFrames.TYPE_TRANSCRIPT_PREVIEW,
                        "sid-1",
                        5L,
                        new byte[0],
                        "echo hello\nwhoami"));
        VoicePttFrames.Frame decodedPreview = VoicePttFrames.decode(previewJson);
        Assertions.assertThat(decodedPreview.type()).isEqualTo(VoicePttFrames.TYPE_TRANSCRIPT_PREVIEW);
        Assertions.assertThat(decodedPreview.statusText()).isEqualTo("echo hello whoami");
        Assertions.assertThat(decodedPreview.statusText().contains("\n")).isFalse();

        // P1-4: Strip controls/ANSI/C1/Bidi BEFORE redaction so split/control-injected secrets are caught
        Assertions.assertThat(VoicePttFrames.sanitizeStagedTranscript("Bearer\ntok_secret_9").contains("tok_secret_9")).isFalse();
        Assertions.assertThat(VoicePttFrames.sanitizeStagedTranscript("password=\nsupersecret").contains("supersecret")).isFalse();
        Assertions.assertThat(VoicePttFrames.sanitizeStagedTranscript("pa\u0007ssword=supersecret").contains("supersecret")).isFalse();
        Assertions.assertThat(VoicePttFrames.sanitizeStagedTranscript("hello \u001B[31mred\u001B[0m \u009B31mcsi\u0020\u202Ebidi\u2066\u0085next\u2028line\u2029end")).isEqualTo("hello red csi bidi next line end");
        // #441: VT500 CAN/SUB abort, ESC/C1 re-entry, DCS/APC, and Cf/Unicode Tag invisible stripping
        Assertions.assertThat(VoicePttFrames.sanitizeStagedTranscript("\u001B]0;t\u0018PAYLOAD")).isEqualTo("PAYLOAD");
        Assertions.assertThat(VoicePttFrames.sanitizeStagedTranscript("\u001B]0;t\u001APAYLOAD")).isEqualTo("PAYLOAD");
        Assertions.assertThat(VoicePttFrames.sanitizeStagedTranscript("\u001BPdcs\u0018PAYLOAD")).isEqualTo("PAYLOAD");
        Assertions.assertThat(VoicePttFrames.sanitizeStagedTranscript("\u001B_apc\u001APAYLOAD")).isEqualTo("PAYLOAD");
        Assertions.assertThat(VoicePttFrames.sanitizeStagedTranscript("\u001B]0;t\u001B[31mPAYLOAD")).isEqualTo("PAYLOAD");
        Assertions.assertThat(VoicePttFrames.sanitizeStagedTranscript("\u001BPdcs\u009B31mPAYLOAD")).isEqualTo("PAYLOAD");
        Assertions.assertThat(VoicePttFrames.sanitizeStagedTranscript("\u001BPdcs\u0007stilldcs\u001B\\PAYLOAD")).isEqualTo("PAYLOAD");
        Assertions.assertThat(VoicePttFrames.sanitizeStagedTranscript("\u0090c1dcs\u009C\u009Fc1apc\u0018PAYLOAD")).isEqualTo("PAYLOAD");
        Assertions.assertThat(VoicePttFrames.sanitizeStagedTranscript("A\u200EB\u200FC\uDB40\uDC20D\u200BE\u200DF")).isEqualTo("ABCDEF");
        Assertions.assertThat(VoicePttFrames.sanitizeStagedTranscript("hello \uDB40\uDC20")).isEqualTo("hello");
        // UTF-16 surrogate boundary safety at MAX_TRANSCRIPT_CHARS
        StringBuilder surrogateOverflow = new StringBuilder(VoicePttFrames.MAX_TRANSCRIPT_CHARS + 4);
        for (int i = 0; i < VoicePttFrames.MAX_TRANSCRIPT_CHARS - 1; i++) {
            surrogateOverflow.append('a');
        }
        surrogateOverflow.append("\uD83D\uDE80"); // 2-char surrogate pair straddling cap
        String clamped = VoicePttFrames.sanitizeStagedTranscript(surrogateOverflow.toString());
        Assertions.assertThat(clamped.length() <= VoicePttFrames.MAX_TRANSCRIPT_CHARS).isTrue();
        Assertions.assertThat(Character.isHighSurrogate(clamped.charAt(clamped.length() - 1))).isFalse();
    }

    @Test
    public void emergencyStopBumpsEpochAndAckRoundTrips() {
        AtomicLong epoch = new AtomicLong(7L);
        long next = EmergencyStopFrames.bumpGeneration(epoch);
        Assertions.assertThat(next).isEqualTo(8L);
        EmergencyStopFrames.Stop stop = new EmergencyStopFrames.Stop("req-1", "nonce-stop-1", next);
        EmergencyStopFrames.Stop decoded = EmergencyStopFrames.decodeStop(EmergencyStopFrames.encodeStop(stop));
        Assertions.assertThat(decoded.generationEpoch()).isEqualTo(8L);
        EmergencyStopFrames.Ack ack = new EmergencyStopFrames.Ack("req-1", "nonce-stop-1", next, 4L, "abcd");
        Assertions.assertThat(EmergencyStopFrames.decodeAck(EmergencyStopFrames.encodeAck(ack)).latencyMs()).isEqualTo(4L);
        Assertions.assertThat(EmergencyStopFrames.isPriorityControlType(EmergencyStopFrames.TYPE_STOP)).isTrue();
        Assertions.assertThat(EmergencyStopFrames.MAX_ACK_LATENCY_MS <= 12L).isTrue();
    }
}

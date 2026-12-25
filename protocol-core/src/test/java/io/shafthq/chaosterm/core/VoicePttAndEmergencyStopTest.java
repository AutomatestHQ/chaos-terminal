package io.shafthq.chaosterm.core;

import java.util.concurrent.atomic.AtomicLong;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class VoicePttAndEmergencyStopTest {

    @Test
    public void voiceFramesRoundTripAndIdleEmitsZeroAudio() {
        VoicePttFrames.Frame start =
                new VoicePttFrames.Frame(VoicePttFrames.TYPE_START, "sid-1", 1L, new byte[0], null);
        Assert.assertEquals(VoicePttFrames.decode(VoicePttFrames.encode(start)).type(), VoicePttFrames.TYPE_START);
        VoicePttFrames.Frame chunk =
                new VoicePttFrames.Frame(VoicePttFrames.TYPE_CHUNK, "sid-1", 2L, new byte[] {1, 2, 3, 4}, null);
        Assert.assertEquals(VoicePttFrames.decode(VoicePttFrames.encode(chunk)).opus().length, 4);
        Assert.assertEquals(VoicePttFrames.idleAudioFramesEmitted(false, 9), 0);
        Assert.assertEquals(VoicePttFrames.idleAudioFramesEmitted(true, 2), 2);
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> VoicePttFrames.encode(
                        new VoicePttFrames.Frame(VoicePttFrames.TYPE_CHUNK, "sid-1", 3L, new byte[0], null)));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> VoicePttFrames.encode(
                        new VoicePttFrames.Frame(
                                VoicePttFrames.TYPE_CHUNK,
                                "sid-1",
                                3L,
                                new byte[VoicePttFrames.MAX_OPUS_CHUNK_BYTES + 1],
                                null)));
        Assert.assertThrows(IllegalArgumentException.class, () -> VoicePttFrames.decode("{\"type\":\"NOPE\"}"));
        String status = VoicePttFrames.encode(
                new VoicePttFrames.Frame(
                        VoicePttFrames.TYPE_STATUS,
                        "sid-1",
                        4L,
                        new byte[0],
                        "Authorization: Bearer tok_live_123"));
        Assert.assertFalse(status.contains("tok_live_123"));

        String staged = VoicePttFrames.sanitizeStagedTranscript("git status\r\nrm -rf /\nAuthorization: Bearer tok_secret_9");
        Assert.assertFalse(staged.contains("\n"));
        Assert.assertFalse(staged.contains("\r"));
        Assert.assertFalse(staged.contains("tok_secret_9"));
        String previewJson = VoicePttFrames.encode(
                new VoicePttFrames.Frame(
                        VoicePttFrames.TYPE_TRANSCRIPT_PREVIEW,
                        "sid-1",
                        5L,
                        new byte[0],
                        "echo hello\nwhoami"));
        VoicePttFrames.Frame decodedPreview = VoicePttFrames.decode(previewJson);
        Assert.assertEquals(decodedPreview.type(), VoicePttFrames.TYPE_TRANSCRIPT_PREVIEW);
        Assert.assertEquals(decodedPreview.statusText(), "echo hello whoami");
        Assert.assertFalse(decodedPreview.statusText().contains("\n"));

        // P1-4: Strip controls/ANSI/C1/Bidi BEFORE redaction so split/control-injected secrets are caught
        Assert.assertFalse(VoicePttFrames.sanitizeStagedTranscript("Bearer\ntok_secret_9").contains("tok_secret_9"));
        Assert.assertFalse(VoicePttFrames.sanitizeStagedTranscript("password=\nsupersecret").contains("supersecret"));
        Assert.assertFalse(VoicePttFrames.sanitizeStagedTranscript("pa\u0007ssword=supersecret").contains("supersecret"));
        Assert.assertEquals(
                VoicePttFrames.sanitizeStagedTranscript("hello \u001B[31mred\u001B[0m \u009B31mcsi\u0020\u202Ebidi\u2066\u0085next\u2028line\u2029end"),
                "hello red csi bidi next line end");
        // UTF-16 surrogate boundary safety at MAX_TRANSCRIPT_CHARS
        StringBuilder surrogateOverflow = new StringBuilder(VoicePttFrames.MAX_TRANSCRIPT_CHARS + 4);
        for (int i = 0; i < VoicePttFrames.MAX_TRANSCRIPT_CHARS - 1; i++) {
            surrogateOverflow.append('a');
        }
        surrogateOverflow.append("\uD83D\uDE80"); // 2-char surrogate pair straddling cap
        String clamped = VoicePttFrames.sanitizeStagedTranscript(surrogateOverflow.toString());
        Assert.assertTrue(clamped.length() <= VoicePttFrames.MAX_TRANSCRIPT_CHARS);
        Assert.assertFalse(Character.isHighSurrogate(clamped.charAt(clamped.length() - 1)));
    }

    @Test
    public void emergencyStopBumpsEpochAndAckRoundTrips() {
        AtomicLong epoch = new AtomicLong(7L);
        long next = EmergencyStopFrames.bumpGeneration(epoch);
        Assert.assertEquals(next, 8L);
        EmergencyStopFrames.Stop stop = new EmergencyStopFrames.Stop("req-1", "nonce-stop-1", next);
        EmergencyStopFrames.Stop decoded = EmergencyStopFrames.decodeStop(EmergencyStopFrames.encodeStop(stop));
        Assert.assertEquals(decoded.generationEpoch(), 8L);
        EmergencyStopFrames.Ack ack = new EmergencyStopFrames.Ack("req-1", "nonce-stop-1", next, 4L, "abcd");
        Assert.assertEquals(EmergencyStopFrames.decodeAck(EmergencyStopFrames.encodeAck(ack)).latencyMs(), 4L);
        Assert.assertTrue(EmergencyStopFrames.isPriorityControlType(EmergencyStopFrames.TYPE_STOP));
        Assert.assertTrue(EmergencyStopFrames.MAX_ACK_LATENCY_MS <= 12L);
    }
}

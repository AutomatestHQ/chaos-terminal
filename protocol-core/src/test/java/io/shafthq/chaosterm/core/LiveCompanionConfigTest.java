package io.shafthq.chaosterm.core;

import org.testng.Assert;
import org.testng.annotations.Test;

public final class LiveCompanionConfigTest {

    @Test
    public void thinkingLevelCasingMatchesSurfaceAndFrameCapHolds() {
        Assert.assertEquals(
                LiveCompanionConfig.thinkingLevel("LiveInteractions", "HIGH"), "high");
        Assert.assertEquals(
                LiveCompanionConfig.thinkingLevel("BidiGenerateContent", "high"), "HIGH");
        String live = LiveCompanionConfig.setupJson("LiveInteractions", "", "minimal", true);
        Assert.assertTrue(live.contains("\"thinking_level\":\"minimal\""), live);
        Assert.assertTrue(live.contains("\"speech_config\":["), live);
        Assert.assertTrue(live.contains("NON_BLOCKING"), live);
        String bidi = LiveCompanionConfig.setupJson("BidiGenerateContent", "", "minimal", true);
        Assert.assertTrue(bidi.contains("\"thinking_level\":\"MINIMAL\""), bidi);
        Assert.assertFalse(bidi.contains("\"speech_config\":["), bidi);
        Assert.assertFalse(LiveCompanionConfig.frameExceedsCap(LiveCompanionConfig.MAX_FRAME_BYTES));
        Assert.assertTrue(LiveCompanionConfig.frameExceedsCap(LiveCompanionConfig.MAX_FRAME_BYTES + 1));
        Assert.assertFalse(LiveCompanionConfig.mayPersistResumption(true));
        Assert.assertTrue(LiveCompanionConfig.mayPersistResumption(false));
        String resume = LiveCompanionConfig.setupJson("BidiGenerateContent", "", "minimal", true, true, "");
        Assert.assertTrue(resume.contains("\"sessionResumption\":{}"), resume);
        String resumed =
                LiveCompanionConfig.setupJson("BidiGenerateContent", "", "minimal", true, true, "tok-1");
        Assert.assertTrue(resumed.contains("\"handle\":\"tok-1\""), resumed);
        Assert.assertFalse(live.contains("sessionResumption"), live);
    }

    @Test
    public void zeroPcmPrefixAndSevenClassScrubStayBounded() {
        byte[] pcm = new byte[] {0, 0, 0, 0, 0, 7, 8};
        byte[] stripped = LiveCompanionConfig.stripLeadingZeroPcm(pcm);
        Assert.assertEquals(stripped.length, 3);
        Assert.assertEquals(stripped[0], 0);
        Assert.assertEquals(LiveCompanionConfig.scrubError("401 unauthorized api key xyz", "xyz"), "auth");
        Assert.assertEquals(LiveCompanionConfig.scrubError("quota 429", null), "quota");
        Assert.assertEquals(LiveCompanionConfig.scrubError("timeout waiting", null), "timeout");
        Assert.assertEquals(LiveCompanionConfig.scrubError("dns network down", null), "network");
        Assert.assertEquals(LiveCompanionConfig.scrubError("invalid 400", null), "invalid");
        Assert.assertEquals(LiveCompanionConfig.scrubError("cancelled by peer", null), "cancelled");
        Assert.assertEquals(LiveCompanionConfig.scrubError("boom", null), "internal");
        Assert.assertTrue(LiveCompanionConfig.isInterruptedEvent("{\"output.interrupted\":true}"));
        Assert.assertEquals(LiveCompanionConfig.keepaliveZeroPcm().length, LiveCompanionConfig.KEEPALIVE_PCM_BYTES);
        String audio = LiveCompanionConfig.realtimeAudioJson(new byte[] {1, 2, 3});
        Assert.assertTrue(audio.contains("\"realtimeInput\""), audio);
        Assert.assertTrue(audio.contains("\"mimeType\":\"audio/pcm;rate=16000\""), audio);
        Assert.assertTrue(audio.contains("\"data\":\"AQID\""), audio);
        String video = LiveCompanionConfig.realtimeVideoJson(new byte[] {1, 2, 3});
        Assert.assertTrue(video.contains("\"mimeType\":\"image/jpeg\""), video);
        Assert.assertTrue(LiveCompanionConfig.isRequiresReconnection("{\"goAway\":{\"timeLeft\":\"10s\"}}"));
    }
}

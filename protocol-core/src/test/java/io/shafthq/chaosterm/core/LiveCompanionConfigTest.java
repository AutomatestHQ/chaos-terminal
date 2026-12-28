package io.shafthq.chaosterm.core;

import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class LiveCompanionConfigTest {

    @Test
    public void thinkingLevelCasingMatchesSurfaceAndFrameCapHolds() {
        Assertions.assertThat(LiveCompanionConfig.thinkingLevel("LiveInteractions", "HIGH")).isEqualTo("high");
        Assertions.assertThat(LiveCompanionConfig.thinkingLevel("BidiGenerateContent", "high")).isEqualTo("HIGH");
        String live = LiveCompanionConfig.setupJson("LiveInteractions", "", "minimal", true);
        Assertions.assertThat(live.contains("\"thinking_level\":\"minimal\"")).as("%s", live).isTrue();
        Assertions.assertThat(live.contains("\"speech_config\":[")).as("%s", live).isTrue();
        Assertions.assertThat(live.contains("NON_BLOCKING")).as("%s", live).isTrue();
        String bidi = LiveCompanionConfig.setupJson("BidiGenerateContent", "", "minimal", true);
        Assertions.assertThat(bidi.contains("\"thinking_level\":\"MINIMAL\"")).as("%s", bidi).isTrue();
        Assertions.assertThat(bidi.contains("\"speech_config\":[")).as("%s", bidi).isFalse();
        Assertions.assertThat(LiveCompanionConfig.frameExceedsCap(LiveCompanionConfig.MAX_FRAME_BYTES)).isFalse();
        Assertions.assertThat(LiveCompanionConfig.frameExceedsCap(LiveCompanionConfig.MAX_FRAME_BYTES + 1)).isTrue();
        Assertions.assertThat(LiveCompanionConfig.mayPersistResumption(true)).isFalse();
        Assertions.assertThat(LiveCompanionConfig.mayPersistResumption(false)).isTrue();
        String resume = LiveCompanionConfig.setupJson("BidiGenerateContent", "", "minimal", true, true, "");
        Assertions.assertThat(resume.contains("\"sessionResumption\":{}")).as("%s", resume).isTrue();
        String resumed =
                LiveCompanionConfig.setupJson("BidiGenerateContent", "", "minimal", true, true, "tok-1");
        Assertions.assertThat(resumed.contains("\"handle\":\"tok-1\"")).as("%s", resumed).isTrue();
        Assertions.assertThat(live.contains("sessionResumption")).as("%s", live).isFalse();
    }

    @Test
    public void zeroPcmPrefixAndSevenClassScrubStayBounded() {
        byte[] pcm = new byte[] {0, 0, 0, 0, 0, 7, 8};
        byte[] stripped = LiveCompanionConfig.stripLeadingZeroPcm(pcm);
        Assertions.assertThat(stripped.length).isEqualTo(3);
        Assertions.assertThat(stripped[0]).isEqualTo((byte) 0);
        Assertions.assertThat(LiveCompanionConfig.scrubError("401 unauthorized api key xyz", "xyz")).isEqualTo("auth");
        Assertions.assertThat(LiveCompanionConfig.scrubError("quota 429", null)).isEqualTo("quota");
        Assertions.assertThat(LiveCompanionConfig.scrubError("timeout waiting", null)).isEqualTo("timeout");
        Assertions.assertThat(LiveCompanionConfig.scrubError("dns network down", null)).isEqualTo("network");
        Assertions.assertThat(LiveCompanionConfig.scrubError("invalid 400", null)).isEqualTo("invalid");
        Assertions.assertThat(LiveCompanionConfig.scrubError("cancelled by peer", null)).isEqualTo("cancelled");
        Assertions.assertThat(LiveCompanionConfig.scrubError("boom", null)).isEqualTo("internal");
        Assertions.assertThat(LiveCompanionConfig.isInterruptedEvent("{\"output.interrupted\":true}")).isTrue();
        Assertions.assertThat(LiveCompanionConfig.keepaliveZeroPcm().length).isEqualTo(LiveCompanionConfig.KEEPALIVE_PCM_BYTES);
        String audio = LiveCompanionConfig.realtimeAudioJson(new byte[] {1, 2, 3});
        Assertions.assertThat(audio.contains("\"realtimeInput\"")).as("%s", audio).isTrue();
        Assertions.assertThat(audio.contains("\"mimeType\":\"audio/pcm;rate=16000\"")).as("%s", audio).isTrue();
        Assertions.assertThat(audio.contains("\"data\":\"AQID\"")).as("%s", audio).isTrue();
        String video = LiveCompanionConfig.realtimeVideoJson(new byte[] {1, 2, 3});
        Assertions.assertThat(video.contains("\"mimeType\":\"image/jpeg\"")).as("%s", video).isTrue();
        Assertions.assertThat(LiveCompanionConfig.isRequiresReconnection("{\"goAway\":{\"timeLeft\":\"10s\"}}")).isTrue();
    }
}

package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.testng.annotations.Test;

public final class EgyptianVoiceRefinementAndResumeHudFrameTest {

    @Test
    public void keepsFrozenVersionCodeAndRendersValidFrame() {
        assertThat(EgyptianVoiceRefinementAndResumeHudFrame.FROZEN_VERSION_CODE).isEqualTo(31);

        String frame = EgyptianVoiceRefinementAndResumeHudFrame.render("arz", 3, 11, 2150);
        assertThat(EgyptianVoiceRefinementAndResumeHudFrame.isValidFrame(frame)).isTrue();
        assertThat(frame).contains("VSR[arz] 3/11 vram=2150MiB vc=31");

        String custom = EgyptianVoiceRefinementAndResumeHudFrame.render("arz-cairo", 0, 0, 0);
        assertThat(EgyptianVoiceRefinementAndResumeHudFrame.isValidFrame(custom)).isTrue();
        assertThat(custom).contains("VSR[arz-cairo] 0/0 vram=0MiB vc=31");
    }

    @Test
    public void sanitizesDialectAndFallsBackToArzWhenBlank() {
        assertThat(EgyptianVoiceRefinementAndResumeHudFrame.render(null, 1, 2, 512))
                .contains("VSR[arz]");
        assertThat(EgyptianVoiceRefinementAndResumeHudFrame.render("   ", 1, 2, 512))
                .contains("VSR[arz]");
        assertThat(EgyptianVoiceRefinementAndResumeHudFrame.render("\u001B[31m\u001B]52;c;A\u0007\u202E", 1, 2, 512))
                .contains("VSR[arz]");

        String dirty = "\u001B[32marz\u001B[0m\u001B]0;title\u0007\u001BP+q544e\u001B\\\u009B1m-eg[]\u202E\u2028\u2029\u061C\u0085\n";
        String rendered = EgyptianVoiceRefinementAndResumeHudFrame.render(dirty, 2, 5, 1024);
        assertThat(EgyptianVoiceRefinementAndResumeHudFrame.isValidFrame(rendered)).isTrue();
        assertThat(rendered).contains("VSR[arz-eg] 2/5 vram=1024MiB vc=31");
        assertThat(rendered).doesNotContain("544e", "\u2028", "\u2029");
    }

    @Test
    public void rejectsInvalidProgressAndNegativeVram() {
        // assert-justified: assertThatThrownBy verifies IllegalArgumentException for invalid progress and negative VRAM
        assertThatThrownBy(() -> EgyptianVoiceRefinementAndResumeHudFrame.render("arz", -1, 5, 100))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> EgyptianVoiceRefinementAndResumeHudFrame.render("arz", 0, -1, 100))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> EgyptianVoiceRefinementAndResumeHudFrame.render("arz", 6, 5, 100))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> EgyptianVoiceRefinementAndResumeHudFrame.render("arz", 1, 5, -1))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    public void isValidFrameRejectsNullUnframedShortOversizedAndInjectedBodies() {
        String start = EgyptianVoiceRefinementAndResumeHudFrame.DEC_SYNC_START;
        String end = EgyptianVoiceRefinementAndResumeHudFrame.DEC_SYNC_END;

        assertThat(EgyptianVoiceRefinementAndResumeHudFrame.isValidFrame(null)).isFalse();
        assertThat(EgyptianVoiceRefinementAndResumeHudFrame.isValidFrame("no-sync")).isFalse();
        assertThat(EgyptianVoiceRefinementAndResumeHudFrame.isValidFrame(start)).isFalse();
        assertThat(EgyptianVoiceRefinementAndResumeHudFrame.isValidFrame(start + end)).isTrue();
        assertThat(EgyptianVoiceRefinementAndResumeHudFrame.isValidFrame(
                start + "a".repeat(EgyptianVoiceRefinementAndResumeHudFrame.MAX_HUD_BYTES) + end)).isFalse();
        assertThat(EgyptianVoiceRefinementAndResumeHudFrame.isValidFrame(start + "ok\u001B[31m" + end)).isFalse();
        assertThat(EgyptianVoiceRefinementAndResumeHudFrame.isValidFrame(start + "ok\n" + end)).isFalse();
        assertThat(EgyptianVoiceRefinementAndResumeHudFrame.isValidFrame(start + "ok\u0085" + end)).isFalse();
        assertThat(EgyptianVoiceRefinementAndResumeHudFrame.isValidFrame(start + "ok\u202E" + end)).isFalse();
        assertThat(EgyptianVoiceRefinementAndResumeHudFrame.isValidFrame(start + "ok\u2028" + end)).isFalse();
        assertThat(EgyptianVoiceRefinementAndResumeHudFrame.isValidFrame(start + "ok\u2029" + end)).isFalse();
        assertThat(EgyptianVoiceRefinementAndResumeHudFrame.isValidFrame(start + "ok\u061C" + end)).isFalse();
    }
}

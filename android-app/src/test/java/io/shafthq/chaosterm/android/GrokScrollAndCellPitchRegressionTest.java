package io.shafthq.chaosterm.android;

import java.nio.file.Files;
import java.nio.file.Path;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Pure-JVM TestNG regression suite verifying Grok CLI (?1049h) kinetic scroll wiring, ?1007h
 * alternate-scroll fallback, bidirectional PTY geometry sync banner labels, explicit forceRedraw
 * wire propagation, dp(24) height threshold, and FixedCellPitchSpan box-drawing normalization.
 */
public final class GrokScrollAndCellPitchRegressionTest {

    @Test
    public void testGeometrySyncBannerFormattingCoversNarrowShortAndUltrawidePtys() {
        Assertions.assertThat(ViewportScrollAndZoomController.formatGeometrySyncLabelText(47, 30, 58, false)).isEqualTo("\uD83D\uDDA5 47x30 PTY");
        Assertions.assertThat(ViewportScrollAndZoomController.formatGeometrySyncLabelText(58, 30, 58, true)).isEqualTo("\uD83D\uDDA5 58x30 PTY \u00B7 \u26A1 Tail replay");
        Assertions.assertThat(ViewportScrollAndZoomController.formatGeometrySyncLabelText(120, 36, 58, false)
                        .contains("120c PTY")).isTrue();
    }

    @Test
    public void testFixedCellPitchClassificationAndSourceWiringInvariants() throws Exception {
        Assertions.assertThat(FixedCellPitchSpan.isSingleCellBoxBlockOrBraille('\u2500')).isTrue();
        Assertions.assertThat(FixedCellPitchSpan.isSingleCellBoxBlockOrBraille('\u283F')).isTrue();
        Assertions.assertThat(FixedCellPitchSpan.isSingleCellBoxBlockOrBraille('M')).isFalse();

        Path p =
                Path.of(
                        "android-app/src/main/java/io/shafthq/chaosterm/android/ViewportScrollAndZoomController.java");
        if (!Files.isRegularFile(p)) {
            p =
                    Path.of(
                            "src/main/java/io/shafthq/chaosterm/android/ViewportScrollAndZoomController.java");
        }
        String src = Files.readString(p);
        Assertions.assertThat(src.contains("dp(96)")).as("%s", "Height-only resize deadband must use dp(24) instead of 6-row dp(96) deadband").isFalse();
        Assertions.assertThat(src.contains("wsClient.resizeSessionAsync(sid, basePhoneCols, basePhoneRows, true, userInitiated);")).as("%s", "performMobilePtySync must forward userInitiated so passive paths send forceRedraw=false").isTrue();
        Assertions.assertThat(src.contains("FixedCellPitchSpan.wrapListAdapter(")).as("%s", "terminalListView must wrap adapter with FixedCellPitchSpan normalizer without touching TerminalSessionAdapter").isTrue();
        String normalizedSrc = src.replaceAll("\\s+", "");
        Assertions.assertThat(normalizedSrc.contains("AltScreenTouchScrollEngine.encodeAlternateScrollFallback(")).as("%s", "Alt-screen touch scroll must fall back to ?1007h cursor keys when mouseTrackingMode == 0").isTrue();
        Assertions.assertThat(normalizedSrc.contains("active.buffer().alternateScrollEnabled()")).as("%s", "Alt-screen arrow fallback must be gated on DECSET ?1007h").isTrue();
        Assertions.assertThat(normalizedSrc.contains(
                        "if(active.buffer().mouseTrackingMode()!=0){returncoords!=null&&host.onAltScreenMouseWheel(coords,scrollUp);}")).as("%s", "Mouse-tracking alt-screen scroll must not fall through to ?1007h arrow keys").isTrue();
        Assertions.assertThat(normalizedSrc.contains("wsClient.isQuietWatchMode()")).as("%s", "Alt-screen scroll must respect quietWatchMode").isTrue();
        Assertions.assertThat(normalizedSrc.contains("MotionEvent.ACTION_CANCEL")).as("%s", "ACTION_UP after committed alt-scroll must cancel super.onTouchEvent").isTrue();
        Assertions.assertThat(normalizedSrc.contains("altFlingGeneration")).as("%s", "Fling Choreographer callbacks must be generation-gated").isTrue();

        int passiveDeferIdx = src.indexOf("shouldDeferPassiveDesktopShrink(");
        int recordResizeIdx = src.indexOf("resizeArbitrator.recordWireResizeAndGetDetachedSession(");
        Assertions.assertThat(passiveDeferIdx > 0 && recordResizeIdx > passiveDeferIdx).as("%s", "Passive desktop shrink must defer to applyPassiveAutoFit before recording resizeArbitrator ownership").isTrue();
    }

    @Test
    public void testPassiveDesktopShrinkDefersWithoutMutatingArbitrator() {
        // Passive shrink on cols or rows -> defer
        Assertions.assertThat(ViewportScrollAndZoomController.shouldDeferPassiveDesktopShrink(
                        false, true, 120, 40, 58, 36)).isTrue();
        Assertions.assertThat(ViewportScrollAndZoomController.shouldDeferPassiveDesktopShrink(
                        false, true, 58, 40, 58, 36)).isTrue();
        Assertions.assertThat(ViewportScrollAndZoomController.shouldDeferPassiveDesktopShrink(
                        false, true, 120, 36, 58, 36)).isTrue();
        // Explicit user sync, non-desktop session, or expansion -> do NOT defer
        Assertions.assertThat(ViewportScrollAndZoomController.shouldDeferPassiveDesktopShrink(
                        true, true, 120, 40, 58, 36)).isFalse();
        Assertions.assertThat(ViewportScrollAndZoomController.shouldDeferPassiveDesktopShrink(
                        false, false, 120, 40, 58, 36)).isFalse();
        Assertions.assertThat(ViewportScrollAndZoomController.shouldDeferPassiveDesktopShrink(
                        false, true, 47, 30, 58, 36)).isFalse();
        Assertions.assertThat(ViewportScrollAndZoomController.shouldDeferPassiveDesktopShrink(
                        false, true, 58, 36, 58, 36)).isFalse();
    }
}

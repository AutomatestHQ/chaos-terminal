package io.shafthq.chaosterm.android;

import java.nio.file.Files;
import java.nio.file.Path;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Pure-JVM TestNG regression suite verifying Grok CLI (?1049h) kinetic scroll wiring, ?1007h
 * alternate-scroll fallback, bidirectional PTY geometry sync banner labels, explicit forceRedraw
 * wire propagation, dp(24) height threshold, and FixedCellPitchSpan box-drawing normalization.
 */
public final class GrokScrollAndCellPitchRegressionTest {

    @Test
    public void testGeometrySyncBannerFormattingCoversNarrowShortAndUltrawidePtys() {
        Assert.assertEquals(
                ViewportScrollAndZoomController.formatGeometrySyncLabelText(47, 30, 58, false),
                "\uD83D\uDDA5 47x30 PTY");
        Assert.assertEquals(
                ViewportScrollAndZoomController.formatGeometrySyncLabelText(58, 30, 58, true),
                "\uD83D\uDDA5 58x30 PTY \u00B7 \u26A1 Tail replay");
        Assert.assertTrue(
                ViewportScrollAndZoomController.formatGeometrySyncLabelText(120, 36, 58, false)
                        .contains("120c PTY"));
    }

    @Test
    public void testFixedCellPitchClassificationAndSourceWiringInvariants() throws Exception {
        Assert.assertTrue(FixedCellPitchSpan.isSingleCellBoxBlockOrBraille('\u2500'));
        Assert.assertTrue(FixedCellPitchSpan.isSingleCellBoxBlockOrBraille('\u283F'));
        Assert.assertFalse(FixedCellPitchSpan.isSingleCellBoxBlockOrBraille('M'));

        Path p =
                Path.of(
                        "android-app/src/main/java/io/shafthq/chaosterm/android/ViewportScrollAndZoomController.java");
        if (!Files.isRegularFile(p)) {
            p =
                    Path.of(
                            "src/main/java/io/shafthq/chaosterm/android/ViewportScrollAndZoomController.java");
        }
        String src = Files.readString(p);
        Assert.assertFalse(
                src.contains("dp(96)"),
                "Height-only resize deadband must use dp(24) instead of 6-row dp(96) deadband");
        Assert.assertTrue(
                src.contains("wsClient.resizeSessionAsync(sid, basePhoneCols, basePhoneRows, true, userInitiated);"),
                "performMobilePtySync must forward userInitiated so passive paths send forceRedraw=false");
        Assert.assertTrue(
                src.contains("FixedCellPitchSpan.wrapListAdapter("),
                "terminalListView must wrap adapter with FixedCellPitchSpan normalizer without touching TerminalSessionAdapter");
        String normalizedSrc = src.replaceAll("\\s+", "");
        Assert.assertTrue(
                normalizedSrc.contains("AltScreenTouchScrollEngine.encodeAlternateScrollFallback("),
                "Alt-screen touch scroll must fall back to ?1007h cursor keys when mouseTrackingMode == 0");
        Assert.assertTrue(
                normalizedSrc.contains("active.buffer().alternateScrollEnabled()"),
                "Alt-screen arrow fallback must be gated on DECSET ?1007h");
        Assert.assertTrue(
                normalizedSrc.contains(
                        "if(active.buffer().mouseTrackingMode()!=0){returncoords!=null&&host.onAltScreenMouseWheel(coords,scrollUp);}"),
                "Mouse-tracking alt-screen scroll must not fall through to ?1007h arrow keys");
        Assert.assertTrue(
                normalizedSrc.contains("wsClient.isQuietWatchMode()"),
                "Alt-screen scroll must respect quietWatchMode");
        Assert.assertTrue(
                normalizedSrc.contains("MotionEvent.ACTION_CANCEL"),
                "ACTION_UP after committed alt-scroll must cancel super.onTouchEvent");
        Assert.assertTrue(
                normalizedSrc.contains("altFlingGeneration"),
                "Fling Choreographer callbacks must be generation-gated");

        int passiveDeferIdx = src.indexOf("shouldDeferPassiveDesktopShrink(");
        int recordResizeIdx = src.indexOf("resizeArbitrator.recordWireResizeAndGetDetachedSession(");
        Assert.assertTrue(
                passiveDeferIdx > 0 && recordResizeIdx > passiveDeferIdx,
                "Passive desktop shrink must defer to applyPassiveAutoFit before recording resizeArbitrator ownership");
    }

    @Test
    public void testPassiveDesktopShrinkDefersWithoutMutatingArbitrator() {
        // Passive shrink on cols or rows -> defer
        Assert.assertTrue(
                ViewportScrollAndZoomController.shouldDeferPassiveDesktopShrink(
                        false, true, 120, 40, 58, 36));
        Assert.assertTrue(
                ViewportScrollAndZoomController.shouldDeferPassiveDesktopShrink(
                        false, true, 58, 40, 58, 36));
        Assert.assertTrue(
                ViewportScrollAndZoomController.shouldDeferPassiveDesktopShrink(
                        false, true, 120, 36, 58, 36));
        // Explicit user sync, non-desktop session, or expansion -> do NOT defer
        Assert.assertFalse(
                ViewportScrollAndZoomController.shouldDeferPassiveDesktopShrink(
                        true, true, 120, 40, 58, 36));
        Assert.assertFalse(
                ViewportScrollAndZoomController.shouldDeferPassiveDesktopShrink(
                        false, false, 120, 40, 58, 36));
        Assert.assertFalse(
                ViewportScrollAndZoomController.shouldDeferPassiveDesktopShrink(
                        false, true, 47, 30, 58, 36));
        Assert.assertFalse(
                ViewportScrollAndZoomController.shouldDeferPassiveDesktopShrink(
                        false, true, 58, 36, 58, 36));
    }
}

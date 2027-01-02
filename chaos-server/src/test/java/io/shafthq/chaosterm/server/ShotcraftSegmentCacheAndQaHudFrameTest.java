// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import org.testng.annotations.Test;

public final class ShotcraftSegmentCacheAndQaHudFrameTest {

    @Test
    public void rendersDec2026FourStateTokensWithZeroLegacySapphire() {
        String ok = ShotcraftSegmentCacheAndQaHudFrame.formatHudLine(120, 10, 10, 0, true, 1, 1, 0);
        assertThat(ok)
                .startsWith(ShotcraftSegmentCacheAndQaHudFrame.DEC_SYNC_BEGIN)
                .endsWith(ShotcraftSegmentCacheAndQaHudFrame.DEC_SYNC_END)
                .contains("[OK #22C55E]")
                .contains("CACHE 10/10 (100%)")
                .contains("C1:LOCK");

        String run = ShotcraftSegmentCacheAndQaHudFrame.formatHudLine(120, 7, 10, 3, true, 2, 1, 1);
        assertThat(run).contains("[RUN #38BDF8]").contains("DIRTY\u00B11:3");

        String warn = ShotcraftSegmentCacheAndQaHudFrame.formatHudLine(120, 10, 10, 0, false, 1, 1, 0);
        assertThat(warn).contains("[WARN #FACC15]").contains("C1:OPEN");

        String failBeat = ShotcraftSegmentCacheAndQaHudFrame.formatHudLine(120, 10, 10, 0, true, 4, 1, 0);
        assertThat(failBeat).contains("[FAIL #C4162A]");

        String failQa = ShotcraftSegmentCacheAndQaHudFrame.formatHudLine(120, 10, 10, 0, true, 1, 2, 0);
        assertThat(failQa).contains("[FAIL #C4162A]");

        String failFixes = ShotcraftSegmentCacheAndQaHudFrame.formatHudLine(120, 10, 10, 0, true, 1, 1, 4);
        assertThat(failFixes).contains("[FAIL #C4162A]");

        String legacy = "#" + "005" + "596";
        assertThat(ok.toLowerCase(Locale.ROOT)).doesNotContain(legacy);
        assertThat(run.toLowerCase(Locale.ROOT)).doesNotContain(legacy);
        assertThat(warn.toLowerCase(Locale.ROOT)).doesNotContain(legacy);
        assertThat(failBeat.toLowerCase(Locale.ROOT)).doesNotContain(legacy);
        assertThat(ok.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(ShotcraftSegmentCacheAndQaHudFrame.MAX_FRAME_BYTES);
    }

    @Test
    public void clampsNarrowTerminalsAndFlagsInvalidNegativeCounts() {
        String narrow = ShotcraftSegmentCacheAndQaHudFrame.formatHudLine(20, 7, 10, 3, true, 1, 1, 0);
        String inner = narrow
                .replace(ShotcraftSegmentCacheAndQaHudFrame.DEC_SYNC_BEGIN, "")
                .replace(ShotcraftSegmentCacheAndQaHudFrame.DEC_SYNC_END, "");
        assertThat(inner.length()).isLessThanOrEqualTo(19);

        String minCols = ShotcraftSegmentCacheAndQaHudFrame.formatHudLine(0, 10, 10, 0, true, 0, 0, 0);
        String minInner = minCols
                .replace(ShotcraftSegmentCacheAndQaHudFrame.DEC_SYNC_BEGIN, "")
                .replace(ShotcraftSegmentCacheAndQaHudFrame.DEC_SYNC_END, "");
        assertThat(minInner.length()).isEqualTo(1);

        String intMinCols = ShotcraftSegmentCacheAndQaHudFrame.formatHudLine(Integer.MIN_VALUE, 10, 10, 0, true, 0, 0, 0);
        String intMinInner = intMinCols
                .replace(ShotcraftSegmentCacheAndQaHudFrame.DEC_SYNC_BEGIN, "")
                .replace(ShotcraftSegmentCacheAndQaHudFrame.DEC_SYNC_END, "");
        assertThat(intMinInner.length()).isEqualTo(1);

        String negativeBeat = ShotcraftSegmentCacheAndQaHudFrame.formatHudLine(120, 10, 10, 0, true, -1, 1, 0);
        assertThat(negativeBeat).contains("[FAIL #C4162A]");

        String overCached = ShotcraftSegmentCacheAndQaHudFrame.formatHudLine(120, 12, 10, 0, true, 0, 0, 0);
        assertThat(overCached).contains("[FAIL #C4162A]");
    }
}

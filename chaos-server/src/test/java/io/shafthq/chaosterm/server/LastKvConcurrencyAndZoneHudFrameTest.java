// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.shafthq.chaosterm.server.LastKvConcurrencyAndZoneHudFrame.ZoneHudSnapshot;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import org.testng.annotations.Test;

public final class LastKvConcurrencyAndZoneHudFrameTest {

    @Test
    public void formatsHealthyAndQuarantinedStripsWithoutLegacyHex() {
        String ok = LastKvConcurrencyAndZoneHudFrame.formatStrip(
                new ZoneHudSnapshot(32, 32, 6, 2.0, 3100, 4740, false, true, "ANCHOR_3ZONE"));
        assertThat(ok)
                .contains("agents=32/32(wall=B6)")
                .contains("kv=2.00KiB/tok(ANCHOR_3ZONE)")
                .contains("prefill=WARM")
                .contains("spdx=CLEAN(#4ADE32)")
                .contains("#0F172A");

        String legacy = "#" + "00" + "55" + "96";
        assertThat(ok.toLowerCase(Locale.ROOT)).doesNotContain(legacy);

        String fail = LastKvConcurrencyAndZoneHudFrame.formatStrip(
                new ZoneHudSnapshot(1, 1, 6, 2.0, 5200, 4740, true, false, "DONOR_1L"));
        assertThat(fail)
                .contains("prefill=CLIFF")
                .contains("spdx=QUARANTINED(#C4162A)");

        String blankFallback = LastKvConcurrencyAndZoneHudFrame.formatStrip(
                new ZoneHudSnapshot(4, 4, 6, 2.0, 2000, 4740, false, true, "   "));
        assertThat(blankFallback).contains("(FULL_KV)");
    }

    @Test
    public void sanitizesAnsiOscDcsBidiClampsMultibyteUtf8AndRejectsNull() {
        String sanitized = LastKvConcurrencyAndZoneHudFrame.formatStrip(
                new ZoneHudSnapshot(
                        8, 8, 6, 2.0, 2000, 4740, false, true,
                        "Z\u001B[2J\u001B]52;c;AAAA\u0007\u001BP+q544e\u001B\\\u0090x\u009C\u202E\u2028\u2029\u061C\n\r1"));
        assertThat(sanitized)
                .contains("(Z1)")
                .doesNotContain("\u001B", "\n", "\r", "\u202E", "\u2028", "\u2029", "\u061C", "AAAA", "544e");

        String huge = LastKvConcurrencyAndZoneHudFrame.formatStrip(
                new ZoneHudSnapshot(8, 8, 6, 2.0, 2000, 4740, false, true, "\u4E2D".repeat(7000) + "\u200D"));
        assertThat(huge.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(LastKvConcurrencyAndZoneHudFrame.MAX_HUD_BYTES);
        assertThat(huge.endsWith("\u200D")).isFalse();
        assertThat(huge).doesNotContain("\uFFFD");

        assertThatThrownBy(() -> LastKvConcurrencyAndZoneHudFrame.formatStrip(null))
                .isInstanceOf(IllegalArgumentException.class);
    }
}

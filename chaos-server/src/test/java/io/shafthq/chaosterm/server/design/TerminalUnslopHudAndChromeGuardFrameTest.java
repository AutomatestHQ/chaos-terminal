// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server.design;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import org.testng.annotations.Test;

public final class TerminalUnslopHudAndChromeGuardFrameTest {

    @Test
    public void acceptsValidHudFrame() {
        var r = TerminalUnslopHudAndChromeGuardFrame.validateHudFrame(
                "session:active wrapped-line\nsecond-line",
                true,
                true,
                4096,
                31,
                "4.3.5",
                Set.of("#0F172A", "#4ADE32"));
        assertThat(r.ok()).isTrue();
        assertThat(r.reasons()).isEmpty();
    }

    @Test
    public void rejectsOversizeUnsafeVersionAndNullInputs() {
        String big = "x".repeat(17_000);
        var r = TerminalUnslopHudAndChromeGuardFrame.validateHudFrame(
                big, false, false, 60_000, 30, "4.3.4", Set.of("#0F172A"));
        assertThat(r.ok()).isFalse();
        assertThat(r.reasons()).contains(
                "hud_bytes_exceed_16384",
                "mtls_frame_exceed_49152",
                "version_mismatch",
                "alt_screen_unsafe",
                "sigwinch_unsafe");

        var nullResult = TerminalUnslopHudAndChromeGuardFrame.validateHudFrame(
                null, true, true, 1024, 31, null, null);
        assertThat(nullResult.ok()).isFalse();
        assertThat(nullResult.sanitizedText()).isEmpty();
        assertThat(nullResult.reasons()).contains("hud_null", "version_mismatch", "palette_non_caliber");
    }

    @Test
    public void rejectsNonCaliberPaletteMalformedHexAndLegacyBlue() {
        var nonCaliber = TerminalUnslopHudAndChromeGuardFrame.validateHudFrame(
                "ok", true, true, 1024, 31, "4.3.5", Set.of("#A855F7"));
        assertThat(nonCaliber.ok()).isFalse();
        assertThat(nonCaliber.reasons()).contains("palette_non_caliber");

        Set<String> withNull = new HashSet<>();
        withNull.add(null);
        withNull.add("0F172A");
        var malformed = TerminalUnslopHudAndChromeGuardFrame.validateHudFrame(
                "ok", true, true, 1024, 31, "4.3.5", withNull);
        assertThat(malformed.ok()).isFalse();
        assertThat(malformed.reasons()).contains("palette_non_caliber");

        String legacyHex = String.format(Locale.ROOT, "#%06X", (0x005 << 12) | 0x596);
        var legacyColor = TerminalUnslopHudAndChromeGuardFrame.validateHudFrame(
                "ok", true, true, 1024, 31, "4.3.5", Set.of(legacyHex));
        assertThat(legacyColor.ok()).isFalse();
        assertThat(legacyColor.reasons()).contains("legacy_blue_hex", "palette_non_caliber");

        var legacyBody = TerminalUnslopHudAndChromeGuardFrame.validateHudFrame(
                "fg=" + legacyHex, true, true, 1024, 31, "4.3.5", Set.of("#0F172A"));
        assertThat(legacyBody.ok()).isFalse();
        assertThat(legacyBody.reasons()).contains("legacy_blue_hex");
    }

    @Test
    public void stripsAnsiControlsSparklesEmojiAndBoxBloatPreservingSoftWrap() {
        assertThat(TerminalUnslopHudAndChromeGuardFrame.sanitizeTerminalCopy(null)).isEmpty();
        String raw = "\u001B[31m\u001B]52;c;AAA\u0007\u001BP+q544e\u001B\\\u0090dcs\u009C"
                + "\uD83D\uDE80\u2728\u2705\u274C\u26A0\u200B\u200C\uFEFFnav\u202E\u2028\u2029\u061C\r "
                + "\u2500".repeat(24)
                + " line1\nline2\u200D";
        String cleaned = TerminalUnslopHudAndChromeGuardFrame.sanitizeTerminalCopy(raw);
        assertThat(cleaned)
                .doesNotContain("\uD83D\uDE80", "\u2728", "\u2705", "\u274C", "\u26A0", "\u200B", "\u200C", "\uFEFF", "\u001B", "\u202E", "\u2028", "\u2029", "\u061C", "\r")
                .contains("line1\nline2");
        assertThat(cleaned.endsWith("\u200D")).isFalse();
        long boxCount = cleaned.chars().filter(ch -> ch == 0x2500).count();
        assertThat(boxCount).isEqualTo(16L);
    }

    @Test
    public void rejectsHypeCopy() {
        var r = TerminalUnslopHudAndChromeGuardFrame.validateHudFrame(
                "Unlock the power of terminals", true, true, 1024, 31, "4.3.5", Set.of("#3C8527"));
        assertThat(r.ok()).isFalse();
        assertThat(r.reasons()).contains("hype_copy");

        var ansiSplitHype = TerminalUnslopHudAndChromeGuardFrame.validateHudFrame(
                "revo\u001B[31mlutionary", true, true, 1024, 31, "4.3.5", Set.of("#3C8527"));
        assertThat(ansiSplitHype.ok()).isFalse();
        assertThat(ansiSplitHype.reasons()).contains("hype_copy");

        String legacyHex = String.format(Locale.ROOT, "#%06X", (0x005 << 12) | 0x596);
        String ansiSplitBlue = legacyHex.substring(0, 3) + "\u001B[0m" + legacyHex.substring(3);
        var splitBlue = TerminalUnslopHudAndChromeGuardFrame.validateHudFrame(
                ansiSplitBlue, true, true, 1024, 31, "4.3.5", Set.of("#3C8527"));
        assertThat(splitBlue.ok()).isFalse();
        assertThat(splitBlue.reasons()).contains("legacy_blue_hex");
    }
}

package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Locale;
import org.testng.annotations.Test;

// assert-justified: TestNG + AssertJ coverage for mobile drawer banner clamp, 4-bit ANSI roles, and DEC-2026 guard
public class AdaptiveAsciiBannerAndAnsiRoleFrameTest {

    private static final String FORBIDDEN_SAPPHIRE = "#" + "00" + "5596";

    @Test
    public void mapsAllSemanticRolesForDarkAndLightThemes() {
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.mapSemanticRoleSgr("brand_primary", true))
                .isEqualTo("\u001B[92m");
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.mapSemanticRoleSgr("brand_accent", true))
                .isEqualTo("\u001B[96m");
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.mapSemanticRoleSgr("text", true))
                .isEqualTo("\u001B[97m");
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.mapSemanticRoleSgr("muted", true))
                .isEqualTo("\u001B[90m");

        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.mapSemanticRoleSgr("brand_primary", false))
                .isEqualTo("\u001B[32m");
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.mapSemanticRoleSgr("brand_accent", false))
                .isEqualTo("\u001B[36m");
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.mapSemanticRoleSgr("text", false))
                .isEqualTo("\u001B[30m");
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.mapSemanticRoleSgr("muted", false))
                .isEqualTo("\u001B[37m");

        assertThatThrownBy(() -> AdaptiveAsciiBannerAndAnsiRoleFrame.mapSemanticRoleSgr("unknown", true))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("unknown");
        assertThatThrownBy(() -> AdaptiveAsciiBannerAndAnsiRoleFrame.mapSemanticRoleSgr(null, false))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AdaptiveAsciiBannerAndAnsiRoleFrame.mapSemanticRoleSgr(
                "\u001B[31mbad\u001B]52;c;SECRET\u0007\u202E\u0000\uD83D", true))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("bad\uFFFD")
                .hasMessageNotContaining("\u001B")
                .hasMessageNotContaining("SECRET")
                .hasMessageNotContaining("\u202E")
                .hasMessageNotContaining("\u0000");
    }

    @Test
    public void clampsWidthMinusOneStripsAnsiControlsAndPreservesSurrogatePairs() {
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne(null, 54)).isEmpty();
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne("", 54)).isEmpty();
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne("x".repeat(80), 54))
                .hasSize(53);
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne("abcdef", 1))
                .isEmpty();
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne("abcdef", 0))
                .isEmpty();
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne("abcdef", -5))
                .isEmpty();

        String injected = "\u001B[31mhi\u001B[0m\u001B]52;c;SECRET\u0007\nthere\r\tend";
        String clean = AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne(injected, 54);
        assertThat(clean)
                .isEqualTo("hi there end")
                .doesNotContain("\u001B")
                .doesNotContain("SECRET");

        String bidiAndControls = "a\u0000\u0001\u0007\u0008\u001F\u007F\u0085\u009C"
                + "\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069"
                + "\u200E\u200F\u061C\u2028\u2029\u001B\u0000b\rc";
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne(bidiAndControls, 54))
                .isEqualTo("ab c");

        String c0Budget = "\u0000\u0007\u007F\u0085abcd";
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne(c0Budget, 5))
                .isEqualTo("abcd");

        String loneSurrogates = "x\uD83D" + "y\uDE80" + "z\uD83D\u0000\uDE80!";
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne(loneSurrogates, 54))
                .isEqualTo("x\uFFFDy\uFFFDz\uFFFD\uFFFD!");

        String withEmojiAtBoundary = "a".repeat(52) + "\uD83D\uDE80z";
        String clampedEmoji = AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne(withEmojiAtBoundary, 54);
        assertThat(clampedEmoji).hasSize(52).isEqualTo("a".repeat(52));
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne("\uD83D\uDE80z", 2))
                .isEmpty();

        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne("界界界", 5))
                .isEqualTo("界界");
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne("界界", 4))
                .isEqualTo("界");
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne("\uFF21\uFF22", 3))
                .isEqualTo("\uFF21");
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne("\uD840\uDC00z", 3))
                .isEqualTo("\uD840\uDC00");

        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne("e\u0301x", 2))
                .isEqualTo("e\u0301");
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne("ae\u0301x", 2))
                .isEqualTo("a");
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne("a\u0301\u20DDb", 2))
                .isEqualTo("a\u0301\u20DD");

        String oscFlood = "\u001B]".repeat(4000);
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne(oscFlood, 54)).isEmpty();
    }

    @Test
    public void rendersDrawerBannerAcrossTiersThemesAndAccessibilityModes() {
        String drawerDark = AdaptiveAsciiBannerAndAnsiRoleFrame.renderDrawerBanner(54, true, false, false, true);
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.hasValidDec2026Boundaries(drawerDark)).isTrue();
        assertThat(drawerDark)
                .contains("\u001B[92m")
                .contains("\u001B[96m")
                .contains("tier=2")
                .doesNotContain("\u2014");
        assertThat(drawerDark.toUpperCase(Locale.ROOT)).doesNotContain(FORBIDDEN_SAPPHIRE);
        for (String line : OntologyRcaHypothesisHudInspector.stripAnsiAndControls(drawerDark).split("\n")) {
            assertThat(line.length()).isLessThanOrEqualTo(53);
        }

        String drawerLight = AdaptiveAsciiBannerAndAnsiRoleFrame.renderDrawerBanner(88, false, false, false, false);
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.hasValidDec2026Boundaries(drawerLight)).isFalse();
        assertThat(drawerLight)
                .contains("\u001B[32m")
                .contains("\u001B[36m")
                .contains("tier=1")
                .doesNotContain(AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_START);

        String narrow = AdaptiveAsciiBannerAndAnsiRoleFrame.renderDrawerBanner(20, true, false, false, true);
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.hasValidDec2026Boundaries(narrow)).isTrue();
        for (String line : OntologyRcaHypothesisHudInspector.stripAnsiAndControls(narrow).split("\n")) {
            assertThat(line.length()).isLessThanOrEqualTo(19);
        }

        String tiny = AdaptiveAsciiBannerAndAnsiRoleFrame.renderDrawerBanner(1, true, false, false, true);
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.hasValidDec2026Boundaries(tiny)).isTrue();
        assertThat(OntologyRcaHypothesisHudInspector.stripAnsiAndControls(tiny)).isEqualTo("\n");

        String sr = AdaptiveAsciiBannerAndAnsiRoleFrame.renderDrawerBanner(54, true, true, false, true);
        assertThat(sr)
                .isEqualTo("[Chaos Terminal] Caliber v2.1 | tier=5 | semantic-header")
                .doesNotContain("\u001B[");

        String noColor = AdaptiveAsciiBannerAndAnsiRoleFrame.renderDrawerBanner(54, true, false, true, true);
        assertThat(noColor)
                .isEqualTo("[Chaos Terminal] Caliber v2.1 | tier=5 | semantic-header")
                .doesNotContain("\u001B[");
    }

    @Test
    public void validatesBalancedNonNestedDec2026Boundaries() {
        String emptyFrame = AdaptiveAsciiBannerAndAnsiRoleFrame.wrapDec2026Frame(null);
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.hasValidDec2026Boundaries(emptyFrame)).isTrue();

        String safeEscFrame = AdaptiveAsciiBannerAndAnsiRoleFrame.wrapDec2026Frame(
                "\u001B[92mok\u001B[?25h\u001B[?20261h\u001B[?20260l\u001B[?99999999999992026h"
                        + "\u001B]0;title\u0007\u001B]0;st\u001B\\\u001BPq#0\u001B\\\u0090q#0\u009C");
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.hasValidDec2026Boundaries(safeEscFrame)).isTrue();

        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.hasValidDec2026Boundaries(null)).isFalse();
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.hasValidDec2026Boundaries("")).isFalse();
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.hasValidDec2026Boundaries("raw text")).isFalse();
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.hasValidDec2026Boundaries(
                AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_START)).isFalse();
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.hasValidDec2026Boundaries(
                AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_END)).isFalse();
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.hasValidDec2026Boundaries(
                AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_END
                        + "reversed"
                        + AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_START)).isFalse();
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.hasValidDec2026Boundaries(
                AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_START + "missing-end")).isFalse();
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.hasValidDec2026Boundaries(
                "missing-start" + AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_END)).isFalse();
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.hasValidDec2026Boundaries(
                AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_START
                        + AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_START
                        + "dup-start"
                        + AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_END)).isFalse();
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.hasValidDec2026Boundaries(
                AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_START
                        + AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_START
                        + "nested"
                        + AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_END
                        + AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_END)).isFalse();
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.hasValidDec2026Boundaries(
                AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_START
                        + "a"
                        + AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_END
                        + AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_START
                        + "b"
                        + AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_END)).isFalse();
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.hasValidDec2026Boundaries(
                AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_START
                        + "premature"
                        + AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_END
                        + "extra"
                        + AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_END)).isFalse();

        String[] forbiddenPayloads = {
                "bad" + AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_END,
                AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_START + "bad",
                "\u009B?2026h",
                "\u009B?2026l",
                "\u001B[?02026h",
                "\u001B[?02026l",
                "\u009B?02026h",
                "\u001B[?1;2026h",
                "\u001B[?2026;25l",
                "\u009B?1;2026l",
                "\u001B[?1:2026h",
                "\u001B[?2026\rh",
                "\u001B[?2\r026l",
                "\u001B[?\t2026h",
                "\u001B[?2026\u007Fl",
                "\u009B?2026\rh",
                "\u001B]0;unclosed",
                "\u001BPunclosed",
                "\u001BPbel-not-st\u0007",
                "\u001BXunclosed",
                "\u001B^unclosed",
                "\u001B_unclosed",
                "\u0090unclosed",
                "\u0098unclosed",
                "\u009Dunclosed",
                "\u009Eunclosed",
                "\u009Funclosed",
                "trailing-esc\u001B",
                "\u001B\u001B[?2026h",
                "trailing-double-esc\u001B\u001B",
                "\u001B\u009B?2026h",
                "\u001B\u009Dunclosed",
                "\u001B\r[?2026h",
                "\u001B\t[?2026h",
                "\u001B\u0000[?2026h",
                "\u001B\u007F[?2026h",
                "\u001B\r]0;unclosed",
                "\u001B\rPunclosed",
                "trailing-esc-cr\u001B\r",
                "\u001B]0;x\u001B[?2026h\u0007",
                "\u001B]0;x\u0018\u001B[?2026h\u0007",
                "\u001B]0;x\u009B?2026h\u0007",
                "\u001BPx\u001B[?2026h\u001B\\",
                "\u001BPx\u009B?2026h\u009C"
        };
        for (String payload : forbiddenPayloads) {
            assertThatThrownBy(() -> AdaptiveAsciiBannerAndAnsiRoleFrame.wrapDec2026Frame(payload))
                    .isInstanceOf(IllegalArgumentException.class);
            String forged = AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_START
                    + payload
                    + AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_END;
            assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.hasValidDec2026Boundaries(forged)).isFalse();
        }
    }
}

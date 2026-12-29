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
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AdaptiveAsciiBannerAndAnsiRoleFrame.mapSemanticRoleSgr(null, false))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    public void clampsWidthMinusOneStripsAnsiControlsAndPreservesSurrogatePairs() {
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne(null, 54)).isEmpty();
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne("", 54)).isEmpty();
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne("x".repeat(80), 54))
                .hasSize(53);
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne("abcdef", 1))
                .isEqualTo("a");

        String injected = "\u001B[31mhi\u001B[0m\u001B]52;c;SECRET\u0007\nthere\r\tend";
        String clean = AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne(injected, 54);
        assertThat(clean)
                .isEqualTo("hi there end")
                .doesNotContain("\u001B")
                .doesNotContain("SECRET");

        String withEmojiAtBoundary = "a".repeat(52) + "\uD83D\uDE80z";
        String clampedEmoji = AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne(withEmojiAtBoundary, 54);
        assertThat(clampedEmoji).hasSize(52).isEqualTo("a".repeat(52));
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne("\uD83D\uDE80z", 2))
                .isEmpty();

        String oscFlood = "\u001B]".repeat(4000);
        long startNs = System.nanoTime();
        String sanitizedFlood = AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne(oscFlood, 54);
        long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
        assertThat(sanitizedFlood).isEmpty();
        assertThat(elapsedMs).isLessThan(150L);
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

        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.hasValidDec2026Boundaries(null)).isFalse();
        assertThat(AdaptiveAsciiBannerAndAnsiRoleFrame.hasValidDec2026Boundaries("raw text")).isFalse();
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
                        + "premature"
                        + AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_END
                        + "extra"
                        + AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_END)).isFalse();

        assertThatThrownBy(() -> AdaptiveAsciiBannerAndAnsiRoleFrame.wrapDec2026Frame(
                "bad" + AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_END))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AdaptiveAsciiBannerAndAnsiRoleFrame.wrapDec2026Frame(
                AdaptiveAsciiBannerAndAnsiRoleFrame.DEC_2026_START + "bad"))
                .isInstanceOf(IllegalArgumentException.class);
    }
}

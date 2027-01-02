// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.shafthq.chaosterm.server.design.TerminalUnslopHudAndChromeGuardFrame;
import java.util.List;
import org.testng.annotations.Test;

public final class TerminalHudTextSanitizerTest {

    private static final String OSC_CAN = "\u001B]0;title\u0018PAYLOAD";
    private static final String DCS_SUB = "\u001BPdcs\u001APAYLOAD";
    private static final String BIDI_LRM_RLM = "A\u200EB\u200FC";
    private static final String UNICODE_TAG = "A\uDB40\uDC20\uDB40\uDC7FB";
    private static final String ZWSP_BOM = "A\u200B\u200C\uFEFFB";
    private static final String WJ_SHY = "A\u2060\u00ADB";
    private static final String BIDI_EMBED = "A\u202EB";
    private static final String BIDI_ISO = "A\u2066B\u2069";
    private static final String C1_CSI = "\u009B31mX";
    private static final String C1_OSC = "\u009D0;t\u0007X";
    private static final String C1_DCS = "\u0090dcs\u009CX";

    @Test
    public void sanitizesVt500EscapesCanSubBidiInvisiblesAndUnicodeTags() {
        assertThat(TerminalHudTextSanitizer.sanitize(OSC_CAN)).isEqualTo("PAYLOAD");
        assertThat(TerminalHudTextSanitizer.sanitize(DCS_SUB)).isEqualTo("PAYLOAD");
        assertThat(TerminalHudTextSanitizer.sanitize("\u001B[1;2\u0018PAYLOAD")).isEqualTo("PAYLOAD");
        assertThat(TerminalHudTextSanitizer.sanitize("\u001BPfoo\u0007bar\u001B\\PAYLOAD")).isEqualTo("PAYLOAD");
        assertThat(TerminalHudTextSanitizer.sanitize("\u001B]0;hdr\u001B[31m\u0007PAYLOAD")).isEqualTo("PAYLOAD");
        // VT500 ESC / C1 introducer re-entry inside OSC/DCS aborts the string sequence cleanly without swallowing payload
        assertThat(TerminalHudTextSanitizer.sanitize("\u001B]0;x\u001B[0mPAYLOAD")).isEqualTo("PAYLOAD");
        assertThat(TerminalHudTextSanitizer.sanitize("\u001BPx\u001B[31mPAYLOAD")).isEqualTo("PAYLOAD");
        assertThat(TerminalHudTextSanitizer.sanitize("\u001B]0;x\u009B31mPAYLOAD")).isEqualTo("PAYLOAD");
        assertThat(MicroGenPtyGrammarAndTurnHudFrame.buildHudStrip("\u001B]0;x\u001B[0mPAYLOAD", "ok"))
                .contains("PAYLOAD");
        assertThat(TerminalHudTextSanitizer.sanitize(C1_CSI + C1_OSC + C1_DCS)).isEqualTo("XXX");
        assertThat(TerminalHudTextSanitizer.sanitize(BIDI_LRM_RLM)).isEqualTo("ABC");
        assertThat(TerminalHudTextSanitizer.sanitize(UNICODE_TAG)).isEqualTo("AB");
        assertThat(TerminalHudTextSanitizer.sanitize(ZWSP_BOM)).isEqualTo("AB");
        assertThat(TerminalHudTextSanitizer.sanitize(WJ_SHY)).isEqualTo("AB");
        assertThat(TerminalHudTextSanitizer.sanitize(BIDI_EMBED)).isEqualTo("AB");
        assertThat(TerminalHudTextSanitizer.sanitize(BIDI_ISO)).isEqualTo("AB");
        // HUD display preserves ZWJ; security mode strips ZWJ.
        assertThat(TerminalHudTextSanitizer.sanitize("A\u200DB")).isEqualTo("A\u200DB");
        assertThat(TerminalHudTextSanitizer.sanitizeSecurityText("A\u200DB")).isEqualTo("AB");
        assertThat(TerminalHudTextSanitizer.sanitize(null)).isEmpty();
        assertThat(TerminalHudTextSanitizer.sanitize("")).isEmpty();
    }

    @Test
    public void routesAllFlaggedHudClassesThroughSharedSanitizer() {
        String combined = BIDI_LRM_RLM + UNICODE_TAG + ZWSP_BOM + WJ_SHY + BIDI_EMBED + BIDI_ISO + OSC_CAN;

        // 1. TerminalTelemetrySparklineAndApprovalHud
        assertThat(TerminalTelemetrySparklineAndApprovalHud.sanitizeUntrusted(OSC_CAN)).isEqualTo("PAYLOAD");
        assertThat(TerminalTelemetrySparklineAndApprovalHud.sanitizeUntrusted(DCS_SUB)).isEqualTo("PAYLOAD");
        assertCleanedWithPayload(TerminalTelemetrySparklineAndApprovalHud.sanitizeUntrusted(combined));

        // 2. DashboardDeployAndSourceParityHudFormatter
        assertThat(DashboardDeployAndSourceParityHudFormatter.sanitize(OSC_CAN)).isEqualTo("PAYLOAD");
        assertThat(DashboardDeployAndSourceParityHudFormatter.sanitize(DCS_SUB)).isEqualTo("PAYLOAD");
        assertCleanedWithPayload(DashboardDeployAndSourceParityHudFormatter.sanitize(combined));

        // 3. DuplexVoiceCollaborationHudFrame (field clamps at 12 chars, so test invisibles + OSC+CAN compactly)
        String dup = DuplexVoiceCollaborationHudFrame.formatHudLine(true, 1, OSC_CAN, false, "s", "ok", "m");
        assertThat(dup).contains("PAYLOAD");
        String compactCombined = "\u200E\u200F\uDB40\uDC20\u200B\u200C\uFEFF\u2060\u00AD\u202E\u2066\u2069" + OSC_CAN;
        assertCleanedWithPayload(
                DuplexVoiceCollaborationHudFrame.formatHudLine(true, 1, compactCombined, false, "s", "ok", "m"));

        // 4. McpInterruptCheckpointAndBreakerHudFrame
        String mcp = McpInterruptCheckpointAndBreakerHudFrame.renderHudStrip(1, OSC_CAN, "ok", "a", "b", "c", 120);
        assertThat(mcp).contains("PAYLOAD");
        assertThat(McpInterruptCheckpointAndBreakerHudFrame.renderHudStrip(1, BIDI_EMBED, "ok", "a", "b", "c", 120))
                .doesNotContain("\u202E");

        // 5. MicroGenPtyGrammarAndTurnHudFrame
        assertThat(MicroGenPtyGrammarAndTurnHudFrame.buildHudStrip(OSC_CAN, "ok")).contains("PAYLOAD");
        assertThat(MicroGenPtyGrammarAndTurnHudFrame.buildHudStrip("X" + OSC_CAN, "ok")).contains("PAYLOAD");
        assertThat(MicroGenPtyGrammarAndTurnHudFrame.buildHudStrip(BIDI_EMBED, "ok")).doesNotContain("\u202E");

        // 6. SkillEvaluatorPocketHudFrame
        assertThat(SkillEvaluatorPocketHudFrame.renderStrip(0.5, OSC_CAN, 1, 2, 3, 0.5, 0.5, 0.5, 120))
                .contains("PAYLOAD");
        assertThat(SkillEvaluatorPocketHudFrame.renderStrip(0.5, "X" + OSC_CAN, 1, 2, 3, 0.5, 0.5, 0.5, 120))
                .contains("PAYLOAD");
        assertThat(SkillEvaluatorPocketHudFrame.renderStrip(0.5, BIDI_EMBED, 1, 2, 3, 0.5, 0.5, 0.5, 120))
                .doesNotContain("\u202E");

        // 7. UiUx101PocketHudAndMicrocopyFormatter
        String u101Lrm = UiUx101PocketHudAndMicrocopyFormatter.frontLoadMicrocopy(BIDI_LRM_RLM, 40);
        assertThat(u101Lrm).doesNotContain("\u200E", "\u200F");
        assertThat(UiUx101PocketHudAndMicrocopyFormatter.frontLoadMicrocopy(UNICODE_TAG, 40)).isEqualTo("AB");
        assertThat(UiUx101PocketHudAndMicrocopyFormatter.frontLoadMicrocopy(OSC_CAN, 40)).contains("PAYLOAD");

        // 8. ConsoleRecompVrSoakHudFormatter
        assertCleanedWithPayload(ConsoleRecompVrSoakHudFormatter.sanitizeText(combined));

        // 9. ReleaseShieldAndAnalyzerBudgetHudFrame
        assertCleanedWithPayload(ReleaseShieldAndAnalyzerBudgetHudFrame.strip(combined));

        // 10. WebShotScreeningAndDeterminismHudFrame
        assertCleanedWithPayload(WebShotScreeningAndDeterminismHudFrame.sanitizeToken(combined, "fallback"));

        // 11. BloodshotStudioAndTwinHudFrame
        assertCleanedWithPayload(BloodshotStudioAndTwinHudFrame.sanitizeTerminalTextPreservingZwj(combined));

        // 12. EgyptianVoiceRefinementAndResumeHudFrame
        assertCleanedInFramedOutput(EgyptianVoiceRefinementAndResumeHudFrame.render(combined, 1, 2, 120));

        // 13. KineticStreamAndStatusHudRenderer
        assertCleanedWithPayload(KineticStreamAndStatusHudRenderer.sanitizeSingleLine(combined));

        // 14. SessionBoardingPassHudFormatter
        String boarding = SessionBoardingPassHudFormatter.formatDec2026Frame(
                new SessionBoardingPassHudFormatter.BoardingPass(
                        combined, "pinned", "/ws", 12.0, 8.0, 16.0, 10.0, "#3C8527"),
                120);
        assertCleanedInFramedOutput(boarding);

        // 15. SkillCatalogAndSentinelHudInspector
        assertCleanedWithPayload(SkillCatalogAndSentinelHudInspector.sanitizeHudPayload(combined));

        // 16. UxAuditAndUndoTierPocketHudFormatter
        assertCleanedWithPayload(UxAuditAndUndoTierPocketHudFormatter.formatHudLine(120, 1, 0, 0, 0, combined, false));

        // 17. Dory2ElasticLoopHudFrame
        assertCleanedWithPayload(Dory2ElasticLoopHudFrame.renderHudStrip(120, 2, combined, 70, 2000, true));

        // 18. GroundedLogSpanAuditFrame
        assertCleanedWithPayload(GroundedLogSpanAuditFrame.stripAnsiControlSequences(combined));

        // 19. HarmonyChannelAndNanodollarPocketHudFrame
        String harmony = HarmonyChannelAndNanodollarPocketHudFrame.formatFrame(
                new HarmonyChannelAndNanodollarPocketHudFrame.HudState(
                        HarmonyChannelAndNanodollarPocketHudFrame.HarmonyChannel.FINAL,
                        100L,
                        0.9,
                        1,
                        true,
                        true,
                        combined,
                        HarmonyChannelAndNanodollarPocketHudFrame.COLOR_OK),
                120);
        assertCleanedInFramedOutput(harmony);

        // 20. LastKvConcurrencyAndZoneHudFrame
        String lastKv = LastKvConcurrencyAndZoneHudFrame.formatStrip(
                new LastKvConcurrencyAndZoneHudFrame.ZoneHudSnapshot(
                        1, 2, 1, 1.0, 1000, 4000, false, true, combined));
        assertCleanedWithPayload(lastKv);

        // 21. LongHorizonPipelineHudFormatter
        String longH = LongHorizonPipelineHudFormatter.formatDrawer(
                new LongHorizonPipelineHudFormatter.HudSnapshot(
                        30.0, 30.0, combined, "s", 1000, 4000, 60.0, 80.0, true, true));
        assertCleanedWithPayload(longH);

        // 22. RenderFeedReviewMarkupFrame
        assertCleanedWithPayload(RenderFeedReviewMarkupFrame.sanitizeReviewNote(combined, 120));

        // 23. TerminalMicroInteractionHudAndPaletteController
        var ctl = new TerminalMicroInteractionHudAndPaletteController();
        ctl.pushToast(combined);
        assertCleanedWithPayload(ctl.renderPocketHud(120, 100, true));

        // 24. UnslopPassDagPocketHudFormatter
        String unslop = UnslopPassDagPocketHudFormatter.formatFrame(
                new UnslopPassDagPocketHudFormatter.HudFrameInput(
                        0,
                        7.0,
                        75.0,
                        0.8,
                        List.of(new UnslopPassDagPocketHudFormatter.DiagnosticSummary("T1", combined, "#22C55E"))));
        assertCleanedInFramedOutput(unslop);

        // 25. design/TerminalUnslopHudAndChromeGuardFrame
        assertCleanedWithPayload(TerminalUnslopHudAndChromeGuardFrame.sanitizeTerminalCopy(combined));

        // 26. AaaSubsystemSlaHudFrame
        assertCleanedWithPayload(AaaSubsystemSlaHudFrame.sanitizeTerminalControl(combined));

        // 27. AdaptiveAsciiBannerAndAnsiRoleFrame
        String adaptive = AdaptiveAsciiBannerAndAnsiRoleFrame.clampLineWidthMinusOne(combined, 120);
        assertCleanedWithPayload(adaptive);

        // 28. PbrLookdevTelemetryFrame
        assertCleanedWithPayload(PbrLookdevTelemetryFrame.stripAnsiAndOsc52(combined));

        // 29. DesignMdDriftAndContrastHudFrame
        assertCleanedWithPayload(DesignMdDriftAndContrastHudFrame.wrapAltScreen(combined, false));

        // 30. TerminalSessionHybridRagRecall
        var badge = TerminalSessionHybridRagRecall.scoreSelfRagBadge("a", "a", "a", true);
        String ragHud = TerminalSessionHybridRagRecall.renderPocketHud(
                "T1" + combined + DCS_SUB + C1_CSI + C1_OSC + C1_DCS, badge, 1, 120);
        assertCleanedWithPayload(ragHud);
        String hudMin = TerminalSessionHybridRagRecall.renderPocketHud("T1", badge, 1, 0);
        assertThat(hudMin.length()).isLessThanOrEqualTo(8);
        String hudEmoji = TerminalSessionHybridRagRecall.renderPocketHud(
                "\uD83D\uDE00\uD83D\uDE00\uD83D\uDE00", badge, 1, 10);
        assertThat(Character.isHighSurrogate(hudEmoji.charAt(hudEmoji.length() - 1))).isFalse();
        assertThat(hudEmoji.length()).isLessThanOrEqualTo(10);
    }

    private static void assertCleanedWithPayload(String out) {
        assertThat(out)
                .contains("PAYLOAD")
                .doesNotContain(
                        "\u001B", "\u0018", "\u001A", "title",
                        "\u200B", "\u200C", "\u200E", "\u200F",
                        "\u2060", "\u00AD", "\uFEFF",
                        "\u202E", "\u2066", "\u2069", "\uDB40");
    }

    private static void assertCleanedInFramedOutput(String out) {
        assertThat(out)
                .contains("PAYLOAD")
                .doesNotContain(
                        "\u0018", "\u001A", "title",
                        "\u200B", "\u200C", "\u200E", "\u200F",
                        "\u2060", "\u00AD", "\uFEFF",
                        "\u202E", "\u2066", "\u2069", "\uDB40");
    }
}

// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.server.UxAuditAndUndoTierPocketHudFormatter.ActionRiskTier;
import io.shafthq.chaosterm.server.UxAuditAndUndoTierPocketHudFormatter.UndoOrConfirmPolicy;
import java.nio.charset.StandardCharsets;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

// assert-justified: replacing deprecated org.testng.Assert with AssertJ Assertions for TestNG 7.13.0 -Werror
public class UxAuditAndUndoTierPocketHudFormatterTest {

    @Test
    public void classifiesReversibleAndDestructiveActionTiers() {
        UndoOrConfirmPolicy archive =
                UxAuditAndUndoTierPocketHudFormatter.classifyActionTier(ActionRiskTier.REVERSIBLE_ITEM_ARCHIVE);
        Assertions.assertThat(archive.useUndoToast()).isTrue();
        Assertions.assertThat(archive.requireModalConfirmation()).isFalse();
        Assertions.assertThat(archive.undoWindowMs())
                .isEqualTo(UxAuditAndUndoTierPocketHudFormatter.UNDO_TOAST_WINDOW_MS);

        UndoOrConfirmPolicy reset =
                UxAuditAndUndoTierPocketHudFormatter.classifyActionTier(ActionRiskTier.REVERSIBLE_FILTER_RESET);
        Assertions.assertThat(reset.useUndoToast()).isTrue();
        Assertions.assertThat(reset.requireModalConfirmation()).isFalse();
        Assertions.assertThat(reset.undoWindowMs()).isEqualTo(5_000);

        UndoOrConfirmPolicy kill =
                UxAuditAndUndoTierPocketHudFormatter.classifyActionTier(ActionRiskTier.DESTRUCTIVE_SESSION_KILL);
        Assertions.assertThat(kill.useUndoToast()).isFalse();
        Assertions.assertThat(kill.requireModalConfirmation()).isTrue();
        Assertions.assertThat(kill.undoWindowMs()).isZero();

        UndoOrConfirmPolicy overwrite =
                UxAuditAndUndoTierPocketHudFormatter.classifyActionTier(
                        ActionRiskTier.DESTRUCTIVE_KEY_OR_BACKUP_OVERWRITE);
        Assertions.assertThat(overwrite.useUndoToast()).isFalse();
        Assertions.assertThat(overwrite.requireModalConfirmation()).isTrue();
        Assertions.assertThat(overwrite.undoWindowMs()).isZero();

        Assertions.assertThatThrownBy(() -> UxAuditAndUndoTierPocketHudFormatter.classifyActionTier(null))
                .isInstanceOf(NullPointerException.class);
    }

    @Test
    public void formatsStatusAndScreenTagsWithinColumnBudget() {
        String findAlt = UxAuditAndUndoTierPocketHudFormatter.formatHudLine(36, 0, 2, 1, 2, "T+C+S+F", true);
        Assertions.assertThat(findAlt.length()).isLessThanOrEqualTo(36);
        Assertions.assertThat(findAlt).startsWith("UXE[FIND|ALT]").doesNotContain("\n");

        String errMain = UxAuditAndUndoTierPocketHudFormatter.formatHudLine(28, 0, 0, 0, 1, "SCAN", false);
        Assertions.assertThat(errMain).startsWith("UXE[ERR|MAIN]");
        Assertions.assertThat(errMain.length()).isLessThanOrEqualTo(28);

        String okMain = UxAuditAndUndoTierPocketHudFormatter.formatHudLine(48, 0, 0, 0, 0, "CLEAN", false);
        Assertions.assertThat(okMain).startsWith("UXE[OK|MAIN]").endsWith("CLEAN");
    }

    @Test
    public void rejectsNegativeCountsAndGuardsExtremeColumns() {
        Assertions.assertThatThrownBy(
                        () -> UxAuditAndUndoTierPocketHudFormatter.formatHudLine(40, -1, 0, 0, 0, "TCSF", false))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(
                        () -> UxAuditAndUndoTierPocketHudFormatter.formatHudLine(40, 0, -1, 0, 0, "TCSF", false))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(
                        () -> UxAuditAndUndoTierPocketHudFormatter.formatHudLine(40, 0, 0, -1, 0, "TCSF", false))
                .isInstanceOf(IllegalArgumentException.class);

        String minLine = UxAuditAndUndoTierPocketHudFormatter.formatHudLine(
                Integer.MIN_VALUE, 1, 2, 3, 2, "LONG_AXES_SUMMARY_TEXT", true);
        Assertions.assertThat(minLine.length())
                .isLessThanOrEqualTo(UxAuditAndUndoTierPocketHudFormatter.MIN_COLUMNS);

        String maxLine = UxAuditAndUndoTierPocketHudFormatter.formatHudLine(
                Integer.MAX_VALUE, 1, 2, 3, 2, "A".repeat(400), true);
        Assertions.assertThat(maxLine.length())
                .isLessThanOrEqualTo(UxAuditAndUndoTierPocketHudFormatter.MAX_COLUMNS);
        Assertions.assertThat(maxLine.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(UxAuditAndUndoTierPocketHudFormatter.MAX_HUD_BYTES);
    }

    @Test
    public void stripsAnsiOscDcsBidiSeparatorsAndSparkles() {
        String dirty = "\u001B[31m\u009B32m\u001B]52;c;bad\u0007\u009D52;c;x\u009C"
                + "\u001BP1$r\u001B\\\u001B_a\u001B\\\u001B^p\u001B\\\u001BXs\u001B\\"
                + "\u0090d\u009C\u0098s\u009C\u009Ep\u009C\u009Fa\u009C"
                + "\u202E\u2066\u061C\u2028\u2029\u2728\u2726\u2727\u2B50"
                + "T+C\n\r\u007F";
        String clean = UxAuditAndUndoTierPocketHudFormatter.formatHudLine(64, 0, 0, 0, 0, dirty, false);
        Assertions.assertThat(clean).isEqualTo("UXE[OK|MAIN] P0:0 P1:0 W:0 T+C");

        String onlyJunk = "\u001B[31m\u001B]0;title\u0007\u202E\u2728\u0007";
        String fallback = UxAuditAndUndoTierPocketHudFormatter.formatHudLine(64, 0, 0, 0, 0, onlyJunk, false);
        Assertions.assertThat(fallback).isEqualTo("UXE[OK|MAIN] P0:0 P1:0 W:0 TCSF");
    }

    @Test
    public void avoidsSplittingSurrogatePairsOrTrailingZwj() {
        String prefix = "UXE[OK|MAIN] P0:0 P1:0 W:0 ";
        String axes = "AB\uD83D\uDE00\u200D\uD83D\uDE01";
        int cutAtZwj = prefix.length() + 5;
        String line = UxAuditAndUndoTierPocketHudFormatter.formatHudLine(cutAtZwj, 0, 0, 0, 0, axes, false);
        Assertions.assertThat(line).doesNotEndWith("\u200D").isEqualTo(prefix + "AB\uD83D\uDE00");
        Assertions.assertThat(Character.isHighSurrogate(line.charAt(line.length() - 1))).isFalse();

        String shortZwj = UxAuditAndUndoTierPocketHudFormatter.formatHudLine(64, 0, 0, 0, 0, "T+C\u200D", false);
        Assertions.assertThat(shortZwj).isEqualTo(prefix + "T+C").doesNotEndWith("\u200D");
    }
}

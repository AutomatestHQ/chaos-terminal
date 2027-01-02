package io.shafthq.chaosterm.android;

import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Pure-JVM unit tests for primary key strip fading edges (CT-T3-01) and single-primary-cursor
 * coordination between the composer caret and terminal block cursor (CT-T3-02).
 */
public final class TerminalKeyDockCursorStateTest {

    @Test
    public void primaryStripFadingEdgeSuppressesBoundaryFadeAndUsesCompactPadding() {
        Assertions.assertThat(TerminalKeyDockController.computeFadingEdgeStrength(false))
                .isEqualTo(0f);
        Assertions.assertThat(TerminalKeyDockController.computeFadingEdgeStrength(true))
                .isEqualTo(1f);
        Assertions.assertThat(TerminalKeyDockController.PRIMARY_STRIP_FADING_EDGE_DP)
                .isBetween(6, 10);
        Assertions.assertThat(TerminalKeyDockController.PRIMARY_STRIP_END_PADDING_DP)
                .isBetween(12, 16);
    }

    @Test
    public void composerCaretHiddenWhenRawUnfocusedOrIdleLineMode() {
        for (boolean ime : new boolean[] {false, true}) {
            for (boolean draft : new boolean[] {false, true}) {
                for (boolean focus : new boolean[] {false, true}) {
                    Assertions.assertThat(
                                    TerminalKeyDockController.shouldShowComposerCaret(
                                            true, ime, draft, focus))
                            .isFalse();
                }
            }
        }
        for (boolean ime : new boolean[] {false, true}) {
            for (boolean draft : new boolean[] {false, true}) {
                Assertions.assertThat(
                                TerminalKeyDockController.shouldShowComposerCaret(
                                        false, ime, draft, false))
                        .isFalse();
            }
        }
        Assertions.assertThat(
                        TerminalKeyDockController.shouldShowComposerCaret(false, false, false, true))
                .isFalse();
        Assertions.assertThat(
                        TerminalKeyDockController.shouldShowComposerCaret(false, true, false, true))
                .isTrue();
        Assertions.assertThat(
                        TerminalKeyDockController.shouldShowComposerCaret(false, false, true, true))
                .isTrue();
        Assertions.assertThat(
                        TerminalKeyDockController.shouldShowComposerCaret(false, true, true, true))
                .isTrue();
    }

    @Test
    public void terminalBlockCursorDimsOnlyWhenComposerCaretIsActive() {
        int solidGarnet = ThemePalette.DARK.cursorBg;
        Assertions.assertThat(TerminalSessionAdapter.resolveCursorBgColor(solidGarnet, false))
                .isEqualTo(solidGarnet);
        int dimmed = TerminalSessionAdapter.resolveCursorBgColor(solidGarnet, true);
        Assertions.assertThat(dimmed & 0x00FFFFFF).isEqualTo(solidGarnet & 0x00FFFFFF);
        Assertions.assertThat((dimmed >>> 24) & 0xFF)
                .isEqualTo(TerminalSessionAdapter.COMPOSER_ACTIVE_CURSOR_ALPHA);
        Assertions.assertThat((dimmed >>> 24) & 0xFF).isBetween(90, 105);
    }
}

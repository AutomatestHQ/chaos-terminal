package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.chaosterm.core.TerminalCopyFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Pure-JVM TestNG regression suite verifying coherent viewport snapshot locking, anchor
 * re-alignment after scrollback ring shifts, scrolled-up visible-viewport seeding, and dynamic
 * primary CTA label parity across copy modes.
 */
public final class MultiLineCopySnapshotAlignmentTest {

    private static StyledLine line(long id, String text) {
        return TerminalCopyFormatter.plainStyledLine(id, text, false);
    }

    @Test
    public void viewportAlignedSnapshotPrefersCommittedLinesOverDriftedLiveBuffer() {
        List<StyledLine> committed = new ArrayList<>(2352);
        for (int i = 0; i < 2352; i++) {
            committed.add(line(i + 1L, "row-" + i));
        }
        committed.set(2214, line(2215L, "   git -C"));

        List<StyledLine> live = new ArrayList<>(2285);
        for (int i = 0; i < 2285; i++) {
            live.add(line(i + 68L, "live-" + i));
        }
        live.set(2214, line(2282L, "   SSO/SAML/OIDC, SSH/Sigstore commit signing,"));

        TerminalCopySheetController.ViewportAlignedSnapshot snap =
                TerminalCopySheetController.resolveAlignedSnapshot(
                        "sid-1", "sid-1", committed, live, "   git -C", 2214);
        Assert.assertEquals(snap.sessionId, "sid-1");
        Assert.assertEquals(snap.totalCount(), 2352);
        Assert.assertEquals(snap.resolvedAnchor, 2214);
        Assert.assertEquals(snap.lines.get(2214).plainText(), "   git -C");

        // Falls back to live buffer if committed session ID differs or committed list is empty.
        TerminalCopySheetController.ViewportAlignedSnapshot switched =
                TerminalCopySheetController.resolveAlignedSnapshot(
                        "sid-2", "sid-1", committed, live, "   SSO/SAML/OIDC, SSH/Sigstore commit signing,", 2214);
        Assert.assertEquals(switched.totalCount(), 2285);
        Assert.assertEquals(switched.resolvedAnchor, 2214);

        TerminalCopySheetController.ViewportAlignedSnapshot emptyCommitted =
                TerminalCopySheetController.resolveAlignedSnapshot(
                        "sid-1", "sid-1", Collections.emptyList(), live, null, -1);
        Assert.assertEquals(emptyCommitted.totalCount(), 2285);
        Assert.assertEquals(emptyCommitted.resolvedAnchor, -1);
    }

    @Test
    public void reanchorByExpectedTextRecoversShiftedRowAndStripsAnsi() {
        List<StyledLine> shifted = new ArrayList<>(2285);
        for (int i = 0; i < 2285; i++) {
            shifted.add(line(i + 1L, "other-" + i));
        }
        shifted.set(
                2147,
                line(2148L, "\u001B[36m\u009B31m\u001B]8;;https://example.com\u0007   git -C\u001B]8;;\u0007\u001B[0m"));

        Assert.assertEquals(
                TerminalCopySheetController.reanchorByExpectedText(shifted, 2214, "   git -C"),
                2147);
        Assert.assertEquals(
                TerminalCopySheetController.reanchorByExpectedText(shifted, 2214, "not-present"),
                2214);
        Assert.assertEquals(
                TerminalCopySheetController.reanchorByExpectedText(shifted, 99999, "   "),
                2284);
        Assert.assertEquals(
                TerminalCopySheetController.reanchorByExpectedText(
                        Collections.emptyList(), 5, "git"),
                -1);
    }

    @Test
    public void resolveInitialMultiLineRangeSeedsViewportWhenScrolledUpFromTopBar() {
        List<StyledLine> lines =
                List.of(
                        line(1L, "first"),
                        line(2L, "second"),
                        line(3L, "third"),
                        line(4L, "1. Repo status:"),
                        line(5L, "   git -C"),
                        line(6L, "   /home/dev/projects/chaos-engine"),
                        line(7L, "   status"));

        int[] scrolledUpRange =
                TerminalCopySheetController.resolveInitialMultiLineRange(
                        lines, -1, 80, true, 1, 3);
        Assert.assertEquals(scrolledUpRange, new int[] {1, 3});

        int[] atBottomRange =
                TerminalCopySheetController.resolveInitialMultiLineRange(
                        lines, -1, 80, false, 1, 3);
        Assert.assertEquals(atBottomRange, new int[] {4, 6});
    }

    @Test
    public void primaryCtaLabelMatchesEveryCopyMode() {
        Assert.assertEquals(
                TerminalCopySheetController.primaryCtaLabelForMode(
                        TerminalCopyFormatter.Mode.SINGLE_LINE),
                "📋 Copy without line breaks");
        Assert.assertEquals(
                TerminalCopySheetController.primaryCtaLabelForMode(
                        TerminalCopyFormatter.Mode.SMART_MULTILINE),
                "📋 Copy smart multiline");
        Assert.assertEquals(
                TerminalCopySheetController.primaryCtaLabelForMode(
                        TerminalCopyFormatter.Mode.PRESERVE_LINE_BREAKS),
                "📋 Copy preserving line breaks");
    }
}

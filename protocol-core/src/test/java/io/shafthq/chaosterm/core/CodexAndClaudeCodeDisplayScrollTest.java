package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.chaosterm.core.TerminalScrollController.Mode;
import io.shafthq.chaosterm.core.TerminalScrollController.ScrollAction;
import io.shafthq.chaosterm.core.TerminalScrollController.ScrollAnchor;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Golden ANSI stream, DEC mode bootstrap, synchronized output (?2026h/?2026l), primary-screen
 * inline TUI redraw preservation, local host URI, and iOS contract tests for Codex CLI &amp;
 * Claude Code display/scroll parity (#274, #275).
 */
public final class CodexAndClaudeCodeDisplayScrollTest {

    @Test
    public void syncOutput2026TimeoutAutoExpiresAndAllowsFreshSyncFrame() {
        AtomicLong clockNs = new AtomicLong(1_000_000_000L);
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(2_000);
        buf.setNanoClock(clockNs::get);
        buf.resize(80, 24);
        buf.appendAnsi("Initial line 1\r\nInitial line 2\r\n");

        buf.appendAnsi("\u001B[?2026h\u001B[2J\u001B[HPartial frame...");
        Assert.assertTrue(buf.isSyncOutputActive());
        List<StyledLine> frozen = buf.snapshotLines(true);
        Assert.assertTrue(
                frozen.stream().anyMatch(l -> l.plainText().contains("Initial line 1")),
                "Active ?2026h must serve frozen pre-sync frame");

        // Advance past bounded SYNC_OUTPUT_TIMEOUT_NANOS without ?2026l
        clockNs.addAndGet(AnsiTerminalBuffer.SYNC_OUTPUT_TIMEOUT_NANOS + 5_000_000L);
        Assert.assertFalse(buf.isSyncOutputActive(), "?2026h must auto-expire after timeout");
        List<StyledLine> unfrozen = buf.snapshotLines(true);
        Assert.assertTrue(
                unfrozen.stream().anyMatch(l -> l.plainText().contains("Partial frame...")),
                "Timed-out ?2026h must reveal updated live screen");

        // Fresh ?2026h after timeout snapshots current state and commits cleanly on ?2026l
        buf.appendAnsi("\u001B[?2026h\r\nCommitted Claude Code turn\u001B[?2026l");
        Assert.assertFalse(buf.isSyncOutputActive());
        List<StyledLine> committed = buf.snapshotLines(true);
        Assert.assertTrue(
                committed.stream().anyMatch(l -> l.plainText().contains("Committed Claude Code turn")));
    }

    @Test
    public void primaryScreenInlineTuiRedrawPreservesScrollbackAndUserBrowsedUpAnchor() {
        AtomicLong clockNs = new AtomicLong(10_000_000_000L);
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(4_000);
        buf.setNanoClock(clockNs::get);
        buf.resize(80, 20);

        // Emit 40 lines of history so 20+ lines sit in scrollback
        StringBuilder hist = new StringBuilder();
        for (int i = 1; i <= 40; i++) {
            hist.append("LOG-LINE-").append(i).append(" output payload\r\n");
        }
        // Inline Codex/Claude bottom 4-line status/composer panel on primary screen
        hist.append("╭──────────────────────────────────────╮\r\n")
                .append("│ Codex CLI · Working (1s)             │\r\n")
                .append("│ ❯ refactor protocol-core             │\r\n")
                .append("╰──────────────────────────────────────╯");
        buf.appendAnsi(hist.toString());

        List<StyledLine> before = buf.snapshotLines(true);
        int historyBefore = countLinesContaining(before, "LOG-LINE-10");
        Assert.assertEquals(historyBefore, 1);

        // User scrolls up to read LOG-LINE-10
        TerminalScrollController ctrl = new TerminalScrollController();
        ctrl.onTouchDown();
        ctrl.onTouchDragUpPastSlop(true);
        ctrl.onGestureScrollObserved(false);
        ctrl.onGestureEndedBeforeFlush(false);
        Assert.assertEquals(ctrl.mode(), Mode.USER_BROWSED_UP);

        int anchorPos = findLineIndexContaining(before, "LOG-LINE-10");
        Assert.assertTrue(anchorPos >= 0);
        ScrollAnchor anchor = TerminalScrollController.captureAnchor(before, anchorPos, -4);
        ctrl.setScrollAnchor(anchor);

        // Simulate 15 rapid inline primary-screen redraws (CSI ?2026h + CSI 3 A + CR + CSI 0 J + redraw + CSI ?2026l)
        for (int tick = 2; tick <= 16; tick++) {
            clockNs.addAndGet(50_000_000L);
            String frame =
                    "\u001B[?2026h\u001B[3A\r\u001B[0J"
                            + "╭──────────────────────────────────────╮\r\n"
                            + "│ Codex CLI · Working (" + tick + "s)            │\r\n"
                            + "│ ❯ refactor protocol-core             │\r\n"
                            + "╰──────────────────────────────────────╯"
                            + "\u001B[?2026l";
            buf.appendAnsi(frame);
            List<StyledLine> after = buf.snapshotLines(true);
            int netAdded = after.size() - before.size();
            ScrollAction action = ctrl.onOutputSnapshotCommitted(netAdded, false);
            Assert.assertEquals(
                    action,
                    ScrollAction.RESTORE_ANCHOR,
                    "Inline primary redraw must never jump USER_BROWSED_UP viewport to bottom");
            Assert.assertEquals(ctrl.mode(), Mode.USER_BROWSED_UP);

            int resolvedIdx = TerminalScrollController.resolveAnchoredIndex(after, anchor);
            Assert.assertTrue(
                    after.get(resolvedIdx).plainText().contains("LOG-LINE-10"),
                    "Scroll anchor must remain locked on LOG-LINE-10 during inline redraw tick " + tick);
            Assert.assertEquals(
                    countLinesContaining(after, "LOG-LINE-10"),
                    1,
                    "Inline redraw must not duplicate scrollback lines");
            Assert.assertEquals(
                    countLinesContaining(after, "Codex CLI · Working"),
                    1,
                    "Inline status panel must redraw in place without duplicating into scrollback");
        }
    }

    @Test
    public void midSessionTmuxModeBootstrapEmitsAllSixDecModesAndIdempotency() {
        String tmuxOut = "1\t1\t1\t1\t0\t2.1.76";
        AnsiTerminalBuffer empty = new AnsiTerminalBuffer(500);
        byte[] bootstrap = TmuxScrollAndResizeProtocol.synthesizeTmuxModeBootstrapAnsi(tmuxOut, empty);
        String ansi = new String(bootstrap, StandardCharsets.US_ASCII);
        Assert.assertTrue(ansi.contains("\u001B[?1049h"), ansi);
        Assert.assertTrue(ansi.contains("\u001B[?1002h"), ansi);
        Assert.assertTrue(ansi.contains("\u001B[?1006h"), ansi);
        Assert.assertTrue(ansi.contains("\u001B[?1h"), ansi);
        Assert.assertTrue(ansi.contains("\u001B[?2004h"), ansi);
        Assert.assertTrue(ansi.contains("\u001B[?25l"), ansi);

        // Apply bootstrap to buffer -> second call must be idempotent (0 bytes)
        empty.appendAnsi(ansi);
        Assert.assertTrue(empty.isInAltScreen());
        Assert.assertEquals(empty.mouseTrackingMode(), 1002);
        Assert.assertTrue(empty.sgrMouseEncoding());
        Assert.assertTrue(empty.applicationCursorKeys());
        Assert.assertTrue(empty.bracketedPasteMode());
        Assert.assertFalse(empty.cursorVisible());

        byte[] second = TmuxScrollAndResizeProtocol.synthesizeTmuxModeBootstrapAnsi(tmuxOut, empty);
        Assert.assertEquals(second.length, 0, "Bootstrap must be idempotent once modes are active");
    }

    @Test
    public void bracketedPasteMatcherCoversCodexClaudeNodeAndSemverBinaries() {
        Assert.assertTrue(TmuxScrollAndResizeProtocol.isBracketedPasteCandidateCommand("codex"));
        Assert.assertTrue(TmuxScrollAndResizeProtocol.isBracketedPasteCandidateCommand("codex-cli"));
        Assert.assertTrue(TmuxScrollAndResizeProtocol.isBracketedPasteCandidateCommand("claude"));
        Assert.assertTrue(TmuxScrollAndResizeProtocol.isBracketedPasteCandidateCommand("claude-code"));
        Assert.assertTrue(TmuxScrollAndResizeProtocol.isBracketedPasteCandidateCommand("node"));
        Assert.assertTrue(TmuxScrollAndResizeProtocol.isBracketedPasteCandidateCommand("/usr/local/bin/2.1.76"));
        Assert.assertTrue(TmuxScrollAndResizeProtocol.isBracketedPasteCandidateCommand("1.0.33-beta.1"));
        Assert.assertFalse(TmuxScrollAndResizeProtocol.isBracketedPasteCandidateCommand("copilot-language-server"));
        Assert.assertFalse(TmuxScrollAndResizeProtocol.isBracketedPasteCandidateCommand("cat"));
    }

    @Test
    public void touchScrollRoutingCoversPrimaryScreenMouseTrackingAndAltScreen() {
        // Primary-screen inline TUI with DEC mouse tracking enabled -> route to SGR/X10 wheel
        Assert.assertTrue(AltScreenTouchScrollEngine.shouldRouteTouchScrollToTerminal(false, 1002, false));
        Assert.assertTrue(AltScreenTouchScrollEngine.shouldRouteTouchScrollToTerminal(false, 1000, false));
        // Alt-screen with mouse tracking or ?1007h alternate scroll -> route to terminal
        Assert.assertTrue(AltScreenTouchScrollEngine.shouldRouteTouchScrollToTerminal(true, 1002, false));
        Assert.assertTrue(AltScreenTouchScrollEngine.shouldRouteTouchScrollToTerminal(true, 0, true));
        // Plain primary shell without mouse tracking -> native scrollback ListView
        Assert.assertFalse(AltScreenTouchScrollEngine.shouldRouteTouchScrollToTerminal(false, 0, false));
        Assert.assertFalse(AltScreenTouchScrollEngine.shouldRouteTouchScrollToTerminal(false, 0, true));
    }

    @Test
    public void localAndConnectDeepLinksAndIosLocalDescriptorValidateFailClosed() {
        DeepLinkReviewUriValidator.LocalLink local =
                DeepLinkReviewUriValidator.parseLocal("chaosterm://local?cwd=/tmp&label=Shell");
        Assert.assertEquals(local.cwd(), "/tmp");
        Assert.assertEquals(local.label(), "Shell");
        Assert.assertTrue(DeepLinkReviewUriValidator.isLocalUri("chaosterm://local"));
        Assert.assertFalse(DeepLinkReviewUriValidator.isLocalUri("chaosterm://local?cwd=/tmp/../etc"));
        Assert.assertFalse(DeepLinkReviewUriValidator.isLocalUri("chaosterm://local#frag"));

        String spki = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        DeepLinkReviewUriValidator.ConnectLink connect =
                DeepLinkReviewUriValidator.parseConnect(
                        "chaosterm://connect?host=192.168.1.42&port=9443&spki="
                                + spki
                                + "&name=Workstation&os=linux");
        Assert.assertEquals(connect.host(), "192.168.1.42");
        Assert.assertEquals(connect.port(), 9443);
        Assert.assertEquals(connect.serverSpkiSha256Hex(), spki);
        Assert.assertEquals(connect.osFamily(), "linux");
        Assert.assertFalse(
                DeepLinkReviewUriValidator.isConnectUri("chaosterm://connect?host=0.0.0.0&spki=" + spki));

        AppleSwiftTermClientContract.LocalHostTerminalDescriptor iosLocal =
                AppleSwiftTermClientContract.iosLocalHostDescriptor();
        Assert.assertTrue(AppleSwiftTermClientContract.validateLocalHostDescriptor(iosLocal));
        Assert.assertEquals(iosLocal.endpointUri(), "local://host");
        Assert.assertEquals(iosLocal.deepLinkUri(), "chaosterm://local");
        Assert.assertEquals(iosLocal.badge(), "LOCAL");
        Assert.assertTrue(iosLocal.offlineCapable());
        Assert.assertFalse(iosLocal.requiresRemoteAuth());
        Assert.assertTrue(AppleSwiftTermClientContract.isLocalHostUri("local://host"));
        Assert.assertTrue(AppleSwiftTermClientContract.isLocalHostUri("chaosterm://local"));
    }

    private static int countLinesContaining(List<StyledLine> lines, String needle) {
        int count = 0;
        for (StyledLine line : lines) {
            if (line.plainText().contains(needle)) {
                count++;
            }
        }
        return count;
    }

    private static int findLineIndexContaining(List<StyledLine> lines, String needle) {
        for (int i = 0; i < lines.size(); i++) {
            if (lines.get(i).plainText().contains(needle)) {
                return i;
            }
        }
        return -1;
    }
}

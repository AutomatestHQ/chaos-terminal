package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.chaosterm.core.TerminalScrollController.Mode;
import io.shafthq.chaosterm.core.TerminalScrollController.ScrollAction;
import io.shafthq.chaosterm.core.TerminalScrollController.ScrollAnchor;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import org.assertj.core.api.Assertions;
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
        Assertions.assertThat(buf.isSyncOutputActive()).isTrue();
        List<StyledLine> frozen = buf.snapshotLines(true);
        Assertions.assertThat(frozen.stream().anyMatch(l -> l.plainText().contains("Initial line 1"))).as("%s", "Active ?2026h must serve frozen pre-sync frame").isTrue();

        // Advance past bounded SYNC_OUTPUT_TIMEOUT_NANOS without ?2026l
        clockNs.addAndGet(AnsiTerminalBuffer.SYNC_OUTPUT_TIMEOUT_NANOS + 5_000_000L);
        Assertions.assertThat(buf.isSyncOutputActive()).as("%s", "?2026h must auto-expire after timeout").isFalse();
        List<StyledLine> unfrozen = buf.snapshotLines(true);
        Assertions.assertThat(unfrozen.stream().anyMatch(l -> l.plainText().contains("Partial frame..."))).as("%s", "Timed-out ?2026h must reveal updated live screen").isTrue();

        // Fresh ?2026h after timeout snapshots current state and commits cleanly on ?2026l
        buf.appendAnsi("\u001B[?2026h\r\nCommitted Claude Code turn\u001B[?2026l");
        Assertions.assertThat(buf.isSyncOutputActive()).isFalse();
        List<StyledLine> committed = buf.snapshotLines(true);
        Assertions.assertThat(committed.stream().anyMatch(l -> l.plainText().contains("Committed Claude Code turn"))).isTrue();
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
        Assertions.assertThat(historyBefore).isEqualTo(1);

        // User scrolls up to read LOG-LINE-10
        TerminalScrollController ctrl = new TerminalScrollController();
        ctrl.onTouchDown();
        ctrl.onTouchDragUpPastSlop(true);
        ctrl.onGestureScrollObserved(false);
        ctrl.onGestureEndedBeforeFlush(false);
        Assertions.assertThat(ctrl.mode()).isEqualTo(Mode.USER_BROWSED_UP);

        int anchorPos = findLineIndexContaining(before, "LOG-LINE-10");
        Assertions.assertThat(anchorPos >= 0).isTrue();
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
            Assertions.assertThat(action).as("%s", "Inline primary redraw must never jump USER_BROWSED_UP viewport to bottom").isEqualTo(ScrollAction.RESTORE_ANCHOR);
            Assertions.assertThat(ctrl.mode()).isEqualTo(Mode.USER_BROWSED_UP);

            int resolvedIdx = TerminalScrollController.resolveAnchoredIndex(after, anchor);
            Assertions.assertThat(after.get(resolvedIdx).plainText().contains("LOG-LINE-10")).as("%s", "Scroll anchor must remain locked on LOG-LINE-10 during inline redraw tick " + tick).isTrue();
            Assertions.assertThat(countLinesContaining(after, "LOG-LINE-10")).as("%s", "Inline redraw must not duplicate scrollback lines").isEqualTo(1);
            Assertions.assertThat(countLinesContaining(after, "Codex CLI · Working")).as("%s", "Inline status panel must redraw in place without duplicating into scrollback").isEqualTo(1);
        }
    }

    @Test
    public void midSessionTmuxModeBootstrapEmitsAllSixDecModesAndIdempotency() {
        String tmuxOut = "1\t1\t1\t1\t0\t2.1.76";
        AnsiTerminalBuffer empty = new AnsiTerminalBuffer(500);
        byte[] bootstrap = TmuxScrollAndResizeProtocol.synthesizeTmuxModeBootstrapAnsi(tmuxOut, empty);
        String ansi = new String(bootstrap, StandardCharsets.US_ASCII);
        Assertions.assertThat(ansi.contains("\u001B[?1049h")).as("%s", ansi).isTrue();
        Assertions.assertThat(ansi.contains("\u001B[?1002h")).as("%s", ansi).isTrue();
        Assertions.assertThat(ansi.contains("\u001B[?1006h")).as("%s", ansi).isTrue();
        Assertions.assertThat(ansi.contains("\u001B[?1h")).as("%s", ansi).isTrue();
        Assertions.assertThat(ansi.contains("\u001B[?2004h")).as("%s", ansi).isTrue();
        Assertions.assertThat(ansi.contains("\u001B[?25l")).as("%s", ansi).isTrue();

        // Apply bootstrap to buffer -> second call must be idempotent (0 bytes)
        empty.appendAnsi(ansi);
        Assertions.assertThat(empty.isInAltScreen()).isTrue();
        Assertions.assertThat(empty.mouseTrackingMode()).isEqualTo(1002);
        Assertions.assertThat(empty.sgrMouseEncoding()).isTrue();
        Assertions.assertThat(empty.applicationCursorKeys()).isTrue();
        Assertions.assertThat(empty.bracketedPasteMode()).isTrue();
        Assertions.assertThat(empty.cursorVisible()).isFalse();

        byte[] second = TmuxScrollAndResizeProtocol.synthesizeTmuxModeBootstrapAnsi(tmuxOut, empty);
        Assertions.assertThat(second.length).as("%s", "Bootstrap must be idempotent once modes are active").isEqualTo(0);
    }

    @Test
    public void bracketedPasteMatcherCoversCodexClaudeNodeAndSemverBinaries() {
        Assertions.assertThat(TmuxScrollAndResizeProtocol.isBracketedPasteCandidateCommand("codex")).isTrue();
        Assertions.assertThat(TmuxScrollAndResizeProtocol.isBracketedPasteCandidateCommand("codex-cli")).isTrue();
        Assertions.assertThat(TmuxScrollAndResizeProtocol.isBracketedPasteCandidateCommand("claude")).isTrue();
        Assertions.assertThat(TmuxScrollAndResizeProtocol.isBracketedPasteCandidateCommand("claude-code")).isTrue();
        Assertions.assertThat(TmuxScrollAndResizeProtocol.isBracketedPasteCandidateCommand("node")).isTrue();
        Assertions.assertThat(TmuxScrollAndResizeProtocol.isBracketedPasteCandidateCommand("/usr/local/bin/2.1.76")).isTrue();
        Assertions.assertThat(TmuxScrollAndResizeProtocol.isBracketedPasteCandidateCommand("1.0.33-beta.1")).isTrue();
        Assertions.assertThat(TmuxScrollAndResizeProtocol.isBracketedPasteCandidateCommand("copilot-language-server")).isFalse();
        Assertions.assertThat(TmuxScrollAndResizeProtocol.isBracketedPasteCandidateCommand("cat")).isFalse();
    }

    @Test
    public void touchScrollRoutingCoversPrimaryScreenMouseTrackingAndAltScreen() {
        // Primary-screen inline TUI with DEC mouse tracking enabled -> route to SGR/X10 wheel
        Assertions.assertThat(AltScreenTouchScrollEngine.shouldRouteTouchScrollToTerminal(false, 1002, false)).isTrue();
        Assertions.assertThat(AltScreenTouchScrollEngine.shouldRouteTouchScrollToTerminal(false, 1000, false)).isTrue();
        // Alt-screen with mouse tracking or ?1007h alternate scroll -> route to terminal
        Assertions.assertThat(AltScreenTouchScrollEngine.shouldRouteTouchScrollToTerminal(true, 1002, false)).isTrue();
        Assertions.assertThat(AltScreenTouchScrollEngine.shouldRouteTouchScrollToTerminal(true, 0, true)).isTrue();
        // Plain primary shell without mouse tracking -> native scrollback ListView
        Assertions.assertThat(AltScreenTouchScrollEngine.shouldRouteTouchScrollToTerminal(false, 0, false)).isFalse();
        Assertions.assertThat(AltScreenTouchScrollEngine.shouldRouteTouchScrollToTerminal(false, 0, true)).isFalse();
    }

    @Test
    public void localAndConnectDeepLinksAndIosLocalDescriptorValidateFailClosed() {
        DeepLinkReviewUriValidator.LocalLink local =
                DeepLinkReviewUriValidator.parseLocal("chaosterm://local?cwd=/tmp&label=Shell");
        Assertions.assertThat(local.cwd()).isEqualTo("/tmp");
        Assertions.assertThat(local.label()).isEqualTo("Shell");
        Assertions.assertThat(DeepLinkReviewUriValidator.isLocalUri("chaosterm://local")).isTrue();
        Assertions.assertThat(DeepLinkReviewUriValidator.isLocalUri("chaosterm://local?cwd=/tmp/../etc")).isFalse();
        Assertions.assertThat(DeepLinkReviewUriValidator.isLocalUri("chaosterm://local#frag")).isFalse();

        String spki = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        DeepLinkReviewUriValidator.ConnectLink connect =
                DeepLinkReviewUriValidator.parseConnect(
                        "chaosterm://connect?host=192.168.1.42&port=9443&spki="
                                + spki
                                + "&name=Workstation&os=linux");
        Assertions.assertThat(connect.host()).isEqualTo("192.168.1.42");
        Assertions.assertThat(connect.port()).isEqualTo(9443);
        Assertions.assertThat(connect.serverSpkiSha256Hex()).isEqualTo(spki);
        Assertions.assertThat(connect.osFamily()).isEqualTo("linux");
        Assertions.assertThat(DeepLinkReviewUriValidator.isConnectUri("chaosterm://connect?host=0.0.0.0&spki=" + spki)).isFalse();

        AppleSwiftTermClientContract.LocalHostTerminalDescriptor iosLocal =
                AppleSwiftTermClientContract.iosLocalHostDescriptor();
        Assertions.assertThat(AppleSwiftTermClientContract.validateLocalHostDescriptor(iosLocal)).isTrue();
        Assertions.assertThat(iosLocal.endpointUri()).isEqualTo("local://host");
        Assertions.assertThat(iosLocal.deepLinkUri()).isEqualTo("chaosterm://local");
        Assertions.assertThat(iosLocal.badge()).isEqualTo("LOCAL");
        Assertions.assertThat(iosLocal.offlineCapable()).isTrue();
        Assertions.assertThat(iosLocal.requiresRemoteAuth()).isFalse();
        Assertions.assertThat(AppleSwiftTermClientContract.isLocalHostUri("local://host")).isTrue();
        Assertions.assertThat(AppleSwiftTermClientContract.isLocalHostUri("chaosterm://local")).isTrue();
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

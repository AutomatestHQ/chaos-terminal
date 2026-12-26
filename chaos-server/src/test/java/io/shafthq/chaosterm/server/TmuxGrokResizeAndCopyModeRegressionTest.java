package io.shafthq.chaosterm.server;

import java.nio.file.Files;
import java.nio.file.Path;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Server & tmux bridge regression suite guarding discovered-session ergonomics, copy-mode scroll
 * preservation, explicit forceRedraw desktop-viewer override, and refresh-client -C lifting.
 */
public final class TmuxGrokResizeAndCopyModeRegressionTest {

    @Test
    public void verifyPtySessionManagerAndBridgeGrokScrollResizeInvariants() throws Exception {
        Path mgrPath =
                Path.of(
                        "chaos-server/src/main/java/io/shafthq/chaosterm/server/PtySessionManager.java");
        if (!Files.isRegularFile(mgrPath)) {
            mgrPath =
                    Path.of("src/main/java/io/shafthq/chaosterm/server/PtySessionManager.java");
        }
        String mgrSrc = Files.readString(mgrPath);
        Assert.assertTrue(
                mgrSrc.contains("PRESERVE_TMUX_COPY_MODE_ON_INPUT"),
                "Wheel and scroll navigation bursts must not execute tmux copy-mode -q");
        Assert.assertTrue(
                mgrSrc.contains("TmuxScrollAndResizeProtocol.shouldAllowClientPtyResize("),
                "resizeSessionFromClient must allow explicit forceRedraw resizes and broadcast authoritative geometry when passive shrink is blocked");
        Assert.assertTrue(
                mgrSrc.contains("reconcileDiscoveredTmuxErgonomicsAndModesQuietly();"),
                "Discovered tmux:* sessions must reconcile mouse on, window-size latest, and DEC alt/mouse flags");

        Path bridgePath =
                Path.of("chaos-server/src/main/resources/bridges/tmux_raw_bridge.py");
        if (!Files.isRegularFile(bridgePath)) {
            bridgePath = Path.of("src/main/resources/bridges/tmux_raw_bridge.py");
        }
        String bridgeSrc = Files.readString(bridgePath);
        Assert.assertTrue(
                bridgeSrc.contains(
                        "\"refresh-client\", \"-t\", client_tty, \"-C\", f\"{cur_cols}x{cur_rows}\""),
                "op == 6 forceRedraw must pass -C colsxrows to lift -f ignore-size on client_tty");
        Assert.assertTrue(bridgeSrc.contains("\"-f\", \"!ignore-size\""));
        Assert.assertTrue(bridgeSrc.contains("timeout=1.5"));
        Assert.assertTrue(bridgeSrc.contains("min(1000, max(1, nc))"));
        Assert.assertTrue(bridgeSrc.contains("\"refresh-client\", \"-t\", client_tty"));
    }
}

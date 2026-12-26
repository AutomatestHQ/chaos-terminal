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
        int methodStart = mgrSrc.indexOf("private void reconcileDiscoveredTmuxErgonomicsAndModesQuietly()");
        Assert.assertTrue(methodStart >= 0, "Missing reconcileDiscoveredTmuxErgonomicsAndModesQuietly method");
        int methodEnd = mgrSrc.indexOf("public boolean subscribeWithReplay(", methodStart);
        Assert.assertTrue(methodEnd > methodStart, "Could not bound reconcileDiscoveredTmuxErgonomicsAndModesQuietly");
        String methodBody = mgrSrc.substring(methodStart, methodEnd);
        int containsIdx = methodBody.indexOf("reconciledDiscoveredTmuxNames.contains(s.tmuxSessionName)");
        int modePresentIdx = methodBody.indexOf("if (modeOut.isPresent() && reconciledDiscoveredTmuxNames.add(s.tmuxSessionName)) {");
        Assert.assertTrue(
                containsIdx >= 0 && modePresentIdx > containsIdx,
                "Expected contains guard before atomic if (modeOut.isPresent() && reconciledDiscoveredTmuxNames.add(s.tmuxSessionName)) {");
        int addIdx = methodBody.indexOf("reconciledDiscoveredTmuxNames.add(s.tmuxSessionName)", modePresentIdx);
        Assert.assertEquals(
                methodBody.indexOf("reconciledDiscoveredTmuxNames.add("),
                addIdx,
                "Must not add to reconciledDiscoveredTmuxNames before the modeOut.isPresent() guard");
        Assert.assertEquals(
                methodBody.indexOf("reconciledDiscoveredTmuxNames.add(", addIdx + 1),
                -1,
                "Must not add to reconciledDiscoveredTmuxNames more than once");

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

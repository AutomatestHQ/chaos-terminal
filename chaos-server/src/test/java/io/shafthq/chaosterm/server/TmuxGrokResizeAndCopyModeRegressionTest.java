package io.shafthq.chaosterm.server;

import java.nio.file.Files;
import java.nio.file.Path;
import org.assertj.core.api.Assertions;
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
        Assertions.assertThat(mgrSrc.contains("PRESERVE_TMUX_COPY_MODE_ON_INPUT")).as("%s", "Wheel and scroll navigation bursts must not execute tmux copy-mode -q").isTrue();
        Assertions.assertThat(mgrSrc.contains("TmuxScrollAndResizeProtocol.shouldAllowClientPtyResize(")).as("%s", "resizeSessionFromClient must allow explicit forceRedraw resizes and broadcast authoritative geometry when passive shrink is blocked").isTrue();
        Assertions.assertThat(mgrSrc.contains("reconcileDiscoveredTmuxErgonomicsAndModesQuietly();")).as("%s", "Discovered tmux:* sessions must reconcile mouse on, window-size latest, and DEC alt/mouse flags").isTrue();
        int methodStart = mgrSrc.indexOf("private void reconcileDiscoveredTmuxErgonomicsAndModesQuietly()");
        Assertions.assertThat(methodStart >= 0).as("%s", "Missing reconcileDiscoveredTmuxErgonomicsAndModesQuietly method").isTrue();
        int methodEnd = mgrSrc.indexOf("public boolean subscribeWithReplay(", methodStart);
        Assertions.assertThat(methodEnd > methodStart).as("%s", "Could not bound reconcileDiscoveredTmuxErgonomicsAndModesQuietly").isTrue();
        String methodBody = mgrSrc.substring(methodStart, methodEnd);
        int containsIdx = methodBody.indexOf("reconciledDiscoveredTmuxNames.contains(s.tmuxSessionName)");
        int modePresentIdx = methodBody.indexOf("if (modeOut.isPresent() && reconciledDiscoveredTmuxNames.add(s.tmuxSessionName)) {");
        Assertions.assertThat(containsIdx >= 0 && modePresentIdx > containsIdx).as("%s", "Expected contains guard before atomic if (modeOut.isPresent() && reconciledDiscoveredTmuxNames.add(s.tmuxSessionName)) {").isTrue();
        int addIdx = methodBody.indexOf("reconciledDiscoveredTmuxNames.add(s.tmuxSessionName)", modePresentIdx);
        Assertions.assertThat(methodBody.indexOf("reconciledDiscoveredTmuxNames.add(")).as("%s", "Must not add to reconciledDiscoveredTmuxNames before the modeOut.isPresent() guard").isEqualTo(addIdx);
        Assertions.assertThat(methodBody.indexOf("reconciledDiscoveredTmuxNames.add(", addIdx + 1)).as("%s", "Must not add to reconciledDiscoveredTmuxNames more than once").isEqualTo(-1);

        Path bridgePath =
                Path.of("chaos-server/src/main/resources/bridges/tmux_raw_bridge.py");
        if (!Files.isRegularFile(bridgePath)) {
            bridgePath = Path.of("src/main/resources/bridges/tmux_raw_bridge.py");
        }
        String bridgeSrc = Files.readString(bridgePath);
        Assertions.assertThat(bridgeSrc.contains(
                        "\"refresh-client\", \"-t\", client_tty, \"-C\", f\"{cur_cols}x{cur_rows}\"")).as("%s", "op == 6 forceRedraw must pass -C colsxrows to lift -f ignore-size on client_tty").isTrue();
        Assertions.assertThat(bridgeSrc.contains("\"-f\", \"!ignore-size\"")).isTrue();
        Assertions.assertThat(bridgeSrc.contains("timeout=1.5")).isTrue();
        Assertions.assertThat(bridgeSrc.contains("min(1000, max(1, nc))")).isTrue();
        Assertions.assertThat(bridgeSrc.contains("\"refresh-client\", \"-t\", client_tty")).isTrue();
    }
}

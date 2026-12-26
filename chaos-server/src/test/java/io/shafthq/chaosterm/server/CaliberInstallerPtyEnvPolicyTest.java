package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import org.testng.Assert;
import org.testng.SkipException;
import org.testng.annotations.Test;

/** Unit tests for {@link CaliberInstallerPtyEnvPolicy} ([IGN-CAL-CT-E1]). */
public final class CaliberInstallerPtyEnvPolicyTest {

    @Test
    public void enforceTruecolorDefaultsTermAndOverridesColorterm() {
        Map<String, String> empty = CaliberInstallerPtyEnvPolicy.enforceTruecolor(null);
        Assert.assertEquals(empty.get("TERM"), "xterm-256color");
        Assert.assertEquals(empty.get("COLORTERM"), "truecolor");

        Map<String, String> blank = new LinkedHashMap<>();
        blank.put("TERM", "   ");
        blank.put("COLORTERM", "256color");
        Map<String, String> fixed = CaliberInstallerPtyEnvPolicy.enforceTruecolor(blank);
        Assert.assertEquals(fixed.get("TERM"), "xterm-256color");
        Assert.assertEquals(fixed.get("COLORTERM"), "truecolor");

        Map<String, String> existing = Map.of("TERM", "tmux-256color", "FOO", "bar");
        Map<String, String> kept = CaliberInstallerPtyEnvPolicy.enforceTruecolor(existing);
        Assert.assertEquals(kept.get("TERM"), "tmux-256color");
        Assert.assertEquals(kept.get("COLORTERM"), "truecolor");
        Assert.assertEquals(kept.get("FOO"), "bar");
    }

    @Test
    public void mergeUpdateEnvironmentPreservesAndDeduplicates() {
        Assert.assertFalse(CaliberInstallerPtyEnvPolicy.containsColortermToken("DISPLAY SSH_AUTH_SOCK"));
        Assert.assertTrue(CaliberInstallerPtyEnvPolicy.containsColortermToken("DISPLAY COLORTERM XAUTHORITY"));
        Assert.assertEquals(
                CaliberInstallerPtyEnvPolicy.mergeUpdateEnvironment("", "DISPLAY SSH_AUTH_SOCK"),
                "DISPLAY SSH_AUTH_SOCK COLORTERM");
        Assert.assertEquals(
                CaliberInstallerPtyEnvPolicy.mergeUpdateEnvironment("DISPLAY COLORTERM DISPLAY", "SSH_AUTH_SOCK"),
                "DISPLAY COLORTERM");
    }

    @Test(groups = "posix-pty")
    public void liveTmuxSessionPropagatesColortermWithoutDuplicateUpdateEnv() {
        String sock = "ct-igncal-" + ProcessHandle.current().pid() + "-" + System.nanoTime();
        var check = BoundedProcessRunner.run(java.util.List.of("tmux", "-V"), 1_500L, 1_024);
        if (check.isEmpty() || !check.get().isSuccess()) {
            throw new SkipException("tmux not installed");
        }
        try {
            var create = BoundedProcessRunner.run(
                    java.util.List.of("tmux", "-L", sock, "new-session", "-d", "-s", "probe", "sleep 20"),
                    2_000L,
                    4_096);
            Assert.assertTrue(create.isPresent() && create.get().isSuccess());
            String globalEnv = BoundedProcessRunner.run(
                            java.util.List.of("tmux", "-L", sock, "show-option", "-gv", "update-environment"),
                            1_000L,
                            4_096)
                    .map(BoundedProcessRunner.ProcessResult::stdout)
                    .orElse("");
            String merged = CaliberInstallerPtyEnvPolicy.mergeUpdateEnvironment("", globalEnv);
            Assert.assertTrue(BoundedProcessRunner.run(
                            java.util.List.of("tmux", "-L", sock, "set-option", "-t", "probe", "update-environment", merged),
                            1_000L,
                            4_096)
                    .map(BoundedProcessRunner.ProcessResult::isSuccess)
                    .orElse(false));
            Assert.assertTrue(BoundedProcessRunner.run(
                            java.util.List.of("tmux", "-L", sock, "set-environment", "-t", "probe", "COLORTERM", "truecolor"),
                            1_000L,
                            4_096)
                    .map(BoundedProcessRunner.ProcessResult::isSuccess)
                    .orElse(false));
            String colorterm = BoundedProcessRunner.run(
                            java.util.List.of("tmux", "-L", sock, "show-environment", "-t", "probe", "COLORTERM"),
                            1_000L,
                            4_096)
                    .map(r -> r.stdout().trim())
                    .orElse("");
            Assert.assertEquals(colorterm, "COLORTERM=truecolor");
            String localOpt = BoundedProcessRunner.run(
                            java.util.List.of("tmux", "-L", sock, "show-option", "-v", "-t", "probe", "update-environment"),
                            1_000L,
                            4_096)
                    .map(BoundedProcessRunner.ProcessResult::stdout)
                    .orElse("");
            Assert.assertTrue(CaliberInstallerPtyEnvPolicy.containsColortermToken(localOpt));
            Assert.assertTrue(localOpt.contains("DISPLAY") || !globalEnv.contains("DISPLAY"));
            Assert.assertTrue(localOpt.getBytes(StandardCharsets.UTF_8).length > 0);
        } finally {
            BoundedProcessRunner.run(java.util.List.of("tmux", "-L", sock, "kill-server"), 1_500L, 1_024);
        }
    }
}

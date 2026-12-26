package io.shafthq.chaosterm.server;

import java.util.LinkedHashMap;
import java.util.List;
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

        Map<String, String> dumb = new LinkedHashMap<>();
        dumb.put("TERM", "dumb");
        CaliberInstallerPtyEnvPolicy.applyTruecolor(dumb);
        Assert.assertEquals(dumb.get("TERM"), "xterm-256color");
        Assert.assertEquals(dumb.get("COLORTERM"), "truecolor");

        Map<String, String> existing = new LinkedHashMap<>(Map.of("TERM", "tmux-256color", "FOO", "bar"));
        CaliberInstallerPtyEnvPolicy.applyTruecolor(existing);
        Assert.assertEquals(existing.get("TERM"), "tmux-256color");
        Assert.assertEquals(existing.get("COLORTERM"), "truecolor");
        Assert.assertEquals(existing.get("FOO"), "bar");
    }

    // assert-justified: R1 #4 proved update-environment removes COLORTERM on clients without it; replaced with non-mutation check
    @Test(groups = "posix-pty")
    public void liveTmuxSessionPinsColortermWithoutMutatingUpdateEnvironment() {
        String sock = "ct-igncal-" + ProcessHandle.current().pid() + "-" + System.nanoTime();
        var check = BoundedProcessRunner.run(List.of("tmux", "-V"), 1_500L, 1_024);
        if (check.isEmpty() || !check.get().isSuccess()) {
            throw new SkipException("tmux not installed");
        }
        try {
            var create = BoundedProcessRunner.run(
                    List.of("tmux", "-L", sock, "new-session", "-d", "-s", "probe", "sleep 20"),
                    2_000L,
                    4_096);
            Assert.assertTrue(create.isPresent() && create.get().isSuccess());
            Assert.assertTrue(BoundedProcessRunner.run(
                            List.of("tmux", "-L", sock, "set-option", "-t", "probe", "update-environment", ""),
                            1_000L,
                            4_096)
                    .map(BoundedProcessRunner.ProcessResult::isSuccess)
                    .orElse(false));
            Assert.assertTrue(
                    CaliberInstallerPtyEnvPolicy.pinTmuxColortermQuietly("tmux", sock, "probe"),
                    "production pinTmuxColortermQuietly must succeed");
            String colorterm = BoundedProcessRunner.run(
                            List.of("tmux", "-L", sock, "show-environment", "-t", "probe", "COLORTERM"),
                            1_000L,
                            4_096)
                    .map(r -> r.stdout().trim())
                    .orElse("");
            Assert.assertEquals(colorterm, "COLORTERM=truecolor");
            String localOpt = BoundedProcessRunner.run(
                            List.of("tmux", "-L", sock, "show-option", "-v", "-t", "probe", "update-environment"),
                            1_000L,
                            4_096)
                    .map(r -> r.stdout().trim())
                    .orElse("ERR");
            Assert.assertEquals(localOpt, "", "intentional empty update-environment override must stay untouched");
        } finally {
            BoundedProcessRunner.run(List.of("tmux", "-L", sock, "kill-server"), 1_500L, 1_024);
        }
    }
}

package io.shafthq.chaosterm.server;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.assertj.core.api.Assertions;
import org.testng.SkipException;
import org.testng.annotations.Test;

/** Unit tests for {@link CaliberInstallerPtyEnvPolicy} ([IGN-CAL-CT-E1]). */
public final class CaliberInstallerPtyEnvPolicyTest {

    @Test
    public void enforceTruecolorDefaultsTermAndOverridesColorterm() {
        Map<String, String> empty = CaliberInstallerPtyEnvPolicy.enforceTruecolor(null);
        Assertions.assertThat(empty.get("TERM")).isEqualTo("xterm-256color");
        Assertions.assertThat(empty.get("COLORTERM")).isEqualTo("truecolor");

        Map<String, String> blank = new LinkedHashMap<>();
        blank.put("TERM", "   ");
        blank.put("COLORTERM", "256color");
        Map<String, String> fixed = CaliberInstallerPtyEnvPolicy.enforceTruecolor(blank);
        Assertions.assertThat(fixed.get("TERM")).isEqualTo("xterm-256color");
        Assertions.assertThat(fixed.get("COLORTERM")).isEqualTo("truecolor");

        Map<String, String> dumb = new LinkedHashMap<>();
        dumb.put("TERM", "dumb");
        CaliberInstallerPtyEnvPolicy.applyTruecolor(dumb);
        Assertions.assertThat(dumb.get("TERM")).isEqualTo("xterm-256color");
        Assertions.assertThat(dumb.get("COLORTERM")).isEqualTo("truecolor");

        Map<String, String> existing = new LinkedHashMap<>(Map.of("TERM", "tmux-256color", "FOO", "bar"));
        CaliberInstallerPtyEnvPolicy.applyTruecolor(existing);
        Assertions.assertThat(existing.get("TERM")).isEqualTo("tmux-256color");
        Assertions.assertThat(existing.get("COLORTERM")).isEqualTo("truecolor");
        Assertions.assertThat(existing.get("FOO")).isEqualTo("bar");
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
            Assertions.assertThat(create.isPresent() && create.get().isSuccess()).isTrue();
            Assertions.assertThat(BoundedProcessRunner.run(
                            List.of("tmux", "-L", sock, "set-option", "-t", "probe", "update-environment", ""),
                            1_000L,
                            4_096)
                    .map(BoundedProcessRunner.ProcessResult::isSuccess)
                    .orElse(false)).isTrue();
            Assertions.assertThat(CaliberInstallerPtyEnvPolicy.pinTmuxColortermQuietly("tmux", sock, "probe")).as("%s", "production pinTmuxColortermQuietly must succeed").isTrue();
            String colorterm = BoundedProcessRunner.run(
                            List.of("tmux", "-L", sock, "show-environment", "-t", "probe", "COLORTERM"),
                            1_000L,
                            4_096)
                    .map(r -> r.stdout().trim())
                    .orElse("");
            Assertions.assertThat(colorterm).isEqualTo("COLORTERM=truecolor");
            String localOpt = BoundedProcessRunner.run(
                            List.of("tmux", "-L", sock, "show-option", "-v", "-t", "probe", "update-environment"),
                            1_000L,
                            4_096)
                    .map(r -> r.stdout().trim())
                    .orElse("ERR");
            Assertions.assertThat(localOpt).as("%s", "intentional empty update-environment override must stay untouched").isEqualTo("");
        } finally {
            BoundedProcessRunner.run(List.of("tmux", "-L", sock, "kill-server"), 1_500L, 1_024);
        }
    }
}

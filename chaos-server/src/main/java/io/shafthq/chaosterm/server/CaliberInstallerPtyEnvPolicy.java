package io.shafthq.chaosterm.server;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Ensures {@code TERM} and {@code COLORTERM=truecolor} persist across {@code tmux} creation and
 * reattach without {@code SIGWINCH} churn so Caliber v2.0 24-bit quadrants stay active on mobile
 * panes.
 *
 * <p>Deliberately avoids adding {@code COLORTERM} to {@code tmux update-environment}: per {@code
 * man tmux}, listing a variable in {@code update-environment} causes {@code tmux} to unset or
 * downgrade it whenever another client without {@code COLORTERM=truecolor} attaches.
 */
public final class CaliberInstallerPtyEnvPolicy {
    public static final String INSTALL_URL = "https://docs.automatest.org/install";
    public static final String DEFAULT_TERM = "xterm-256color";
    public static final String COLORTERM_KEY = "COLORTERM";
    public static final String COLORTERM_VALUE = "truecolor";

    private CaliberInstallerPtyEnvPolicy() {}

    /**
     * Mutates {@code env} in place to ensure a capable non-blank {@code TERM} (replacing missing,
     * blank, or {@code dumb} values with {@value #DEFAULT_TERM}) and {@code COLORTERM=truecolor}.
     */
    public static void applyTruecolor(Map<String, String> env) {
        String term = env.get("TERM");
        if (term == null || term.isBlank() || "dumb".equalsIgnoreCase(term.trim())) {
            env.put("TERM", DEFAULT_TERM);
        }
        env.put(COLORTERM_KEY, COLORTERM_VALUE);
    }

    /**
     * Returns a copy of {@code baseEnv} with a capable non-blank {@code TERM} and
     * {@code COLORTERM=truecolor}.
     */
    public static Map<String, String> enforceTruecolor(Map<String, String> baseEnv) {
        Map<String, String> out = new LinkedHashMap<>();
        if (baseEnv != null) {
            out.putAll(baseEnv);
        }
        applyTruecolor(out);
        return out;
    }

    /**
     * Pins {@code COLORTERM=truecolor} directly in the target {@code tmux} session environment
     * without mutating {@code update-environment} or triggering {@code SIGWINCH}.
     */
    static boolean pinTmuxColortermQuietly(String tmuxBin, String tmuxSocketName, String tmuxName) {
        List<String> cmd = new ArrayList<>(tmuxSocketName == null ? 5 : 7);
        cmd.add(tmuxBin);
        if (tmuxSocketName != null) {
            cmd.add("-L");
            cmd.add(tmuxSocketName);
        }
        cmd.add("set-environment");
        cmd.add("-t");
        cmd.add(tmuxName);
        cmd.add(COLORTERM_KEY);
        cmd.add(COLORTERM_VALUE);
        return BoundedProcessRunner.run(cmd, 600L, 4_096)
                .map(BoundedProcessRunner.ProcessResult::isSuccess)
                .orElse(false);
    }
}

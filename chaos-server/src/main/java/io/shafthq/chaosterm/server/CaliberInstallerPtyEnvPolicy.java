package io.shafthq.chaosterm.server;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Ensures {@code TERM} and {@code COLORTERM=truecolor} persist across {@code tmux} creation and
 * reattach without {@code SIGWINCH} churn so Caliber v2.0 24-bit quadrants stay active on mobile
 * panes.
 */
public final class CaliberInstallerPtyEnvPolicy {
    public static final String INSTALL_URL = "https://docs.automatest.org/install";
    public static final String DEFAULT_TERM = "xterm-256color";
    public static final String COLORTERM_KEY = "COLORTERM";
    public static final String COLORTERM_VALUE = "truecolor";

    private CaliberInstallerPtyEnvPolicy() {}

    /**
     * Returns a copy of {@code baseEnv} with a non-blank {@code TERM} (defaulting to
     * {@value #DEFAULT_TERM}) and {@code COLORTERM=truecolor}.
     */
    public static Map<String, String> enforceTruecolor(Map<String, String> baseEnv) {
        Map<String, String> out = new LinkedHashMap<>();
        if (baseEnv != null) {
            out.putAll(baseEnv);
        }
        String term = out.get("TERM");
        if (term == null || term.isBlank()) {
            out.put("TERM", DEFAULT_TERM);
        }
        out.put(COLORTERM_KEY, COLORTERM_VALUE);
        return out;
    }

    /** Returns {@code true} when {@code updateEnvValue} already contains {@code COLORTERM}. */
    public static boolean containsColortermToken(String updateEnvValue) {
        if (updateEnvValue == null || updateEnvValue.isBlank()) {
            return false;
        }
        for (String tok : updateEnvValue.trim().split("\\s+")) {
            if (COLORTERM_KEY.equals(tok)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Builds a deduplicated {@code tmux update-environment} value preserving existing session
     * entries (or global entries when session override is empty) and ensuring {@code COLORTERM} is
     * included.
     */
    public static String mergeUpdateEnvironment(String sessionUpdateEnv, String globalUpdateEnv) {
        String source = (sessionUpdateEnv != null && !sessionUpdateEnv.isBlank())
                ? sessionUpdateEnv
                : (globalUpdateEnv == null ? "" : globalUpdateEnv);
        Set<String> tokens = new LinkedHashSet<>();
        if (!source.isBlank()) {
            for (String tok : source.trim().split("\\s+")) {
                if (!tok.isEmpty()) {
                    tokens.add(tok);
                }
            }
        }
        tokens.add(COLORTERM_KEY);
        List<String> ordered = new ArrayList<>(tokens);
        return String.join(" ", ordered);
    }
}

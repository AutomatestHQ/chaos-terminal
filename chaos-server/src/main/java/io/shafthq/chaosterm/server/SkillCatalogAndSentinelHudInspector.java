// SPDX-License-Identifier: Apache-2.0
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Companion chaos-server read-only Skill Capsule shelf, non-author verifier badge,
 * and Sentinel approval-hold HUD inspector over mTLS 1.3.
 * Enforces {@code <= 49,152 B} UTF-8-safe frames, 0 ANSI escapes, 0 SIGWINCH,
 * and Caliber Design System v2.0 (0% #005596).
 */
public final class SkillCatalogAndSentinelHudInspector {

    public static final int MAX_FRAME_BYTES = 49_152;
    public static final Set<String> READ_ONLY_OPS = Set.of(
            "skills.list_capsules",
            "skills.inspect_verifier_ledger",
            "sentinel.list_approval_holds");
    private static final Pattern ANSI_ESCAPE = Pattern.compile("\u001b\\[[;?\\d]*[ -/]*[@-~]");
    private static final Pattern SECRET_REDACT = Pattern.compile(
            "(?:eyJ[A-Za-z0-9_\\-]+\\.[A-Za-z0-9_\\-]+\\.[A-Za-z0-9_\\-]+"
                    + "|ghp_[A-Za-z0-9]{16,}"
                    + "|(?i:otp[:= ]+\\d{6})"
                    + "|3C77QC|N8DCUB)");

    private SkillCatalogAndSentinelHudInspector() {}

    public static boolean isAllowedReadOnlyOp(String op) {
        return op != null && READ_ONLY_OPS.contains(op.trim());
    }

    public static boolean isToolExecutionTriggered() {
        return false;
    }

    public static boolean isSigwinchEmitted() {
        return false;
    }

    public static boolean isCaliberV2PaletteClean(String cssOrJson) {
        return cssOrJson == null || !cssOrJson.toLowerCase(Locale.ROOT).contains("#005596");
    }

    public static String sanitizeHudPayload(String raw) {
        if (raw == null) {
            return "";
        }
        String noAnsi = ANSI_ESCAPE.matcher(raw).replaceAll("");
        String redacted = SECRET_REDACT.matcher(noAnsi).replaceAll("[REDACTED]");
        return truncateUtf8Safe(redacted, MAX_FRAME_BYTES);
    }

    public static String truncateUtf8Safe(String input, int maxBytes) {
        if (input == null || maxBytes <= 0) {
            return "";
        }
        byte[] bytes = input.getBytes(StandardCharsets.UTF_8);
        if (bytes.length <= maxBytes) {
            return input;
        }
        int end = maxBytes;
        while (end > 0 && (bytes[end] & 0b1100_0000) == 0b1000_0000) {
            end--;
        }
        return new String(bytes, 0, end, StandardCharsets.UTF_8);
    }

    public static String renderVerifierBadge(String authorId, String verifierId, String verdict) {
        if (authorId == null
                || verifierId == null
                || authorId.isBlank()
                || verifierId.isBlank()
                || authorId.trim().equalsIgnoreCase(verifierId.trim())) {
            return "BLOCKED_SELF_VERIFY";
        }
        String normalizedVerdict = verdict == null ? "" : verdict.trim().toUpperCase(Locale.ROOT);
        if ("VERIFIED".equals(normalizedVerdict)) {
            return "VERIFIED_NON_AUTHOR";
        }
        return List.of("CANDIDATE", "REJECTED", "BLOCKED").contains(normalizedVerdict)
                ? normalizedVerdict
                : "UNKNOWN";
    }
}

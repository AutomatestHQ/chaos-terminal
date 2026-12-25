package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Approval HUD summary that never hides trailing argv behind a 160-character cut.
 * Surfaces step count, every {@code argv[0]} basename, {@code steps_sha256}, and the full argv.
 */
public final class LeaseStepSummaryFormatter {

    public static final int LEGACY_TRUNCATION_CHARS = 160;
    public static final int MAX_STEPS = 64;
    public static final int MAX_ARGV_CHARS = 8_192;
    public static final String TRUNCATED_SUFFIX = " [TRUNCATED — APPROVAL DISABLED]";

    public record Step(List<String> argv) {
        public Step {
            argv = argv == null ? Collections.<String>emptyList() : Collections.unmodifiableList(new ArrayList<String>(argv));
        }
    }

    public record Summary(
            int stepCount,
            List<String> binaries,
            String stepsSha256,
            String preview,
            String fullArgv,
            boolean truncated,
            boolean ambiguous) {
        public Summary {
            binaries =
                    binaries == null
                            ? Collections.<String>emptyList()
                            : Collections.unmodifiableList(new ArrayList<String>(binaries));
            stepsSha256 = stepsSha256 == null ? "" : stepsSha256;
            preview = preview == null ? "" : preview;
            fullArgv = fullArgv == null ? "" : fullArgv;
        }

        public Summary(
                int stepCount,
                List<String> binaries,
                String stepsSha256,
                String preview,
                String fullArgv) {
            this(stepCount, binaries, stepsSha256, preview, fullArgv, false, false);
        }

        public boolean approvable() {
            return !truncated && !ambiguous;
        }
    }

    private static final class ParseAccumulator {
        final List<Step> steps = new ArrayList<Step>();
        boolean truncated;
        boolean ambiguous;
    }

    private LeaseStepSummaryFormatter() {}

    public static Summary fromInterrupt(AguiInterruptEnvelope.Interrupt interrupt) {
        if (interrupt == null) {
            return format(Collections.<Step>emptyList(), "", false, false);
        }
        ParseAccumulator parsed = parsePayload(interrupt.canonicalPayload());
        String signed = interrupt.payloadSha256() == null ? "" : interrupt.payloadSha256();
        String declaredSteps = declaredStepsSha256(interrupt.canonicalPayload());
        String digest = declaredSteps.isEmpty() ? signed : declaredSteps;
        return format(parsed.steps, digest, parsed.truncated, parsed.ambiguous);
    }

    public static Summary format(List<Step> steps) {
        return format(steps, "", false, false);
    }

    public static Summary format(List<Step> steps, String fallbackSha256) {
        return format(steps, fallbackSha256, false, false);
    }

    private static Summary format(
            List<Step> steps, String fallbackSha256, boolean initialTruncated, boolean ambiguous) {
        List<Step> safe = steps == null ? Collections.<Step>emptyList() : steps;
        boolean truncated = initialTruncated;
        LinkedHashSet<String> binaries = new LinkedHashSet<String>();
        StringBuilder full = new StringBuilder();
        StringBuilder canonical = new StringBuilder();
        int count = 0;
        for (int i = 0; i < safe.size(); i++) {
            Step step = safe.get(i);
            if (step == null || step.argv().isEmpty()) {
                continue;
            }
            if (count >= MAX_STEPS) {
                truncated = true;
                break;
            }
            count++;
            if (full.length() > 0) {
                full.append('\n');
            }
            full.append(count).append(". ");
            for (int a = 0; a < step.argv().size(); a++) {
                if (a > 0) {
                    full.append(' ');
                    canonical.append('\0');
                }
                String rawArg = step.argv().get(a) == null ? "" : step.argv().get(a);
                String safeArg = sanitizeDisplayArg(rawArg);
                full.append(safeArg);
                canonical.append(rawArg);
            }
            canonical.append('\n');
            String base = sanitizeDisplayArg(basename(step.argv().get(0)));
            if (!base.isEmpty()) {
                binaries.add(base);
            }
        }
        if (truncated && full.indexOf(TRUNCATED_SUFFIX) < 0) {
            full.append(TRUNCATED_SUFFIX);
        }
        String sha = "";
        if (fallbackSha256 != null && fallbackSha256.trim().length() == 64) {
            sha = fallbackSha256.trim().toLowerCase(Locale.ROOT);
        } else {
            sha = sha256Hex(canonical.toString());
        }
        StringBuilder preview = new StringBuilder();
        preview.append(count).append(count == 1 ? " step" : " steps");
        if (!binaries.isEmpty()) {
            preview.append(" · ");
            boolean first = true;
            for (String binary : binaries) {
                if (!first) {
                    preview.append(", ");
                }
                preview.append(binary);
                first = false;
            }
        }
        if (ambiguous) {
            preview.append(" · AMBIGUOUS");
        }
        if (truncated) {
            preview.append(" · TRUNCATED");
        }
        if (!sha.isEmpty()) {
            preview.append(" · ").append(sha);
        }
        return new Summary(
                count,
                new ArrayList<String>(binaries),
                sha,
                preview.toString(),
                full.toString(),
                truncated,
                ambiguous);
    }

    public static boolean hidesTrailingStep(Summary summary, String trailingBinary) {
        if (summary == null || trailingBinary == null || trailingBinary.isEmpty()) {
            return true;
        }
        return !summary.preview().contains(trailingBinary) || !summary.fullArgv().contains(trailingBinary);
    }

    public static boolean emitsSigwinch() {
        return false;
    }

    /**
     * Constant-time SHA-256 verification of the signed interrupt payload against {@code payloadSha256}.
     * Fails closed when payload is empty/whitespace or digest is missing or mismatched.
     */
    public static boolean verifyPayloadDigest(AguiInterruptEnvelope.Interrupt interrupt) {
        if (interrupt == null || interrupt.canonicalPayload() == null || interrupt.payloadSha256() == null) {
            return false;
        }
        if (interrupt.canonicalPayload().trim().isEmpty()) {
            return false;
        }
        String expectedHex = interrupt.payloadSha256().trim().toLowerCase(Locale.ROOT);
        if (expectedHex.length() != 64) {
            return false;
        }
        String computedHex = sha256Hex(interrupt.canonicalPayload());
        if (computedHex.length() != 64) {
            return false;
        }
        return MessageDigest.isEqual(
                expectedHex.getBytes(StandardCharsets.US_ASCII),
                computedHex.getBytes(StandardCharsets.US_ASCII));
    }

    /**
     * Full fail-closed approval eligibility check: valid non-empty SHA-256 payload digest AND
     * zero truncation or conflicting mixed-key ambiguity (closing GHSA-f2g4).
     */
    public static boolean isApprovable(AguiInterruptEnvelope.Interrupt interrupt) {
        return verifyPayloadDigest(interrupt) && fromInterrupt(interrupt).approvable();
    }

    static String declaredStepsSha256(String canonicalPayload) {
        if (canonicalPayload == null) {
            return "";
        }
        String trimmed = canonicalPayload.trim();
        if (trimmed.isEmpty() || trimmed.charAt(0) != '{') {
            return "";
        }
        try {
            Map<String, Object> map =
                    StrictJson.parseObjectRejectingDuplicateKeys(
                            trimmed,
                            AguiInterruptEnvelope.MAX_PAYLOAD_CHARS,
                            StrictJson.DEFAULT_MAX_DEPTH);
            Object raw = map.get("steps_sha256");
            if (raw == null) {
                raw = map.get("stepsSha256");
            }
            if (!(raw instanceof String)) {
                return "";
            }
            String hex = ((String) raw).trim().toLowerCase(Locale.ROOT);
            return hex.length() == 64 ? hex : "";
        } catch (RuntimeException ignored) {
            return "";
        }
    }

    static List<Step> parseSteps(String canonicalPayload) {
        return parsePayload(canonicalPayload).steps;
    }

    private static ParseAccumulator parsePayload(String canonicalPayload) {
        ParseAccumulator acc = new ParseAccumulator();
        if (canonicalPayload == null) {
            return acc;
        }
        String trimmed = canonicalPayload.trim();
        if (trimmed.isEmpty()) {
            return acc;
        }
        if (trimmed.length() > MAX_ARGV_CHARS || trimmed.length() > AguiInterruptEnvelope.MAX_PAYLOAD_CHARS) {
            acc.truncated = true;
        }
        if (trimmed.charAt(0) == '{') {
            try {
                Map<String, Object> map =
                        StrictJson.parseObjectRejectingDuplicateKeys(
                                trimmed,
                                AguiInterruptEnvelope.MAX_PAYLOAD_CHARS,
                                StrictJson.DEFAULT_MAX_DEPTH);
                collectStepsFromObject(map, acc, true);
                if (!acc.steps.isEmpty()) {
                    return acc;
                }
                acc.ambiguous = true;
            } catch (RuntimeException ignored) {
                // Malformed, duplicate-key, or oversized JSON object must fail closed (never silently approvable)
                acc.ambiguous = true;
            }
        }
        String displayRaw =
                trimmed.length() > MAX_ARGV_CHARS
                        ? (trimmed.substring(0, MAX_ARGV_CHARS) + TRUNCATED_SUFFIX)
                        : trimmed;
        acc.steps.add(new Step(splitCommand(displayRaw, acc)));
        return acc;
    }

    private static void collectStepsFromObject(
            Map<?, ?> map, ParseAccumulator acc, boolean allowNestedSteps) {
        int stepsBefore = acc.steps.size();
        boolean hasSteps = allowNestedSteps && map.get("steps") != null;
        boolean hasNestedStepsKey = !allowNestedSteps && map.get("steps") != null;
        boolean hasArgv = map.get("argv") != null;
        boolean hasCommand = map.get("command") != null;
        int toolAliases = countPresentKeys(map, "tool", "tool_name", "toolName");
        int argAliases = countPresentKeys(map, "arguments", "args");
        boolean hasMcp = toolAliases > 0 || argAliases > 0;

        int families = (hasSteps ? 1 : 0) + (hasArgv ? 1 : 0) + (hasCommand ? 1 : 0) + (hasMcp ? 1 : 0);
        if (families > 1 || toolAliases > 1 || argAliases > 1 || hasNestedStepsKey) {
            acc.ambiguous = true;
        }

        if (hasSteps) {
            int beforeList = acc.steps.size();
            collectStepsFromList(map.get("steps"), acc);
            if (acc.steps.size() == beforeList) {
                acc.ambiguous = true;
            }
            Map<String, Object> topSiblings = extractSiblingExtras(map, true);
            if (!topSiblings.isEmpty()) {
                acc.ambiguous = true;
                String canonicalSiblings = AguiCanonicalJson.canonicalize(topSiblings);
                if (canonicalSiblings.length() > MAX_ARGV_CHARS) {
                    acc.truncated = true;
                    canonicalSiblings = canonicalSiblings.substring(0, MAX_ARGV_CHARS) + TRUNCATED_SUFFIX;
                }
                List<String> sibArgv = new ArrayList<String>(2);
                sibArgv.add("<top-level-siblings>");
                sibArgv.add(canonicalSiblings);
                acc.steps.add(new Step(sibArgv));
            }
        }
        if (hasArgv) {
            Step argvStep = stepFromValue(map.get("argv"), acc);
            if (argvStep != null) {
                acc.steps.add(appendSiblingExtras(argvStep, map, acc, allowNestedSteps));
            } else {
                acc.ambiguous = true;
            }
        }
        if (hasCommand) {
            Step cmdStep = stepFromValue(map.get("command"), acc);
            if (cmdStep != null) {
                acc.steps.add(appendSiblingExtras(cmdStep, map, acc, allowNestedSteps));
            } else {
                acc.ambiguous = true;
            }
        }
        if (hasMcp) {
            Step mcpStep = mcpToolStepFromMap(map, acc);
            if (mcpStep != null) {
                acc.steps.add(mcpStep);
            }
        }
        if (acc.steps.size() == stepsBefore) {
            acc.ambiguous = true;
            String rawCanonical = AguiCanonicalJson.canonicalize(map);
            if (rawCanonical.length() > MAX_ARGV_CHARS) {
                acc.truncated = true;
                rawCanonical = rawCanonical.substring(0, MAX_ARGV_CHARS) + TRUNCATED_SUFFIX;
            }
            List<String> fallbackArgv = new ArrayList<String>(2);
            fallbackArgv.add("<unrecognized-step>");
            fallbackArgv.add(rawCanonical);
            acc.steps.add(new Step(fallbackArgv));
        }
    }

    private static void collectStepsFromList(Object raw, ParseAccumulator acc) {
        if (!(raw instanceof List)) {
            acc.ambiguous = true;
            return;
        }
        List<?> list = (List<?>) raw;
        if (list.isEmpty()) {
            acc.ambiguous = true;
            return;
        }
        if (list.size() > MAX_STEPS) {
            acc.truncated = true;
        }
        for (int i = 0; i < list.size() && acc.steps.size() < MAX_STEPS; i++) {
            Object item = list.get(i);
            if (item instanceof Map) {
                collectStepsFromObject((Map<?, ?>) item, acc, false);
            } else {
                Step step = stepFromValue(item, acc);
                if (step != null) {
                    acc.steps.add(step);
                } else {
                    acc.ambiguous = true;
                    String rawScalar = AguiCanonicalJson.canonicalize(item);
                    if (rawScalar.length() > MAX_ARGV_CHARS) {
                        acc.truncated = true;
                        rawScalar = rawScalar.substring(0, MAX_ARGV_CHARS) + TRUNCATED_SUFFIX;
                    }
                    List<String> scalarArgv = new ArrayList<String>(2);
                    scalarArgv.add("<unrecognized-step>");
                    scalarArgv.add(rawScalar);
                    acc.steps.add(new Step(scalarArgv));
                }
            }
        }
    }

    private static Step stepFromValue(Object raw, ParseAccumulator acc) {
        if (raw instanceof List) {
            List<?> list = (List<?>) raw;
            List<String> argv = new ArrayList<String>();
            int chars = 0;
            for (int i = 0; i < list.size(); i++) {
                Object item = list.get(i);
                String text = item == null ? "" : String.valueOf(item);
                chars += text.length();
                if (chars > MAX_ARGV_CHARS) {
                    acc.truncated = true;
                    break;
                }
                argv.add(text);
            }
            return argv.isEmpty() ? null : new Step(argv);
        }
        if (raw instanceof Map) {
            ParseAccumulator sub = new ParseAccumulator();
            collectStepsFromObject((Map<?, ?>) raw, sub, false);
            if (sub.truncated) {
                acc.truncated = true;
            }
            if (sub.ambiguous) {
                acc.ambiguous = true;
            }
            return sub.steps.isEmpty() ? null : sub.steps.get(0);
        }
        if (raw instanceof String) {
            List<String> argv = splitCommand((String) raw, acc);
            return argv.isEmpty() ? null : new Step(argv);
        }
        return null;
    }

    private static Map<String, Object> extractSiblingExtras(Map<?, ?> map, boolean topLevel) {
        Map<String, Object> extras = new LinkedHashMap<String, Object>();
        for (Map.Entry<?, ?> entry : map.entrySet()) {
            String key = entry.getKey() == null ? "" : String.valueOf(entry.getKey());
            if (key.isEmpty()
                    || "argv".equals(key)
                    || "command".equals(key)
                    || "tool".equals(key)
                    || "tool_name".equals(key)
                    || "toolName".equals(key)
                    || "arguments".equals(key)
                    || "args".equals(key)
                    || (topLevel && ("steps".equals(key) || "steps_sha256".equals(key) || "stepsSha256".equals(key)))) {
                continue;
            }
            extras.put(key, entry.getValue());
        }
        return extras;
    }

    private static Step appendSiblingExtras(
            Step base, Map<?, ?> map, ParseAccumulator acc, boolean topLevel) {
        Map<String, Object> extras = extractSiblingExtras(map, topLevel);
        if (extras.isEmpty()) {
            return base;
        }
        String canonicalExtras = AguiCanonicalJson.canonicalize(extras);
        List<String> combined = new ArrayList<String>(base.argv());
        if (canonicalExtras.length() > MAX_ARGV_CHARS) {
            acc.truncated = true;
            combined.add(canonicalExtras.substring(0, MAX_ARGV_CHARS) + TRUNCATED_SUFFIX);
        } else {
            combined.add(canonicalExtras);
        }
        return new Step(combined);
    }

    private static Step mcpToolStepFromMap(Map<?, ?> map, ParseAccumulator acc) {
        List<String> toolNames = new ArrayList<String>();
        for (String key : new String[] {"tool", "tool_name", "toolName"}) {
            Object v = map.get(key);
            if (v instanceof String) {
                String t = ((String) v).trim();
                if (!t.isEmpty()) {
                    toolNames.add(t);
                }
            } else if (v != null) {
                acc.ambiguous = true;
                toolNames.add(String.valueOf(v));
            }
        }
        if (toolNames.isEmpty()) {
            acc.ambiguous = true;
            toolNames.add("<unnamed-mcp-tool>");
        }
        List<String> argv = new ArrayList<String>();
        StringBuilder primary = new StringBuilder();
        for (int i = 0; i < toolNames.size(); i++) {
            if (i > 0) {
                primary.append('|');
            }
            primary.append(toolNames.get(i));
        }
        argv.add(primary.toString());

        Map<String, Object> detail = new LinkedHashMap<String, Object>();
        for (Map.Entry<?, ?> entry : map.entrySet()) {
            String key = entry.getKey() == null ? "" : String.valueOf(entry.getKey());
            if (key.isEmpty()
                    || "tool".equals(key)
                    || "tool_name".equals(key)
                    || "toolName".equals(key)
                    || "steps".equals(key)
                    || "argv".equals(key)
                    || "command".equals(key)
                    || "steps_sha256".equals(key)
                    || "stepsSha256".equals(key)) {
                continue;
            }
            detail.put(key, entry.getValue());
        }
        if (!detail.isEmpty()) {
            Object payloadToSerialize =
                    (detail.size() == 1 && (detail.containsKey("arguments") || detail.containsKey("args")))
                            ? detail.values().iterator().next()
                            : detail;
            String canonicalArgs = AguiCanonicalJson.canonicalize(payloadToSerialize);
            if (canonicalArgs.length() > MAX_ARGV_CHARS) {
                acc.truncated = true;
                canonicalArgs = canonicalArgs.substring(0, MAX_ARGV_CHARS) + TRUNCATED_SUFFIX;
            }
            if (!canonicalArgs.isEmpty()) {
                argv.add(canonicalArgs);
            }
        }
        return new Step(argv);
    }

    private static int countPresentKeys(Map<?, ?> map, String... keys) {
        int count = 0;
        for (int i = 0; i < keys.length; i++) {
            if (map.get(keys[i]) != null) {
                count++;
            }
        }
        return count;
    }

    private static String sanitizeDisplayArg(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String noBidi = stripBidiAndControls(raw);
        if (noBidi.isEmpty()) {
            return "";
        }
        return SensitiveTokenRedactor.redact(noBidi);
    }

    private static String stripBidiAndControls(String raw) {
        StringBuilder sb = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c == '\r' || c == '\n' || c == '\u0085' || c == '\u2028' || c == '\u2029') {
                sb.append(' ');
                continue;
            }
            if ((c >= '\u202A' && c <= '\u202E')
                    || (c >= '\u2066' && c <= '\u2069')
                    || c == '\u200E'
                    || c == '\u200F'
                    || c == '\u061C'
                    || (c < 0x20 && c != '\t')
                    || c == 0x7F
                    || (c >= 0x80 && c <= 0x9F)) {
                continue;
            }
            sb.append(c);
        }
        return sb.toString();
    }

    static List<String> splitCommand(String command) {
        return splitCommand(command, null);
    }

    private static List<String> splitCommand(String command, ParseAccumulator acc) {
        List<String> argv = new ArrayList<String>();
        if (command == null) {
            return argv;
        }
        String trimmed = command.trim();
        if (trimmed.isEmpty()) {
            return argv;
        }
        StringBuilder cur = new StringBuilder();
        int i = 0;
        for (; i < trimmed.length() && argv.size() < 256; i++) {
            char c = trimmed.charAt(i);
            if (c == ' ' || c == '\t') {
                if (cur.length() > 0) {
                    argv.add(cur.toString());
                    cur.setLength(0);
                }
            } else {
                cur.append(c);
            }
        }
        if (cur.length() > 0 && argv.size() < 256) {
            argv.add(cur.toString());
            cur.setLength(0);
        }
        if (acc != null) {
            if (cur.length() > 0) {
                acc.truncated = true;
            } else {
                while (i < trimmed.length()) {
                    char rem = trimmed.charAt(i);
                    if (rem != ' ' && rem != '\t') {
                        acc.truncated = true;
                        break;
                    }
                    i++;
                }
            }
        }
        return argv;
    }

    static String basename(String argv0) {
        if (argv0 == null) {
            return "";
        }
        String trimmed = argv0.trim();
        int slash = Math.max(trimmed.lastIndexOf('/'), trimmed.lastIndexOf('\\'));
        return slash >= 0 && slash + 1 < trimmed.length() ? trimmed.substring(slash + 1) : trimmed;
    }

    static String sha256Hex(String canonical) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashed = digest.digest(canonical.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(hashed.length * 2);
            for (int i = 0; i < hashed.length; i++) {
                int v = hashed[i] & 0xff;
                if (v < 16) {
                    sb.append('0');
                }
                sb.append(Integer.toHexString(v));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            return "";
        }
    }
}

package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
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
            String fullArgv) {
        public Summary {
            binaries =
                    binaries == null
                            ? Collections.<String>emptyList()
                            : Collections.unmodifiableList(new ArrayList<String>(binaries));
            stepsSha256 = stepsSha256 == null ? "" : stepsSha256;
            preview = preview == null ? "" : preview;
            fullArgv = fullArgv == null ? "" : fullArgv;
        }
    }

    private LeaseStepSummaryFormatter() {}

    public static Summary fromInterrupt(AguiInterruptEnvelope.Interrupt interrupt) {
        if (interrupt == null) {
            return format(Collections.<Step>emptyList(), "");
        }
        List<Step> steps = parseSteps(interrupt.canonicalPayload());
        String signed = interrupt.payloadSha256() == null ? "" : interrupt.payloadSha256();
        String declaredSteps = declaredStepsSha256(interrupt.canonicalPayload());
        String digest = declaredSteps.isEmpty() ? signed : declaredSteps;
        return format(steps, digest);
    }

    public static Summary format(List<Step> steps) {
        return format(steps, "");
    }

    public static Summary format(List<Step> steps, String fallbackSha256) {
        List<Step> safe = steps == null ? Collections.<Step>emptyList() : steps;
        LinkedHashSet<String> binaries = new LinkedHashSet<String>();
        StringBuilder full = new StringBuilder();
        StringBuilder canonical = new StringBuilder();
        int count = 0;
        for (int i = 0; i < safe.size() && count < MAX_STEPS; i++) {
            Step step = safe.get(i);
            if (step == null || step.argv().isEmpty()) {
                continue;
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
                String arg = step.argv().get(a) == null ? "" : step.argv().get(a);
                full.append(arg);
                canonical.append(arg);
            }
            canonical.append('\n');
            String base = basename(step.argv().get(0));
            if (!base.isEmpty()) {
                binaries.add(base);
            }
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
        if (!sha.isEmpty()) {
            preview.append(" · ").append(sha);
        }
        return new Summary(count, new ArrayList<String>(binaries), sha, preview.toString(), full.toString());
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
     * Fails closed when either digest or payload is missing or mismatched.
     */
    public static boolean verifyPayloadDigest(AguiInterruptEnvelope.Interrupt interrupt) {
        if (interrupt == null || interrupt.canonicalPayload() == null || interrupt.payloadSha256() == null) {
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
        if (canonicalPayload == null) {
            return Collections.emptyList();
        }
        String trimmed = canonicalPayload.trim();
        if (trimmed.isEmpty()) {
            return Collections.emptyList();
        }
        if (trimmed.charAt(0) == '{') {
            try {
                Map<String, Object> map =
                        StrictJson.parseObjectRejectingDuplicateKeys(
                                trimmed,
                                AguiInterruptEnvelope.MAX_PAYLOAD_CHARS,
                                StrictJson.DEFAULT_MAX_DEPTH);
                List<Step> fromSteps = stepsFromValue(map.get("steps"));
                if (!fromSteps.isEmpty()) {
                    return fromSteps;
                }
                Step single = stepFromValue(map.get("argv"));
                if (single == null) {
                    single = stepFromValue(map.get("command"));
                }
                if (single == null) {
                    single = mcpToolStepFromMap(map);
                }
                if (single != null) {
                    return Collections.singletonList(single);
                }
            } catch (RuntimeException ignored) {
                // Fall through to a single raw command line.
            }
        }
        return Collections.singletonList(new Step(splitCommand(trimmed)));
    }

    private static List<Step> stepsFromValue(Object raw) {
        if (!(raw instanceof List)) {
            return Collections.emptyList();
        }
        List<?> list = (List<?>) raw;
        List<Step> out = new ArrayList<Step>();
        for (int i = 0; i < list.size() && out.size() < MAX_STEPS; i++) {
            Step step = stepFromValue(list.get(i));
            if (step != null) {
                out.add(step);
            }
        }
        return out;
    }

    private static Step stepFromValue(Object raw) {
        if (raw instanceof List) {
            List<?> list = (List<?>) raw;
            List<String> argv = new ArrayList<String>();
            int chars = 0;
            for (int i = 0; i < list.size(); i++) {
                Object item = list.get(i);
                String text = item == null ? "" : String.valueOf(item);
                chars += text.length();
                if (chars > MAX_ARGV_CHARS) {
                    break;
                }
                argv.add(text);
            }
            return argv.isEmpty() ? null : new Step(argv);
        }
        if (raw instanceof Map) {
            @SuppressWarnings("unchecked")
            Map<String, Object> map = (Map<String, Object>) raw;
            Step nested = stepFromValue(map.get("argv"));
            if (nested != null) {
                return nested;
            }
            return stepFromValue(map.get("command"));
        }
        if (raw instanceof String) {
            List<String> argv = splitCommand((String) raw);
            return argv.isEmpty() ? null : new Step(argv);
        }
        return null;
    }

    private static Step mcpToolStepFromMap(Map<String, Object> map) {
        Object toolRaw = map.get("tool");
        if (toolRaw == null) {
            toolRaw = map.get("tool_name");
        }
        if (toolRaw == null) {
            toolRaw = map.get("toolName");
        }
        if (!(toolRaw instanceof String)) {
            return null;
        }
        String tool = ((String) toolRaw).trim();
        if (tool.isEmpty()) {
            return null;
        }
        Object argsRaw = map.get("arguments");
        if (argsRaw == null) {
            argsRaw = map.get("args");
        }
        List<String> argv = new ArrayList<String>();
        argv.add(tool);
        if (argsRaw != null) {
            String canonicalArgs = SensitiveTokenRedactor.redact(AguiCanonicalJson.canonicalize(argsRaw));
            if (canonicalArgs.length() > MAX_ARGV_CHARS) {
                canonicalArgs = canonicalArgs.substring(0, MAX_ARGV_CHARS);
            }
            if (!canonicalArgs.isEmpty()) {
                argv.add(canonicalArgs);
            }
        }
        return new Step(argv);
    }

    static List<String> splitCommand(String command) {
        List<String> argv = new ArrayList<String>();
        if (command == null) {
            return argv;
        }
        String trimmed = command.trim();
        if (trimmed.isEmpty()) {
            return argv;
        }
        StringBuilder cur = new StringBuilder();
        for (int i = 0; i < trimmed.length() && argv.size() < 256; i++) {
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
        if (cur.length() > 0) {
            argv.add(cur.toString());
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

package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Canonical AG-UI 1.0 interrupt envelope and signed resume binding. Enforces
 * {@code MAX_APPROVALS = 1}, replay-nonce single use, expiry, and cross-run/tenant matching.
 */
public final class AguiInterruptEnvelope {

    public static final int MAX_APPROVALS = 1;
    public static final int MAX_PAYLOAD_CHARS = 8_192;
    public static final int MAX_ID_CHARS = 128;
    public static final String OUTCOME_INTERRUPT = "interrupt";
    public static final String DECISION_APPROVE = "approve";
    public static final String DECISION_REJECT = "reject";
    public static final String EVENT_RUN_FINISHED = "RUN_FINISHED";

    /** Reach-scoped approval labels shown on the zero-SIGWINCH overlay card. */
    public enum ApprovalReach {
        THIS_ACTION("this_action", "Allow once"),
        THIS_CONVERSATION("this_conversation", "Allow for this session"),
        HANDLED("handled", "I did it myself"),
        NONE("none", "Deny");

        private final String wireName;
        private final String label;

        ApprovalReach(String wireName, String label) {
            this.wireName = wireName;
            this.label = label;
        }

        public String wireName() {
            return wireName;
        }

        public String label() {
            return label;
        }

        public static ApprovalReach fromWireName(String raw) {
            if (raw == null) {
                return NONE;
            }
            String norm = raw.trim().toLowerCase(Locale.ROOT);
            if ("this_action".equals(norm) || "allow_once".equals(norm) || "approve".equals(norm)) {
                return THIS_ACTION;
            }
            if ("this_conversation".equals(norm) || "allow_session".equals(norm)) {
                return THIS_CONVERSATION;
            }
            if ("handled".equals(norm) || "i_did_it".equals(norm)) {
                return HANDLED;
            }
            return NONE;
        }
    }

    public record Interrupt(
            String tenantId,
            String runId,
            String interruptId,
            String payloadSha256,
            String batchLeaseScope,
            String nonce,
            long expiresAtEpochMs,
            String canonicalPayload) {}

    public record Resume(
            String tenantId,
            String runId,
            String interruptId,
            String payloadSha256,
            String decision,
            String batchLeaseScope,
            String nonce,
            long expiresAtEpochMs,
            String alg,
            String signatureP1363Hex) {}

    private AguiInterruptEnvelope() {}

    public static Interrupt parseSseOrNdjson(String raw) {
        String bounded = AguiCanonicalJson.requireBounded(raw, MAX_PAYLOAD_CHARS);
        String json = extractJsonPayload(bounded);
        Map<String, Object> map = StrictJson.parseObjectRejectingDuplicateKeys(
                json, MAX_PAYLOAD_CHARS, StrictJson.DEFAULT_MAX_DEPTH);
        return parseInterruptMap(map);
    }

    public static Interrupt parseInterruptMap(Map<String, Object> map) {
        Objects.requireNonNull(map, "map");
        String eventType = firstString(map, "type", "event");
        if (eventType != null && !EVENT_RUN_FINISHED.equals(eventType) && !"interrupt".equals(eventType)) {
            throw new IllegalArgumentException("AG-UI event must be RUN_FINISHED interrupt");
        }
        String outcome = firstString(map, "outcome");
        if (outcome != null && !OUTCOME_INTERRUPT.equals(outcome)) {
            throw new IllegalArgumentException("AG-UI outcome must be interrupt");
        }
        String tenantId = requireId("tenant_id", firstString(map, "tenant_id", "tenantId"));
        String runId = requireId("run_id", firstString(map, "run_id", "runId"));
        String interruptId = requireId("interrupt_id", firstString(map, "interrupt_id", "interruptId"));
        String nonce = requireId("nonce", firstString(map, "nonce"));
        String scope = firstString(map, "batch_lease_scope", "batchLeaseScope");
        if (scope == null || scope.trim().isEmpty()) {
            scope = "single";
        } else {
            scope = scope.trim();
        }
        Long expires = firstLong(map, "expires_at", "expiresAt");
        if (expires == null || expires.longValue() <= 0L) {
            throw new IllegalArgumentException("expires_at must be a positive epoch millis");
        }
        Object payload = map.get("payload");
        String canonicalPayload;
        String payloadSha;
        String declaredSha = firstString(map, "payload_sha256", "payloadSha256");
        if (payload != null) {
            canonicalPayload = AguiCanonicalJson.canonicalize(payload);
            payloadSha = sha256Hex(canonicalPayload);
            if (declaredSha != null && !declaredSha.trim().isEmpty()
                    && !payloadSha.equalsIgnoreCase(declaredSha.trim())) {
                throw new IllegalArgumentException("payload_sha256 does not match canonical payload");
            }
        } else if (declaredSha != null && declaredSha.trim().length() == 64) {
            canonicalPayload = "";
            payloadSha = declaredSha.trim().toLowerCase(Locale.ROOT);
        } else {
            throw new IllegalArgumentException("interrupt payload or payload_sha256 is required");
        }
        return new Interrupt(
                tenantId, runId, interruptId, payloadSha, scope, nonce, expires.longValue(), canonicalPayload);
    }

    public static String canonicalResumeJson(Resume resume) {
        Objects.requireNonNull(resume, "resume");
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("alg", resume.alg());
        map.put("batch_lease_scope", resume.batchLeaseScope());
        map.put("decision", resume.decision());
        map.put("expires_at", Long.valueOf(resume.expiresAtEpochMs()));
        map.put("interrupt_id", resume.interruptId());
        map.put("nonce", resume.nonce());
        map.put("payload_sha256", resume.payloadSha256());
        map.put("run_id", resume.runId());
        map.put("tenant_id", resume.tenantId());
        return AguiCanonicalJson.canonicalize(map);
    }

    public static byte[] signingBytes(Resume resume) {
        return canonicalResumeJson(resume).getBytes(StandardCharsets.UTF_8);
    }

    /** Wire resume includes the signature. Signing bytes stay {@link #canonicalResumeJson}. */
    public static String wireResumeJson(Resume resume) {
        Objects.requireNonNull(resume, "resume");
        if (resume.signatureP1363Hex() == null || resume.signatureP1363Hex().trim().isEmpty()) {
            throw new IllegalArgumentException("resume signature is required");
        }
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("alg", resume.alg());
        map.put("batch_lease_scope", resume.batchLeaseScope());
        map.put("decision", resume.decision());
        map.put("expires_at", Long.valueOf(resume.expiresAtEpochMs()));
        map.put("interrupt_id", resume.interruptId());
        map.put("nonce", resume.nonce());
        map.put("payload_sha256", resume.payloadSha256());
        map.put("run_id", resume.runId());
        map.put("signature", resume.signatureP1363Hex().trim().toLowerCase(Locale.ROOT));
        map.put("tenant_id", resume.tenantId());
        return AguiCanonicalJson.canonicalize(map);
    }

    public static Resume parseResume(String raw) {
        String bounded = AguiCanonicalJson.requireBounded(raw, MAX_PAYLOAD_CHARS);
        Map<String, Object> map = StrictJson.parseObjectRejectingDuplicateKeys(
                bounded, MAX_PAYLOAD_CHARS, StrictJson.DEFAULT_MAX_DEPTH);
        String tenantId = requireId("tenant_id", firstString(map, "tenant_id", "tenantId"));
        String runId = requireId("run_id", firstString(map, "run_id", "runId"));
        String interruptId = requireId("interrupt_id", firstString(map, "interrupt_id", "interruptId"));
        String nonce = requireId("nonce", firstString(map, "nonce"));
        String payloadSha = firstString(map, "payload_sha256", "payloadSha256");
        if (payloadSha == null || payloadSha.trim().length() != 64) {
            throw new IllegalArgumentException("payload_sha256 is required");
        }
        String decision = normalizeDecision(firstString(map, "decision"));
        String scope = firstString(map, "batch_lease_scope", "batchLeaseScope");
        if (scope == null || scope.trim().isEmpty()) {
            scope = "single";
        } else {
            scope = scope.trim();
        }
        Long expires = firstLong(map, "expires_at", "expiresAt");
        if (expires == null || expires.longValue() <= 0L) {
            throw new IllegalArgumentException("expires_at must be a positive epoch millis");
        }
        String alg = firstString(map, "alg");
        if (alg == null || alg.trim().isEmpty()) {
            throw new IllegalArgumentException("alg is required");
        }
        String signature = firstString(map, "signature", "signatureP1363Hex");
        if (signature == null || signature.trim().isEmpty()) {
            throw new IllegalArgumentException("resume signature is required");
        }
        return new Resume(
                tenantId,
                runId,
                interruptId,
                payloadSha.trim().toLowerCase(Locale.ROOT),
                decision,
                scope,
                nonce,
                expires.longValue(),
                alg.trim(),
                signature.trim().toLowerCase(Locale.ROOT));
    }

    public static Resume unsignedResume(Interrupt interrupt, String decision) {
        Objects.requireNonNull(interrupt, "interrupt");
        String normalized = normalizeDecision(decision);
        return new Resume(
                interrupt.tenantId(),
                interrupt.runId(),
                interrupt.interruptId(),
                interrupt.payloadSha256(),
                normalized,
                interrupt.batchLeaseScope(),
                interrupt.nonce(),
                interrupt.expiresAtEpochMs(),
                "ES256",
                "");
    }

    public static void assertBinding(Interrupt interrupt, Resume resume, long nowEpochMs) {
        Objects.requireNonNull(interrupt, "interrupt");
        Objects.requireNonNull(resume, "resume");
        if (!interrupt.tenantId().equals(resume.tenantId())) {
            throw new IllegalArgumentException("cross-tenant resume rejected");
        }
        if (!interrupt.runId().equals(resume.runId())) {
            throw new IllegalArgumentException("cross-run resume rejected");
        }
        if (!interrupt.interruptId().equals(resume.interruptId())) {
            throw new IllegalArgumentException("interrupt_id mismatch");
        }
        if (!interrupt.payloadSha256().equalsIgnoreCase(resume.payloadSha256())) {
            throw new IllegalArgumentException("payload_sha256 mismatch");
        }
        if (!interrupt.nonce().equals(resume.nonce())) {
            throw new IllegalArgumentException("nonce mismatch");
        }
        if (resume.expiresAtEpochMs() != interrupt.expiresAtEpochMs()) {
            throw new IllegalArgumentException("expires_at mismatch");
        }
        if (nowEpochMs > interrupt.expiresAtEpochMs()) {
            throw new IllegalArgumentException("interrupt lease expired");
        }
        normalizeDecision(resume.decision());
    }

    public static String sha256Hex(String text) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(text.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(64);
            for (int i = 0; i < hash.length; i++) {
                int v = hash[i] & 0xff;
                if (v < 16) {
                    sb.append('0');
                }
                sb.append(Integer.toHexString(v));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    public static final class ApprovalLedger {
        private final ConcurrentHashMap<String, Integer> approvalsByInterrupt = new ConcurrentHashMap<>();
        private final ConcurrentHashMap<String, Long> usedNonces = new ConcurrentHashMap<>();

        public void consume(Interrupt interrupt, Resume resume, long nowEpochMs) {
            assertBinding(interrupt, resume, nowEpochMs);
            Long previous = usedNonces.putIfAbsent(resume.nonce(), Long.valueOf(resume.expiresAtEpochMs()));
            if (previous != null) {
                throw new IllegalArgumentException("replay nonce reused");
            }
            Integer count = approvalsByInterrupt.merge(interrupt.interruptId(), Integer.valueOf(1), Integer::sum);
            if (count.intValue() > MAX_APPROVALS) {
                throw new IllegalArgumentException("MAX_APPROVALS=1 overflow");
            }
        }
    }

    private static String extractJsonPayload(String raw) {
        String trimmed = raw.trim();
        if (trimmed.startsWith("{")) {
            return trimmed;
        }
        String[] lines = trimmed.replace("\r\n", "\n").replace('\r', '\n').split("\n");
        StringBuilder data = new StringBuilder();
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            if (line.startsWith("data:")) {
                if (data.length() > 0) {
                    data.append('\n');
                }
                data.append(line.substring(5).trim());
            }
        }
        if (data.length() == 0) {
            throw new IllegalArgumentException("SSE/NDJSON interrupt payload missing");
        }
        return data.toString();
    }

    private static String requireId(String field, String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            throw new IllegalArgumentException(field + " is required");
        }
        String value = raw.trim();
        if (value.length() > MAX_ID_CHARS) {
            throw new IllegalArgumentException(field + " exceeds " + MAX_ID_CHARS + " chars");
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x21 || c > 0x7e) {
                throw new IllegalArgumentException(field + " contains illegal characters");
            }
        }
        return value;
    }

    private static String normalizeDecision(String decision) {
        if (decision == null) {
            throw new IllegalArgumentException("decision is required");
        }
        String normalized = decision.trim().toLowerCase(Locale.ROOT);
        if (!DECISION_APPROVE.equals(normalized) && !DECISION_REJECT.equals(normalized)) {
            throw new IllegalArgumentException("decision must be approve or reject");
        }
        return normalized;
    }

    private static String firstString(Map<String, Object> map, String... keys) {
        for (int i = 0; i < keys.length; i++) {
            Object v = map.get(keys[i]);
            if (v instanceof String s) {
                return s;
            }
        }
        return null;
    }

    private static Long firstLong(Map<String, Object> map, String... keys) {
        for (int i = 0; i < keys.length; i++) {
            Object v = map.get(keys[i]);
            if (v instanceof Number n) {
                return Long.valueOf(n.longValue());
            }
        }
        return null;
    }
}

package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.AguiInterruptEnvelope;
import io.shafthq.chaosterm.core.AguiSignatureVerifier;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Fail-closed AG-UI resume gate. A resume is applied only when the daemon already
 * holds the interrupt, a pinned approval key, and a matching signature.
 */
public final class AguiResumeGate {

    private final ConcurrentHashMap<String, AguiInterruptEnvelope.Interrupt> interrupts =
            new ConcurrentHashMap<>();
    private final AguiInterruptEnvelope.ApprovalLedger ledger = new AguiInterruptEnvelope.ApprovalLedger();
    private final AtomicReference<byte[]> approvalSpki = new AtomicReference<>();
    private final AtomicReference<String> pinnedClientId = new AtomicReference<>();
    private final ConcurrentHashMap<String, Long> reviewNonces = new ConcurrentHashMap<>();

    public synchronized void pinApprovalKey(String base64Spki) {
        pinApprovalKey(base64Spki, "unbound");
    }

    public synchronized void pinApprovalKey(String base64Spki, String clientId) {
        if (base64Spki == null || base64Spki.trim().isEmpty()) {
            throw new IllegalArgumentException("approval key is required");
        }
        byte[] spki;
        try {
            spki = Base64.getDecoder().decode(base64Spki.trim());
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("approval key is not base64", ex);
        }
        if (spki.length < 32) {
            throw new IllegalArgumentException("approval key is too short");
        }
        String id = (clientId == null || clientId.isBlank()) ? "unbound" : clientId.trim();
        String expected = System.getenv("CHAOSTERM_AGUI_APPROVAL_SPKI");
        if (expected != null && !expected.isBlank()) {
            byte[] pinnedExpected;
            try {
                pinnedExpected = Base64.getDecoder().decode(expected.trim());
            } catch (IllegalArgumentException ex) {
                throw new IllegalArgumentException("configured approval key is not base64", ex);
            }
            if (!MessageDigest.isEqual(pinnedExpected, spki)) {
                throw new IllegalArgumentException("approval key mismatch");
            }
        }
        byte[] current = approvalSpki.get();
        if (current != null) {
            if (!MessageDigest.isEqual(current, spki)) {
                throw new IllegalArgumentException("approval key mismatch");
            }
            String owner = pinnedClientId.get();
            if (owner == null || owner.isEmpty() || "unbound".equals(owner)) {
                if (!"unbound".equals(id)) {
                    pinnedClientId.set(id);
                }
                return;
            }
            if (!owner.equals(id) && !"unbound".equals(id)) {
                throw new IllegalArgumentException("approval key is pinned to another client");
            }
            return;
        }
        approvalSpki.set(spki);
        pinnedClientId.set(id);
    }

    public String pinnedClientId() {
        String id = pinnedClientId.get();
        return id == null ? "" : id;
    }

    public boolean hasPinnedApprovalKey() {
        return approvalSpki.get() != null;
    }

    public String rememberInterrupt(String interruptJson) {
        AguiInterruptEnvelope.Interrupt interrupt = AguiInterruptEnvelope.parseSseOrNdjson(interruptJson);
        interrupts.put(interrupt.interruptId(), interrupt);
        return interruptJson;
    }

    public AguiInterruptEnvelope.Resume acceptResume(String resumeJson, long nowEpochMs) {
        AguiInterruptEnvelope.Resume resume = AguiInterruptEnvelope.parseResume(resumeJson);
        AguiInterruptEnvelope.Interrupt interrupt = interrupts.get(resume.interruptId());
        if (interrupt == null) {
            throw new IllegalArgumentException("no pending AG-UI interrupt");
        }
        byte[] key = approvalSpki.get();
        if (key == null) {
            throw new IllegalArgumentException("approval key is not registered");
        }
        if (!AguiSignatureVerifier.verifyResume(interrupt, resume, key, nowEpochMs)) {
            throw new IllegalArgumentException("AG-UI resume signature rejected");
        }
        ledger.consume(interrupt, resume, nowEpochMs);
        interrupts.remove(interrupt.interruptId(), interrupt);
        return resume;
    }

    public String acceptReviewConfirm(String confirmJson, String clientId, long nowEpochMs) {
        String owner = pinnedClientId();
        String id = (clientId == null || clientId.isBlank()) ? "unbound" : clientId.trim();
        if (!owner.isEmpty() && !"unbound".equals(owner) && !owner.equals(id)) {
            throw new IllegalArgumentException("review confirm client mismatch");
        }
        AguiInterruptEnvelope.Resume resume = AguiInterruptEnvelope.parseResume(confirmJson);
        if (!"review".equals(resume.tenantId())) {
            throw new IllegalArgumentException("review confirm tenant rejected");
        }
        byte[] key = approvalSpki.get();
        if (key == null) {
            throw new IllegalArgumentException("approval key is not registered");
        }
        AguiInterruptEnvelope.Interrupt synthetic =
                new AguiInterruptEnvelope.Interrupt(
                        resume.tenantId(),
                        resume.runId(),
                        resume.interruptId(),
                        resume.payloadSha256(),
                        resume.batchLeaseScope(),
                        resume.nonce(),
                        resume.expiresAtEpochMs(),
                        "");
        if (!AguiSignatureVerifier.verifyResume(synthetic, resume, key, nowEpochMs)) {
            throw new IllegalArgumentException("review confirm signature rejected");
        }
        Long previous = reviewNonces.putIfAbsent(resume.nonce(), Long.valueOf(resume.expiresAtEpochMs()));
        if (previous != null) {
            throw new IllegalArgumentException("review confirm nonce reused");
        }
        return AguiInterruptEnvelope.wireResumeJson(resume);
    }
}

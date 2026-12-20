package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.AguiInterruptEnvelope;
import io.shafthq.chaosterm.core.AguiSignatureVerifier;
import java.util.Base64;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Fail-closed AG-UI resume gate. A resume is applied only when the daemon already
 * holds the interrupt, a pinned approval key, and a matching signature.
 */
public final class AguiResumeGate {

    private final ConcurrentHashMap<String, AguiInterruptEnvelope.Interrupt> interrupts =
            new ConcurrentHashMap<>();
    private final AguiInterruptEnvelope.ApprovalLedger ledger = new AguiInterruptEnvelope.ApprovalLedger();
    private volatile byte[] approvalSpki;

    public void pinApprovalKey(String base64Spki) {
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
        byte[] current = approvalSpki;
        if (current != null && !java.util.Arrays.equals(current, spki)) {
            throw new IllegalArgumentException("approval key mismatch");
        }
        approvalSpki = spki;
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
        byte[] key = approvalSpki;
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
}

package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.AguiInterruptEnvelope;
import io.shafthq.chaosterm.core.AguiSignatureVerifier;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class AguiResumeGateTest {

    @Test
    public void signedResumeIsAcceptedOnceAndUnsignedResumeIsRejected() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = kpg.generateKeyPair();
        long exp = System.currentTimeMillis() + 60_000L;
        String interruptJson =
                "{\"type\":\"RUN_FINISHED\",\"outcome\":\"interrupt\",\"tenant_id\":\"t1\",\"run_id\":\"r1\","
                        + "\"interrupt_id\":\"i1\",\"payload\":{\"ok\":true},\"nonce\":\"n1\",\"expires_at\":"
                        + exp
                        + "}";
        AguiInterruptEnvelope.Interrupt interrupt = AguiInterruptEnvelope.parseSseOrNdjson(interruptJson);
        AguiInterruptEnvelope.Resume unsigned = AguiInterruptEnvelope.unsignedResume(interrupt, "approve");
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(kp.getPrivate());
        signer.update(AguiInterruptEnvelope.signingBytes(unsigned));
        String sig = AguiSignatureVerifier.bytesToHex(AguiSignatureVerifier.p1363FromDer(signer.sign()));
        AguiInterruptEnvelope.Resume signed =
                new AguiInterruptEnvelope.Resume(
                        unsigned.tenantId(),
                        unsigned.runId(),
                        unsigned.interruptId(),
                        unsigned.payloadSha256(),
                        unsigned.decision(),
                        unsigned.batchLeaseScope(),
                        unsigned.nonce(),
                        unsigned.expiresAtEpochMs(),
                        "ES256",
                        sig);

        AguiResumeGate gate = new AguiResumeGate();
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> gate.acceptResume(AguiInterruptEnvelope.wireResumeJson(signed), System.currentTimeMillis()));
        gate.rememberInterrupt(interruptJson);
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> gate.acceptResume(AguiInterruptEnvelope.wireResumeJson(signed), System.currentTimeMillis()));
        gate.pinApprovalKey(Base64.getEncoder().encodeToString(kp.getPublic().getEncoded()));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> gate.acceptResume(AguiInterruptEnvelope.canonicalResumeJson(signed), System.currentTimeMillis()));
        Assert.assertEquals(gate.acceptResume(AguiInterruptEnvelope.wireResumeJson(signed), System.currentTimeMillis()).decision(), "approve");
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> gate.acceptResume(AguiInterruptEnvelope.wireResumeJson(signed), System.currentTimeMillis()));
    }

    @Test
    public void secondDifferentApprovalKeyIsRejectedAfterAtomicPin() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair first = kpg.generateKeyPair();
        KeyPair second = kpg.generateKeyPair();
        AguiResumeGate gate = new AguiResumeGate();
        gate.pinApprovalKey(Base64.getEncoder().encodeToString(first.getPublic().getEncoded()), "phone-a");
        gate.pinApprovalKey(Base64.getEncoder().encodeToString(first.getPublic().getEncoded()), "phone-a");
        Assert.assertEquals(gate.pinnedClientId(), "phone-a");
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> gate.pinApprovalKey(Base64.getEncoder().encodeToString(second.getPublic().getEncoded()), "phone-b"));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> gate.pinApprovalKey(Base64.getEncoder().encodeToString(first.getPublic().getEncoded()), "phone-b"));
    }

    @Test
    public void signedReviewConfirmIsAcceptedOnce() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = kpg.generateKeyPair();
        long exp = System.currentTimeMillis() + 60_000L;
        AguiInterruptEnvelope.Resume unsigned =
                new AguiInterruptEnvelope.Resume(
                        "review",
                        "reviewid1",
                        "reviewid1",
                        "0000000000000000000000000000000000000000000000000000000000000000",
                        "approve",
                        "single",
                        "reviewnonce",
                        exp,
                        "ES256",
                        "");
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(kp.getPrivate());
        signer.update(AguiInterruptEnvelope.signingBytes(unsigned));
        String sig = AguiSignatureVerifier.bytesToHex(AguiSignatureVerifier.p1363FromDer(signer.sign()));
        AguiInterruptEnvelope.Resume signed =
                new AguiInterruptEnvelope.Resume(
                        unsigned.tenantId(),
                        unsigned.runId(),
                        unsigned.interruptId(),
                        unsigned.payloadSha256(),
                        unsigned.decision(),
                        unsigned.batchLeaseScope(),
                        unsigned.nonce(),
                        unsigned.expiresAtEpochMs(),
                        "ES256",
                        sig);
        String wire = AguiInterruptEnvelope.wireResumeJson(signed);
        AguiResumeGate gate = new AguiResumeGate();
        gate.pinApprovalKey(Base64.getEncoder().encodeToString(kp.getPublic().getEncoded()), "phone-a");
        Assert.assertEquals(gate.acceptReviewConfirm(wire, "phone-a", System.currentTimeMillis()).contains("signature"), true);
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> gate.acceptReviewConfirm(wire, "phone-a", System.currentTimeMillis()));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> gate.acceptReviewConfirm(wire, "phone-b", System.currentTimeMillis()));
    }
}

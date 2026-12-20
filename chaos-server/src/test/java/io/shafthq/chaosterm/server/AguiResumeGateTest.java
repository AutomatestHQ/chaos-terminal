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
}

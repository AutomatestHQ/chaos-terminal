package io.shafthq.chaosterm.core;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.LinkedHashMap;
import java.util.Map;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class AguiInterruptEnvelopeTest {

    @Test
    public void canonicalJsonIsKeyOrderIndependentAndDeterministic() {
        Map<String, Object> a = new LinkedHashMap<>();
        a.put("z", "last");
        a.put("a", Integer.valueOf(1));
        Map<String, Object> b = new LinkedHashMap<>();
        b.put("a", Integer.valueOf(1));
        b.put("z", "last");
        Assert.assertEquals(AguiCanonicalJson.canonicalize(a), "{\"a\":1,\"z\":\"last\"}");
        Assert.assertEquals(AguiCanonicalJson.canonicalize(a), AguiCanonicalJson.canonicalize(b));
    }

    @Test
    public void interruptParseBindingReplayExpiryAndMaxApprovals() {
        long exp = System.currentTimeMillis() + 60_000L;
        String json =
                "{\"type\":\"RUN_FINISHED\",\"outcome\":\"interrupt\",\"tenant_id\":\"tenant-a\","
                        + "\"run_id\":\"run-1\",\"interrupt_id\":\"int-1\",\"payload\":{\"k\":\"v\"},"
                        + "\"nonce\":\"nonce-1\",\"expires_at\":"
                        + exp
                        + "}";
        AguiInterruptEnvelope.Interrupt interrupt = AguiInterruptEnvelope.parseSseOrNdjson(
                "event: RUN_FINISHED\ndata: " + json + "\n");
        Assert.assertEquals(interrupt.payloadSha256().length(), 64);
        AguiInterruptEnvelope.Resume resume =
                AguiInterruptEnvelope.unsignedResume(interrupt, "approve");
        AguiInterruptEnvelope.ApprovalLedger ledger = new AguiInterruptEnvelope.ApprovalLedger();
        ledger.consume(interrupt, resume, System.currentTimeMillis());
        Assert.assertThrows(IllegalArgumentException.class, () -> ledger.consume(interrupt, resume, System.currentTimeMillis()));

        AguiInterruptEnvelope.Resume crossRun = new AguiInterruptEnvelope.Resume(
                interrupt.tenantId(),
                "run-OTHER",
                interrupt.interruptId(),
                interrupt.payloadSha256(),
                "approve",
                interrupt.batchLeaseScope(),
                "nonce-2",
                interrupt.expiresAtEpochMs(),
                "ES256",
                "");
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> AguiInterruptEnvelope.assertBinding(interrupt, crossRun, System.currentTimeMillis()));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> AguiInterruptEnvelope.assertBinding(interrupt, resume, exp + 1L));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> AguiInterruptEnvelope.parseSseOrNdjson("{\"outcome\":\"interrupt\"}"));
        String oversized = "x".repeat(AguiInterruptEnvelope.MAX_PAYLOAD_CHARS + 8);
        Assert.assertThrows(IllegalArgumentException.class, () -> AguiInterruptEnvelope.parseSseOrNdjson(oversized));
    }

    @Test
    public void es256P1363RoundTripAndTamperReject() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = kpg.generateKeyPair();
        long exp = System.currentTimeMillis() + 60_000L;
        AguiInterruptEnvelope.Interrupt interrupt = AguiInterruptEnvelope.parseSseOrNdjson(
                "{\"type\":\"RUN_FINISHED\",\"outcome\":\"interrupt\",\"tenant_id\":\"t1\",\"run_id\":\"r1\","
                        + "\"interrupt_id\":\"i1\",\"payload\":{\"ok\":true},\"nonce\":\"n1\",\"expires_at\":"
                        + exp
                        + "}");
        AguiInterruptEnvelope.Resume unsigned = AguiInterruptEnvelope.unsignedResume(interrupt, "reject");
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(kp.getPrivate());
        signer.update(AguiInterruptEnvelope.signingBytes(unsigned));
        byte[] p1363 = AguiSignatureVerifier.p1363FromDer(signer.sign());
        Assert.assertEquals(p1363.length, 64);
        AguiInterruptEnvelope.Resume signed = new AguiInterruptEnvelope.Resume(
                unsigned.tenantId(),
                unsigned.runId(),
                unsigned.interruptId(),
                unsigned.payloadSha256(),
                unsigned.decision(),
                unsigned.batchLeaseScope(),
                unsigned.nonce(),
                unsigned.expiresAtEpochMs(),
                "ES256",
                AguiSignatureVerifier.bytesToHex(p1363));
        Assert.assertTrue(
                AguiSignatureVerifier.verifyResume(
                        interrupt, signed, kp.getPublic().getEncoded(), System.currentTimeMillis()));
        AguiInterruptEnvelope.Resume tampered = new AguiInterruptEnvelope.Resume(
                signed.tenantId(),
                signed.runId(),
                signed.interruptId(),
                signed.payloadSha256(),
                "approve",
                signed.batchLeaseScope(),
                signed.nonce(),
                signed.expiresAtEpochMs(),
                "ES256",
                signed.signatureP1363Hex());
        Assert.assertFalse(
                AguiSignatureVerifier.verifyResume(
                        interrupt, tampered, kp.getPublic().getEncoded(), System.currentTimeMillis()));
        String wire = AguiInterruptEnvelope.wireResumeJson(signed);
        Assert.assertTrue(wire.contains("\"signature\":\"" + signed.signatureP1363Hex() + "\""));
        Assert.assertFalse(AguiInterruptEnvelope.canonicalResumeJson(signed).contains("signature"));
        AguiInterruptEnvelope.Resume parsed = AguiInterruptEnvelope.parseResume(wire);
        Assert.assertEquals(parsed.signatureP1363Hex(), signed.signatureP1363Hex());
        Assert.assertTrue(
                AguiSignatureVerifier.verifyResume(
                        interrupt, parsed, kp.getPublic().getEncoded(), System.currentTimeMillis()));
        Assert.assertThrows(
                IllegalArgumentException.class, () -> AguiInterruptEnvelope.wireResumeJson(unsigned));
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> AguiInterruptEnvelope.parseResume(AguiInterruptEnvelope.canonicalResumeJson(signed)));
    }
}

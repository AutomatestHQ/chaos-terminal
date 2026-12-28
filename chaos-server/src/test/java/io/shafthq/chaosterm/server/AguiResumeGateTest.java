package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.AguiInterruptEnvelope;
import io.shafthq.chaosterm.core.AguiSignatureVerifier;
import io.shafthq.chaosterm.core.ClockSkewValidator;
import io.shafthq.chaosterm.core.LockHashEngine;
import io.shafthq.chaosterm.core.PinnedEcdhE2eeChannel;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import org.assertj.core.api.Assertions;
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
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> gate.acceptResume(AguiInterruptEnvelope.wireResumeJson(signed), System.currentTimeMillis()));
        gate.rememberInterrupt(interruptJson);
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> gate.acceptResume(AguiInterruptEnvelope.wireResumeJson(signed), System.currentTimeMillis()));
        gate.pinApprovalKey(Base64.getEncoder().encodeToString(kp.getPublic().getEncoded()));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> gate.acceptResume(AguiInterruptEnvelope.canonicalResumeJson(signed), System.currentTimeMillis()));
        Assertions.assertThat(gate.acceptResume(AguiInterruptEnvelope.wireResumeJson(signed), System.currentTimeMillis()).decision()).isEqualTo("approve");
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> gate.acceptResume(AguiInterruptEnvelope.wireResumeJson(signed), System.currentTimeMillis()));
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
        Assertions.assertThat(gate.pinnedClientId()).isEqualTo("phone-a");
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> gate.pinApprovalKey(Base64.getEncoder().encodeToString(second.getPublic().getEncoded()), "phone-b"));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> gate.pinApprovalKey(Base64.getEncoder().encodeToString(first.getPublic().getEncoded()), "phone-b"));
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
        Assertions.assertThat(gate.acceptReviewConfirm(wire, "phone-a", System.currentTimeMillis()).contains("signature")).isEqualTo(true);
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> gate.acceptReviewConfirm(wire, "phone-a", System.currentTimeMillis()));
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> gate.acceptReviewConfirm(wire, "phone-b", System.currentTimeMillis()));
    }

    @Test
    public void e2eeReconnectsAndLanHandoffsShareStablePeerSpkiClientIdentity() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair serverKp = kpg.generateKeyPair();
        KeyPair phoneAKp = kpg.generateKeyPair();
        KeyPair phoneBKp = kpg.generateKeyPair();
        KeyPair approvalKp = kpg.generateKeyPair();

        PinnedEcdhE2eeChannel.IdentityMaterial serverId =
                new PinnedEcdhE2eeChannel.IdentityMaterial(
                        serverKp.getPrivate(), serverKp.getPublic());
        PinnedEcdhE2eeChannel.IdentityMaterial phoneAId =
                new PinnedEcdhE2eeChannel.IdentityMaterial(
                        phoneAKp.getPrivate(), phoneAKp.getPublic());
        String hkdfCtx = "0123456789abcdef|host-lock";
        long nowMs = System.currentTimeMillis();
        ClockSkewValidator.NonceReplayCache replayCache =
                new ClockSkewValidator.NonceReplayCache(64, 120_000L);

        PinnedEcdhE2eeChannel.ClientHandshakeState cli1 =
                PinnedEcdhE2eeChannel.initiateClientHandshake(
                        phoneAId, serverId.spkiSha256Hex(), hkdfCtx, nowMs);
        PinnedEcdhE2eeChannel.ServerHandshakeResult srv1 =
                PinnedEcdhE2eeChannel.acceptClientHandshake(
                        cli1.initFrameJson(),
                        serverId,
                        phoneAId.spkiSha256Hex(),
                        hkdfCtx,
                        nowMs,
                        replayCache);

        PinnedEcdhE2eeChannel.ClientHandshakeState cli2 =
                PinnedEcdhE2eeChannel.initiateClientHandshake(
                        phoneAId, serverId.spkiSha256Hex(), hkdfCtx, nowMs + 500L);
        PinnedEcdhE2eeChannel.ServerHandshakeResult srv2 =
                PinnedEcdhE2eeChannel.acceptClientHandshake(
                        cli2.initFrameJson(),
                        serverId,
                        phoneAId.spkiSha256Hex(),
                        hkdfCtx,
                        nowMs + 500L,
                        replayCache);

        String lanLeafSpkiHex = LockHashEngine.sha256Hex(phoneAKp.getPublic().getEncoded());
        Assertions.assertThat(srv1.channel().peerSpkiSha256Hex()).isEqualTo(lanLeafSpkiHex);
        Assertions.assertThat(srv2.channel().peerSpkiSha256Hex()).isEqualTo(lanLeafSpkiHex);

        String approvalSpkiB64 =
                Base64.getEncoder().encodeToString(approvalKp.getPublic().getEncoded());
        AguiResumeGate gate = new AguiResumeGate();
        gate.pinApprovalKey(approvalSpkiB64, srv1.channel().peerSpkiSha256Hex());
        // Reconnecting over a fresh E2EE TCP socket from the same pinned phone SPKI must succeed
        gate.pinApprovalKey(approvalSpkiB64, srv2.channel().peerSpkiSha256Hex());
        // Handing off between LAN mTLS leaf SPKI and Internet E2EE static SPKI must also match
        gate.pinApprovalKey(approvalSpkiB64, lanLeafSpkiHex);
        Assertions.assertThat(gate.pinnedClientId()).isEqualTo(lanLeafSpkiHex);

        String rogueSpkiHex = LockHashEngine.sha256Hex(phoneBKp.getPublic().getEncoded());
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> gate.pinApprovalKey(approvalSpkiB64, rogueSpkiHex));
    }
}

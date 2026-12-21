package io.shafthq.chaosterm.android;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import io.shafthq.chaosterm.core.AguiInterruptEnvelope;
import io.shafthq.chaosterm.core.AguiSignatureVerifier;
import io.shafthq.chaosterm.core.DpopProofBuilder;
import io.shafthq.chaosterm.core.RelayDpopHttp;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.spec.ECGenParameterSpec;

/**
 * Hardware-backed AndroidKeyStore EC P-256 {@code ES256} signer. Produces IEEE P1363 signatures and
 * refuses software Ed25519 fallbacks.
 */
public final class PhysicalApprovalCrypto {

    public static final String ANDROID_KEYSTORE = "AndroidKeyStore";
    public static final String KEY_ALIAS = "io.shafthq.chaosterm.android.ES256_APPROVAL";

    private PhysicalApprovalCrypto() {}

    public static void ensureKey() throws Exception {
        KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
        ks.load(null);
        if (ks.containsAlias(KEY_ALIAS)) {
            return;
        }
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE);
        KeyGenParameterSpec spec =
                new KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
                        .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                        .setDigests(KeyProperties.DIGEST_SHA256)
                        .setUserAuthenticationRequired(false)
                        .build();
        kpg.initialize(spec);
        kpg.generateKeyPair();
    }

    public static byte[] signEs256P1363(byte[] message) throws Exception {
        ensureKey();
        KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
        ks.load(null);
        PrivateKey key = (PrivateKey) ks.getKey(KEY_ALIAS, null);
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(key);
        signer.update(message);
        return AguiSignatureVerifier.p1363FromDer(signer.sign());
    }

    public static byte[] publicSpki() throws Exception {
        ensureKey();
        KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
        ks.load(null);
        Certificate cert = ks.getCertificate(KEY_ALIAS);
        if (cert == null) {
            throw new IllegalStateException("ES256 approval certificate missing");
        }
        return cert.getPublicKey().getEncoded();
    }

    @SuppressWarnings("deprecation")
    public static boolean isHardwareBacked() {
        try {
            ensureKey();
            KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
            ks.load(null);
            PrivateKey key = (PrivateKey) ks.getKey(KEY_ALIAS, null);
            KeyFactory factory = KeyFactory.getInstance(key.getAlgorithm(), ANDROID_KEYSTORE);
            KeyInfo info = factory.getKeySpec(key, KeyInfo.class);
            return info.isInsideSecureHardware();
        } catch (Exception ex) {
            return false;
        }
    }

    public static String signResumeHex(AguiInterruptEnvelope.Resume unsigned) throws Exception {
        byte[] sig = signEs256P1363(AguiInterruptEnvelope.signingBytes(unsigned));
        return AguiSignatureVerifier.bytesToHex(sig);
    }

    /** RFC 9449 DPoP proof for optional relay HTTP hops. {@code jti} is CSPRNG, never an auth-code hash. */
    public static String buildRelayDpopProof(String htm, String htu, String accessToken) throws Exception {
        return buildRelayDpopProof(htm, htu, accessToken, null);
    }

    public static String buildRelayDpopProof(String htm, String htu, String accessToken, String nonce)
            throws Exception {
        DpopProofBuilder builder = new DpopProofBuilder();
        String jti = builder.newJti();
        String ath = DpopProofBuilder.accessTokenHash(accessToken);
        String signingInput =
                builder.signingInput(
                        DpopProofBuilder.normalizeHtm(htm),
                        htu,
                        System.currentTimeMillis() / 1000L,
                        jti,
                        ath,
                        nonce);
        byte[] sig = signEs256P1363(signingInput.getBytes(StandardCharsets.US_ASCII));
        return DpopProofBuilder.compact(signingInput, sig);
    }

    public static RelayDpopHttp.Response executeRelayHop(
            String method, String htu, String accessToken, byte[] body) throws Exception {
        return RelayDpopHttp.execute(
                method,
                htu,
                accessToken,
                body,
                (htm, url, token, nonce) -> buildRelayDpopProof(htm, url, token, nonce),
                8_000);
    }
}

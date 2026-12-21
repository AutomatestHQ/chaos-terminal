package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.AguiSignatureVerifier;
import io.shafthq.chaosterm.core.DpopProofBuilder;
import io.shafthq.chaosterm.core.PinnedEcdhE2eeChannel;
import io.shafthq.chaosterm.core.RelayDpopHttp;
import java.nio.charset.StandardCharsets;
import java.security.Signature;

/**
 * Optional ChaosControl relay hop. Signs RFC 9449 DPoP with the daemon identity key
 * as IEEE P1363 ES256. Beacon POSTs stay unsigned by DPoP.
 */
final class ServerControlRelayHop {

    private ServerControlRelayHop() {}

    static RelayDpopHttp.Response hop(
            String method,
            String htu,
            String accessToken,
            byte[] body,
            PinnedEcdhE2eeChannel.IdentityMaterial identity)
            throws Exception {
        DpopProofBuilder builder = new DpopProofBuilder();
        return RelayDpopHttp.execute(
                method,
                htu,
                accessToken,
                body,
                (htm, url, token, nonce) -> {
                    String jti = builder.newJti();
                    String ath = DpopProofBuilder.accessTokenHash(token);
                    String signingInput =
                            builder.signingInput(
                                    DpopProofBuilder.normalizeHtm(htm),
                                    url,
                                    System.currentTimeMillis() / 1000L,
                                    jti,
                                    ath,
                                    nonce);
                    Signature signer = Signature.getInstance("SHA256withECDSA");
                    signer.initSign(identity.privateKey());
                    signer.update(signingInput.getBytes(StandardCharsets.US_ASCII));
                    byte[] p1363 = AguiSignatureVerifier.p1363FromDer(signer.sign());
                    return DpopProofBuilder.compact(signingInput, p1363);
                },
                8_000);
    }
}

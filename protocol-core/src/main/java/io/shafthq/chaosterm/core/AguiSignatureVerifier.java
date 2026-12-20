package io.shafthq.chaosterm.core;

import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Locale;
import java.util.Objects;

/**
 * ES256 (P-256 / IEEE P1363) and Ed25519 signature verification for AG-UI signed resume envelopes.
 * Android signs ES256 only; Ed25519 verification exists for ChaosHub dual-alg resume checks.
 */
public final class AguiSignatureVerifier {

    public static final int P1363_LEN = 64;
    private static final int COORD_LEN = 32;

    private AguiSignatureVerifier() {}

    public static boolean verifyEs256(byte[] spki, byte[] message, byte[] p1363Signature) {
        Objects.requireNonNull(spki, "spki");
        Objects.requireNonNull(message, "message");
        Objects.requireNonNull(p1363Signature, "p1363Signature");
        if (p1363Signature.length != P1363_LEN) {
            return false;
        }
        try {
            PublicKey key = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(spki));
            Signature verifier = Signature.getInstance("SHA256withECDSA");
            verifier.initVerify(key);
            verifier.update(message);
            return verifier.verify(derFromP1363(p1363Signature));
        } catch (Exception ex) {
            return false;
        }
    }

    public static boolean verifyEd25519(byte[] rawOrSpki, byte[] message, byte[] signature) {
        Objects.requireNonNull(rawOrSpki, "rawOrSpki");
        Objects.requireNonNull(message, "message");
        Objects.requireNonNull(signature, "signature");
        try {
            PublicKey key;
            if (rawOrSpki.length == 32) {
                byte[] spki = new byte[44];
                byte[] prefix = new byte[] {
                    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
                };
                System.arraycopy(prefix, 0, spki, 0, prefix.length);
                System.arraycopy(rawOrSpki, 0, spki, prefix.length, 32);
                key = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki));
            } else {
                key = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(rawOrSpki));
            }
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(key);
            verifier.update(message);
            return verifier.verify(signature);
        } catch (Exception ex) {
            return false;
        }
    }

    public static boolean verifyResume(
            AguiInterruptEnvelope.Interrupt interrupt,
            AguiInterruptEnvelope.Resume resume,
            byte[] publicKey,
            long nowEpochMs) {
        AguiInterruptEnvelope.assertBinding(interrupt, resume, nowEpochMs);
        byte[] message = AguiInterruptEnvelope.signingBytes(
                new AguiInterruptEnvelope.Resume(
                        resume.tenantId(),
                        resume.runId(),
                        resume.interruptId(),
                        resume.payloadSha256(),
                        resume.decision(),
                        resume.batchLeaseScope(),
                        resume.nonce(),
                        resume.expiresAtEpochMs(),
                        resume.alg(),
                        ""));
        byte[] sig = hexToBytes(resume.signatureP1363Hex());
        String alg = resume.alg() == null ? "" : resume.alg().trim().toUpperCase(Locale.ROOT);
        if ("ES256".equals(alg)) {
            return verifyEs256(publicKey, message, sig);
        }
        if ("ED25519".equals(alg)) {
            return verifyEd25519(publicKey, message, sig);
        }
        return false;
    }

    public static byte[] p1363FromDer(byte[] der) {
        Objects.requireNonNull(der, "der");
        int[] idx = new int[] {0};
        expect(der, idx, 0x30);
        int seqLen = readLen(der, idx);
        int seqEnd = idx[0] + seqLen;
        if (seqEnd > der.length) {
            throw new IllegalArgumentException("truncated ECDSA DER sequence");
        }
        byte[] r = readInteger(der, idx);
        byte[] s = readInteger(der, idx);
        byte[] out = new byte[P1363_LEN];
        copyFixed(r, out, 0);
        copyFixed(s, out, COORD_LEN);
        return out;
    }

    public static byte[] derFromP1363(byte[] p1363) {
        Objects.requireNonNull(p1363, "p1363");
        if (p1363.length != P1363_LEN) {
            throw new IllegalArgumentException("ES256 P1363 signature must be 64 bytes");
        }
        byte[] r = unsignedInteger(Arrays.copyOfRange(p1363, 0, COORD_LEN));
        byte[] s = unsignedInteger(Arrays.copyOfRange(p1363, COORD_LEN, P1363_LEN));
        int seqLen = 2 + r.length + 2 + s.length;
        byte[] der = new byte[2 + seqLen];
        int i = 0;
        der[i++] = 0x30;
        der[i++] = (byte) seqLen;
        der[i++] = 0x02;
        der[i++] = (byte) r.length;
        System.arraycopy(r, 0, der, i, r.length);
        i += r.length;
        der[i++] = 0x02;
        der[i++] = (byte) s.length;
        System.arraycopy(s, 0, der, i, s.length);
        return der;
    }

    public static String bytesToHex(byte[] raw) {
        StringBuilder sb = new StringBuilder(raw.length * 2);
        for (int i = 0; i < raw.length; i++) {
            int v = raw[i] & 0xff;
            if (v < 16) {
                sb.append('0');
            }
            sb.append(Integer.toHexString(v));
        }
        return sb.toString();
    }

    public static byte[] hexToBytes(String hex) {
        if (hex == null) {
            throw new IllegalArgumentException("hex signature is required");
        }
        String clean = hex.trim().toLowerCase(Locale.ROOT);
        if ((clean.length() & 1) != 0) {
            throw new IllegalArgumentException("hex signature length must be even");
        }
        byte[] out = new byte[clean.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(clean.charAt(i * 2), 16);
            int lo = Character.digit(clean.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("hex signature is malformed");
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static void expect(byte[] der, int[] idx, int value) {
        if (idx[0] >= der.length || (der[idx[0]] & 0xff) != value) {
            throw new IllegalArgumentException("malformed ECDSA DER signature");
        }
        idx[0]++;
    }

    private static int readLen(byte[] der, int[] idx) {
        if (idx[0] >= der.length) {
            throw new IllegalArgumentException("truncated ECDSA DER length");
        }
        int len = der[idx[0]++] & 0xff;
        if ((len & 0x80) != 0) {
            throw new IllegalArgumentException("unsupported long-form ECDSA DER length");
        }
        return len;
    }

    private static byte[] readInteger(byte[] der, int[] idx) {
        expect(der, idx, 0x02);
        int len = readLen(der, idx);
        if (len <= 0 || idx[0] + len > der.length) {
            throw new IllegalArgumentException("truncated ECDSA DER integer");
        }
        byte[] raw = Arrays.copyOfRange(der, idx[0], idx[0] + len);
        idx[0] += len;
        return raw;
    }

    private static void copyFixed(byte[] raw, byte[] out, int offset) {
        int start = 0;
        while (start < raw.length - 1 && raw[start] == 0) {
            start++;
        }
        int len = raw.length - start;
        if (len > COORD_LEN) {
            throw new IllegalArgumentException("ECDSA coordinate exceeds 32 bytes");
        }
        System.arraycopy(raw, start, out, offset + (COORD_LEN - len), len);
    }

    private static byte[] unsignedInteger(byte[] coord) {
        int start = 0;
        while (start < coord.length - 1 && coord[start] == 0) {
            start++;
        }
        boolean pad = (coord[start] & 0x80) != 0;
        byte[] out = new byte[(coord.length - start) + (pad ? 1 : 0)];
        if (pad) {
            out[0] = 0;
            System.arraycopy(coord, start, out, 1, coord.length - start);
        } else {
            System.arraycopy(coord, start, out, 0, coord.length - start);
        }
        if (new BigInteger(1, coord).signum() < 0) {
            throw new IllegalArgumentException("negative coordinate");
        }
        return out;
    }
}

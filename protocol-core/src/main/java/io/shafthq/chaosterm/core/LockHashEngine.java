package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Cryptographic lock hash, SHA-256, and HMAC-SHA256 engine using PBKDF2-HMAC-SHA256
 * (210,000-iteration default and floor, configurable up to 2,000,000) and constant-time
 * byte-array comparisons compatible with Java 17 and Android API 29-35 (d8).
 */
public final class LockHashEngine {

    public static final int PBKDF2_ITERATIONS = 210_000;
    public static final int PBKDF2_MIN_ITERATIONS = 210_000;
    public static final int PBKDF2_MAX_ITERATIONS = 2_000_000;
    public static final int PBKDF2_KEY_BITS = 256;
    public static final int MAX_ALLOWLIST_HASHES = 16;
    private static final int MAX_ALLOWLIST_CSV_CHARS = 4096;
    private static final int MAX_SINGLE_HEX_CHARS = 256;
    private static final String PBKDF2_ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final String HMAC_SHA256_ALGORITHM = "HmacSHA256";
    private static final char[] HEX_LOWER = "0123456789abcdef".toCharArray();

    private LockHashEngine() {
    }

    public sealed interface LockVerdict permits LockVerdict.Verified, LockVerdict.Rejected {
        boolean isVerified();

        final class Verified implements LockVerdict {
            @Override
            public boolean isVerified() {
                return true;
            }

            @Override
            public boolean equals(Object o) {
                return o instanceof Verified;
            }

            @Override
            public int hashCode() {
                return 1;
            }

            @Override
            public String toString() {
                return "Verified[]";
            }
        }

        final class Rejected implements LockVerdict {
            private final String code;

            public Rejected(String code) {
                if (code == null || code.trim().isEmpty()) {
                    throw new IllegalArgumentException("Rejection code must not be null or blank");
                }
                this.code = code;
            }

            public String code() {
                return code;
            }

            @Override
            public boolean isVerified() {
                return false;
            }

            @Override
            public boolean equals(Object o) {
                return (o instanceof Rejected other) && Objects.equals(this.code, other.code);
            }

            @Override
            public int hashCode() {
                return Objects.hashCode(code);
            }

            @Override
            public String toString() {
                return "Rejected[code=" + code + "]";
            }
        }
    }

    public static String computeSaltedHashHex(String saltHex, String canonicalPayload) {
        return computeSaltedHashHex(saltHex, canonicalPayload, PBKDF2_ITERATIONS);
    }

    public static String computeSaltedHashHex(String saltHex, String canonicalPayload, int iterations) {
        validateIterations(iterations);
        byte[] derived = derivePbkdf2Bytes(saltHex, canonicalPayload, iterations);
        try {
            return encodeHexLower(derived);
        } finally {
            Arrays.fill(derived, (byte) 0);
        }
    }

    public static String deriveHashHex(String saltHex, String canonicalPayload) {
        return computeSaltedHashHex(saltHex, canonicalPayload, PBKDF2_ITERATIONS);
    }

    public static String deriveHashHex(byte[] saltBytes, String canonicalPayload) {
        if (saltBytes == null || saltBytes.length == 0) {
            throw new IllegalArgumentException("saltBytes must not be null or empty");
        }
        return computeSaltedHashHex(encodeHexLower(saltBytes), canonicalPayload, PBKDF2_ITERATIONS);
    }

    public static LockVerdict verifyConstantTime(String saltHex, String candidatePayload, String expectedHashHex) {
        return verifyConstantTime(saltHex, candidatePayload, expectedHashHex, PBKDF2_ITERATIONS);
    }

    public static LockVerdict verifyConstantTime(
            String saltHex,
            String candidatePayload,
            String expectedHashHex,
            int iterations
    ) {
        validateIterations(iterations);
        if (saltHex == null || saltHex.trim().isEmpty()) {
            return new LockVerdict.Rejected("INVALID_SALT");
        }
        if (candidatePayload == null) {
            return new LockVerdict.Rejected("NULL_PAYLOAD");
        }
        if (expectedHashHex == null || expectedHashHex.trim().isEmpty()) {
            return new LockVerdict.Rejected("INVALID_EXPECTED_HASH");
        }
        final byte[] actualBytes;
        try {
            actualBytes = derivePbkdf2Bytes(saltHex.trim(), candidatePayload, iterations);
        } catch (IllegalArgumentException ex) {
            return new LockVerdict.Rejected("INVALID_SALT");
        }
        final byte[] expectedBytes;
        try {
            expectedBytes = decodeHex(expectedHashHex.trim());
        } catch (IllegalArgumentException ex) {
            Arrays.fill(actualBytes, (byte) 0);
            return new LockVerdict.Rejected("MALFORMED_EXPECTED_HASH");
        }
        try {
            if (expectedBytes.length != PBKDF2_KEY_BITS / 8) {
                MessageDigest.isEqual(actualBytes, expectedBytes);
                return new LockVerdict.Rejected("INVALID_HASH_LENGTH");
            }
            return MessageDigest.isEqual(actualBytes, expectedBytes)
                    ? new LockVerdict.Verified()
                    : new LockVerdict.Rejected("HASH_MISMATCH");
        } finally {
            Arrays.fill(actualBytes, (byte) 0);
            Arrays.fill(expectedBytes, (byte) 0);
        }
    }

    public static boolean matchesConstantTime(String saltHex, String candidatePayload, String expectedHashHex) {
        return verifyConstantTime(saltHex, candidatePayload, expectedHashHex, PBKDF2_ITERATIONS).isVerified();
    }

    public static boolean matchesConstantTime(
            String saltHex,
            String candidatePayload,
            String expectedHashHex,
            int iterations
    ) {
        return verifyConstantTime(saltHex, candidatePayload, expectedHashHex, iterations).isVerified();
    }

    public static boolean matchesConstantTimeMasked(
            String saltHex,
            String candidatePayload,
            String expectedHashHex,
            String bitMaskHex
    ) {
        return matchesConstantTimeMasked(saltHex, candidatePayload, expectedHashHex, bitMaskHex, PBKDF2_ITERATIONS);
    }

    public static boolean matchesConstantTimeMasked(
            String saltHex,
            String candidatePayload,
            String expectedHashHex,
            String bitMaskHex,
            int iterations
    ) {
        validateIterations(iterations);
        if (bitMaskHex == null || bitMaskHex.trim().isEmpty()
                || "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".equalsIgnoreCase(bitMaskHex.trim())) {
            return matchesConstantTime(saltHex, candidatePayload, expectedHashHex, iterations);
        }
        if (saltHex == null || candidatePayload == null || expectedHashHex == null) {
            return false;
        }
        final byte[] actual;
        final byte[] expected;
        final byte[] mask;
        try {
            actual = derivePbkdf2Bytes(saltHex.trim(), candidatePayload, iterations);
            expected = decodeHex(expectedHashHex.trim());
            mask = decodeHex(bitMaskHex.trim());
        } catch (IllegalArgumentException ex) {
            return false;
        }
        try {
            if (actual.length != 32 || expected.length != 32 || mask.length != 32) {
                return false;
            }
            int activeBits = 0;
            int diff = 0;
            for (int i = 0; i < 32; i++) {
                int m = mask[i] & 0xFF;
                activeBits += Integer.bitCount(m);
                diff |= ((actual[i] ^ expected[i]) & m);
            }
            // Enforce >= 224 bits of PBKDF2 entropy so weak masks are cryptographically impossible.
            return activeBits >= 224 && diff == 0;
        } finally {
            Arrays.fill(actual, (byte) 0);
            Arrays.fill(expected, (byte) 0);
            Arrays.fill(mask, (byte) 0);
        }
    }

    public static boolean constantTimeEqualsHex(String leftHex, String rightHex) {
        if (leftHex == null || rightHex == null) {
            return false;
        }
        try {
            return MessageDigest.isEqual(decodeHex(leftHex.trim()), decodeHex(rightHex.trim()));
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    /**
     * Strictly parses a single 64-hex (32-byte) hash or a comma-separated allowlist of up to
     * {@link #MAX_ALLOWLIST_HASHES} hashes. Fails closed on null, blank, empty segments
     * (e.g. trailing/leading/double commas), non-hex characters, or wrong digest length.
     */
    public static List<String> parseAllowedHashListStrict(String fieldName, String rawCsv) {
        if (rawCsv == null || rawCsv.length() > MAX_ALLOWLIST_CSV_CHARS) {
            throw new IllegalArgumentException(
                    fieldName + " must be non-null and <= " + MAX_ALLOWLIST_CSV_CHARS + " chars");
        }
        String trimmedCsv = trimAsciiWhitespace(rawCsv);
        if (trimmedCsv.isEmpty()) {
            throw new IllegalArgumentException(fieldName + " must not be null or blank");
        }
        String[] tokens = rawCsv.split(",", MAX_ALLOWLIST_HASHES + 2);
        if (tokens.length == 0 || tokens.length > MAX_ALLOWLIST_HASHES) {
            throw new IllegalArgumentException(
                    fieldName + " must contain [1.." + MAX_ALLOWLIST_HASHES + "] hashes, got " + tokens.length);
        }
        LinkedHashSet<String> unique = new LinkedHashSet<>(tokens.length);
        int expectedBytes = PBKDF2_KEY_BITS / 8;
        for (int i = 0; i < tokens.length; i++) {
            String trimmed = trimAsciiWhitespace(tokens[i]).toLowerCase(Locale.ROOT);
            if (trimmed.isEmpty()) {
                throw new IllegalArgumentException(fieldName + " contains an empty hash entry at index " + i);
            }
            byte[] decoded = decodeHexExactStrict(fieldName + "[" + i + "]", trimmed, expectedBytes);
            Arrays.fill(decoded, (byte) 0);
            unique.add(trimmed);
        }
        return Collections.unmodifiableList(new ArrayList<>(unique));
    }

    /**
     * Constant-time membership check of a 32-byte (64-hex) candidate digest against a single hash
     * or comma-separated allowlist of 32-byte hashes. Fails closed if ANY allowlist entry is
     * malformed, empty, wrong length, or exceeds {@link #MAX_ALLOWLIST_HASHES}. Never short-circuits.
     */
    public static boolean constantTimeEqualsAnyHex(String candidateHex, String allowedHashCsv) {
        if (candidateHex == null
                || allowedHashCsv == null
                || candidateHex.length() > MAX_SINGLE_HEX_CHARS
                || allowedHashCsv.length() > MAX_ALLOWLIST_CSV_CHARS) {
            return false;
        }
        String trimmedCandidate = trimAsciiWhitespace(candidateHex);
        if (trimmedCandidate.isEmpty() || trimAsciiWhitespace(allowedHashCsv).isEmpty()) {
            return false;
        }
        List<byte[]> allowedBytes = parseAllowedHashBytesStrict(allowedHashCsv);
        if (allowedBytes == null) {
            return false;
        }
        final byte[] candidateBytes;
        try {
            candidateBytes = decodeHexExactStrict("candidateHex", trimmedCandidate, PBKDF2_KEY_BITS / 8);
        } catch (IllegalArgumentException ex) {
            zeroByteList(allowedBytes);
            return false;
        }
        try {
            boolean matched = false;
            for (int i = 0; i < allowedBytes.size(); i++) {
                matched |= MessageDigest.isEqual(candidateBytes, allowedBytes.get(i));
            }
            return matched;
        } finally {
            Arrays.fill(candidateBytes, (byte) 0);
            zeroByteList(allowedBytes);
        }
    }

    /**
     * Derives PBKDF2-HMAC-SHA256 once for {@code candidatePayload} and compares in constant time
     * against every entry of a single hash or comma-separated allowlist of 32-byte hashes without
     * short-circuiting. Fails closed if ANY entry in {@code allowedHashCsv} is malformed/empty,
     * wrong length, or exceeds {@link #MAX_ALLOWLIST_HASHES}.
     */
    public static boolean matchesAnyConstantTime(
            String saltHex,
            String candidatePayload,
            String allowedHashCsv,
            int iterations
    ) {
        validateIterations(iterations);
        if (saltHex == null
                || candidatePayload == null
                || allowedHashCsv == null
                || saltHex.length() > MAX_SINGLE_HEX_CHARS
                || allowedHashCsv.length() > MAX_ALLOWLIST_CSV_CHARS) {
            return false;
        }
        String trimmedSalt = trimAsciiWhitespace(saltHex);
        if (trimmedSalt.isEmpty()
                || trimAsciiWhitespace(allowedHashCsv).isEmpty()
                || !isPureEvenHexNonEmpty(trimmedSalt)) {
            return false;
        }
        List<byte[]> allowedBytes = parseAllowedHashBytesStrict(allowedHashCsv);
        if (allowedBytes == null) {
            return false;
        }
        final byte[] actualBytes;
        try {
            actualBytes = derivePbkdf2Bytes(trimmedSalt, candidatePayload, iterations);
        } catch (IllegalArgumentException ex) {
            zeroByteList(allowedBytes);
            return false;
        }
        try {
            boolean matched = false;
            for (int i = 0; i < allowedBytes.size(); i++) {
                matched |= MessageDigest.isEqual(actualBytes, allowedBytes.get(i));
            }
            return matched;
        } finally {
            Arrays.fill(actualBytes, (byte) 0);
            zeroByteList(allowedBytes);
        }
    }

    private static List<byte[]> parseAllowedHashBytesStrict(String allowedHashCsv) {
        if (allowedHashCsv.length() > MAX_ALLOWLIST_CSV_CHARS) {
            return null;
        }
        String[] tokens = allowedHashCsv.split(",", MAX_ALLOWLIST_HASHES + 2);
        if (tokens.length == 0 || tokens.length > MAX_ALLOWLIST_HASHES) {
            return null;
        }
        int expectedBytes = PBKDF2_KEY_BITS / 8;
        List<byte[]> decodedList = new ArrayList<>(tokens.length);
        for (int i = 0; i < tokens.length; i++) {
            String trimmed = trimAsciiWhitespace(tokens[i]);
            if (trimmed.isEmpty()) {
                zeroByteList(decodedList);
                return null;
            }
            final byte[] decoded;
            try {
                decoded = decodeHexExactStrict("allowedHash[" + i + "]", trimmed, expectedBytes);
            } catch (IllegalArgumentException ex) {
                zeroByteList(decodedList);
                return null;
            }
            decodedList.add(decoded);
        }
        return decodedList;
    }

    private static boolean isPureEvenHexNonEmpty(String s) {
        int len = s.length();
        if (len == 0 || (len & 1) != 0) {
            return false;
        }
        for (int i = 0; i < len; i++) {
            char c = s.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) {
                return false;
            }
        }
        return true;
    }

    private static byte[] decodeHexExactStrict(String label, String hexNoTrim, int expectedBytes) {
        int expectedChars = expectedBytes * 2;
        if (hexNoTrim.length() != expectedChars) {
            throw new IllegalArgumentException(
                    label + " must be exactly " + expectedChars + " hex characters, got " + hexNoTrim.length());
        }
        byte[] out = new byte[expectedBytes];
        for (int i = 0; i < expectedChars; i += 2) {
            int hi = hexNibble(hexNoTrim.charAt(i), i);
            int lo = hexNibble(hexNoTrim.charAt(i + 1), i + 1);
            out[i / 2] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static String trimAsciiWhitespace(String raw) {
        int start = 0;
        int end = raw.length();
        while (start < end && isStandardAsciiWhitespace(raw.charAt(start))) {
            start++;
        }
        while (end > start && isStandardAsciiWhitespace(raw.charAt(end - 1))) {
            end--;
        }
        return raw.substring(start, end);
    }

    private static boolean isStandardAsciiWhitespace(char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n';
    }

    private static void zeroByteList(List<byte[]> list) {
        if (list == null) {
            return;
        }
        for (int i = 0; i < list.size(); i++) {
            byte[] arr = list.get(i);
            if (arr != null) {
                Arrays.fill(arr, (byte) 0);
            }
        }
    }

    public static String sha256Hex(byte[] input) {
        if (input == null) {
            throw new IllegalArgumentException("input must not be null");
        }
        try {
            return encodeHexLower(MessageDigest.getInstance("SHA-256").digest(input));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    public static String sha256Hex(String utf8) {
        if (utf8 == null) {
            throw new IllegalArgumentException("utf8 must not be null");
        }
        return sha256Hex(utf8.getBytes(StandardCharsets.UTF_8));
    }

    public static String computeHmacHex(byte[] key, String message) {
        return encodeHexLower(computeHmacBytes(key, message));
    }

    public static String hmacSha256Hex(byte[] key, String message) {
        return computeHmacHex(key, message);
    }

    public static boolean verifyHmacConstantTime(byte[] key, String message, String expectedHex) {
        byte[] actualTag = computeHmacBytes(key, message);
        if (expectedHex == null || expectedHex.trim().length() != 64) {
            MessageDigest.isEqual(actualTag, new byte[32]);
            return false;
        }
        final byte[] expectedTag;
        try {
            expectedTag = decodeHex(expectedHex.trim());
        } catch (IllegalArgumentException ex) {
            MessageDigest.isEqual(actualTag, new byte[32]);
            return false;
        }
        return MessageDigest.isEqual(actualTag, expectedTag);
    }

    private static void validateIterations(int iterations) {
        if (iterations < PBKDF2_MIN_ITERATIONS || iterations > PBKDF2_MAX_ITERATIONS) {
            throw new IllegalArgumentException(
                    "PBKDF2 iterations must be within [" + PBKDF2_MIN_ITERATIONS + ".." + PBKDF2_MAX_ITERATIONS
                            + "], got " + iterations);
        }
    }

    private static byte[] derivePbkdf2Bytes(String saltHex, String canonicalPayload, int iterations) {
        validateIterations(iterations);
        if (saltHex == null || saltHex.isEmpty()) {
            throw new IllegalArgumentException("saltHex must not be null or empty");
        }
        if (canonicalPayload == null) {
            throw new IllegalArgumentException("canonicalPayload must not be null");
        }
        byte[] saltBytes = decodeHex(saltHex);
        if (saltBytes.length == 0) {
            throw new IllegalArgumentException("Decoded salt must not be empty");
        }
        char[] passwordChars = canonicalPayload.toCharArray();
        PBEKeySpec spec = new PBEKeySpec(passwordChars, saltBytes, iterations, PBKDF2_KEY_BITS);
        try {
            SecretKeyFactory skf = SecretKeyFactory.getInstance(PBKDF2_ALGORITHM);
            return skf.generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("PBKDF2WithHmacSHA256 unavailable", ex);
        } finally {
            spec.clearPassword();
            Arrays.fill(passwordChars, '\0');
            Arrays.fill(saltBytes, (byte) 0);
        }
    }

    private static byte[] computeHmacBytes(byte[] key, String message) {
        if (key == null || key.length == 0) {
            throw new IllegalArgumentException("HMAC key must not be null or empty");
        }
        if (message == null) {
            throw new IllegalArgumentException("HMAC message must not be null");
        }
        try {
            Mac mac = Mac.getInstance(HMAC_SHA256_ALGORITHM);
            mac.init(new SecretKeySpec(key, HMAC_SHA256_ALGORITHM));
            return mac.doFinal(message.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException | InvalidKeyException ex) {
            throw new IllegalStateException("Failed to compute HmacSHA256", ex);
        }
    }

    public static String encodeHexLower(byte[] bytes) {
        if (bytes == null) {
            throw new IllegalArgumentException("bytes must not be null");
        }
        int len = bytes.length;
        if (len < 0 || len > Integer.MAX_VALUE / 2) {
            throw new IllegalArgumentException("bytes length exceeds maximum hex encoding size");
        }
        char[] out = new char[len << 1];
        for (int i = 0; i < len; i++) {
            int v = bytes[i] & 0xFF;
            int outIdx = i << 1;
            out[outIdx] = HEX_LOWER[v >>> 4];
            out[outIdx | 1] = HEX_LOWER[v & 0x0F];
        }
        return new String(out);
    }

    public static String encodeHex(byte[] bytes) {
        return encodeHexLower(bytes);
    }

    public static String toHex(byte[] bytes) {
        return encodeHexLower(bytes);
    }

    public static byte[] decodeHex(String hex) {
        if (hex == null) {
            throw new IllegalArgumentException("Hex string must not be null");
        }
        String trimmed = hex.trim();
        int len = trimmed.length();
        if ((len & 1) != 0) {
            throw new IllegalArgumentException("Hex string must have an even length, got " + len);
        }
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            int hi = hexNibble(trimmed.charAt(i), i);
            int lo = hexNibble(trimmed.charAt(i + 1), i + 1);
            out[i / 2] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    public static byte[] fromHex(String hex) {
        return decodeHex(hex);
    }

    private static int hexNibble(char c, int index) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        throw new IllegalArgumentException("Invalid hexadecimal character '" + c + "' at index " + index);
    }
}

package io.shafthq.chaosterm.core;

import java.util.List;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Unit tests for constant-time multi-device hash allowlist primitives in {@link LockHashEngine}.
 */
public final class LockHashEngineMultiAllowlistTest {

    private static final String SALT_HEX =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static final int ITERS = LockHashEngine.PBKDF2_MIN_ITERATIONS;

    @Test
    public void parseAndMatchConstantTimeAllowlistsEnforceFailClosedValidation() {
        String hashA = LockHashEngine.computeSaltedHashHex(SALT_HEX, "AAAA-1111-2222-3333", ITERS);
        String hashB = LockHashEngine.computeSaltedHashHex(SALT_HEX, "BBBB-4444-5555-6666", ITERS);
        String hashC = LockHashEngine.computeSaltedHashHex(SALT_HEX, "CCCC-7777-8888-9999", ITERS);
        String csv = hashA.toUpperCase() + " , " + hashB + "," + hashA;

        List<String> parsed = LockHashEngine.parseAllowedHashListStrict("ALLOWED_PHONE_DEVICE_HASH", csv);
        Assertions.assertThat(parsed).containsExactly(hashA, hashB);

        // Single-hash backward compat
        Assertions.assertThat(LockHashEngine.constantTimeEqualsAnyHex(hashA, hashA)).isTrue();
        Assertions.assertThat(LockHashEngine.constantTimeEqualsAnyHex(hashB, hashA)).isFalse();

        // Dual-hash matching (first entry, last entry, uppercase candidate & allowlist, unknown 3rd rejected)
        String dualCsv = hashA + "," + hashB;
        Assertions.assertThat(LockHashEngine.constantTimeEqualsAnyHex(hashA, dualCsv)).isTrue();
        Assertions.assertThat(LockHashEngine.constantTimeEqualsAnyHex(hashB.toUpperCase(), dualCsv)).isTrue();
        Assertions.assertThat(LockHashEngine.constantTimeEqualsAnyHex(hashA, hashA.toUpperCase() + "," + hashB.toUpperCase())).isTrue();
        Assertions.assertThat(LockHashEngine.constantTimeEqualsAnyHex(hashC, dualCsv)).isFalse();

        Assertions.assertThat(LockHashEngine.matchesAnyConstantTime(SALT_HEX, "AAAA-1111-2222-3333", dualCsv, ITERS)).isTrue();
        Assertions.assertThat(LockHashEngine.matchesAnyConstantTime(SALT_HEX, "BBBB-4444-5555-6666", dualCsv, ITERS)).isTrue();
        Assertions.assertThat(LockHashEngine.matchesAnyConstantTime(SALT_HEX, "CCCC-7777-8888-9999", dualCsv, ITERS)).isFalse();

        // Malformed candidate, whitespace-only, control-byte salt/hash, or oversized non-comma input MUST fail closed
        Assertions.assertThat(LockHashEngine.constantTimeEqualsAnyHex("", dualCsv)).isFalse();
        Assertions.assertThat(LockHashEngine.constantTimeEqualsAnyHex("   ", dualCsv)).isFalse();
        Assertions.assertThat(LockHashEngine.constantTimeEqualsAnyHex(hashA, "   ")).isFalse();
        Assertions.assertThat(LockHashEngine.constantTimeEqualsAnyHex("deadbeef", dualCsv)).isFalse();
        Assertions.assertThat(LockHashEngine.constantTimeEqualsAnyHex(hashA, hashA + ",")).isFalse();
        Assertions.assertThat(LockHashEngine.constantTimeEqualsAnyHex(hashA, "," + hashA)).isFalse();
        Assertions.assertThat(LockHashEngine.constantTimeEqualsAnyHex(hashA, hashA + ",not-hex")).isFalse();
        Assertions.assertThat(LockHashEngine.constantTimeEqualsAnyHex(hashA, "\u0000" + hashA)).isFalse();
        Assertions.assertThat(LockHashEngine.constantTimeEqualsAnyHex("\u0000" + hashA, dualCsv)).isFalse();
        Assertions.assertThat(LockHashEngine.constantTimeEqualsAnyHex(hashA, "a".repeat(5000))).isFalse();
        Assertions.assertThat(LockHashEngine.matchesAnyConstantTime("\u0000" + SALT_HEX, "AAAA-1111-2222-3333", dualCsv, ITERS)).isFalse();
        Assertions.assertThat(LockHashEngine.matchesAnyConstantTime("   ", "AAAA-1111-2222-3333", dualCsv, ITERS)).isFalse();
        Assertions.assertThat(LockHashEngine.matchesAnyConstantTime(SALT_HEX, "AAAA-1111-2222-3333", hashA + ",deadbeef", ITERS)).isFalse();
        Assertions.assertThat(LockHashEngine.matchesAnyConstantTime(SALT_HEX, "AAAA-1111-2222-3333", hashA + ",," + hashB, ITERS)).isFalse();
        Assertions.assertThat(LockHashEngine.matchesAnyConstantTime(SALT_HEX, "AAAA-1111-2222-3333", hashA + ",   ," + hashB, ITERS)).isFalse();
        Assertions.assertThat(LockHashEngine.matchesAnyConstantTime("not-hex", "AAAA-1111-2222-3333", dualCsv, ITERS)).isFalse();
        Assertions.assertThat(LockHashEngine.matchesAnyConstantTime("", "AAAA-1111-2222-3333", dualCsv, ITERS)).isFalse();
        Assertions.assertThat(LockHashEngine.matchesAnyConstantTime(SALT_HEX, null, dualCsv, ITERS)).isFalse();
        Assertions.assertThatThrownBy(() -> LockHashEngine.matchesAnyConstantTime(SALT_HEX, "AAAA-1111-2222-3333", dualCsv, 100))
                .isInstanceOf(IllegalArgumentException.class);

        // Strict parser rejects empty, malformed, control-byte, oversized non-comma, and > MAX_ALLOWLIST_HASHES (even duplicates)
        Assertions.assertThatThrownBy(() -> LockHashEngine.parseAllowedHashListStrict("f", ""))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() -> LockHashEngine.parseAllowedHashListStrict("f", hashA + ","))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() -> LockHashEngine.parseAllowedHashListStrict("f", hashA + ",abcd"))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() -> LockHashEngine.parseAllowedHashListStrict("f", "\u0000" + hashA))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() -> LockHashEngine.parseAllowedHashListStrict("f", "a".repeat(5000)))
                .isInstanceOf(IllegalArgumentException.class);

        // Exact boundary: MAX_ALLOWLIST_HASHES (16) accepted, MAX_ALLOWLIST_HASHES + 1 (17, even with duplicates) rejected
        StringBuilder exactMax = new StringBuilder(hashA);
        for (int i = 1; i < LockHashEngine.MAX_ALLOWLIST_HASHES; i++) {
            exactMax.append(',').append(String.format("%02x", i).repeat(32));
        }
        Assertions.assertThat(LockHashEngine.parseAllowedHashListStrict("f", exactMax.toString())).hasSize(LockHashEngine.MAX_ALLOWLIST_HASHES);
        Assertions.assertThat(LockHashEngine.constantTimeEqualsAnyHex(hashA, exactMax.toString())).isTrue();
        Assertions.assertThat(LockHashEngine.matchesAnyConstantTime(SALT_HEX, "AAAA-1111-2222-3333", exactMax.toString(), ITERS)).isTrue();

        StringBuilder tooMany = new StringBuilder(exactMax).append(',').append("fe".repeat(32));
        StringBuilder tooManyDup = new StringBuilder(exactMax).append(',').append(hashA);
        Assertions.assertThatThrownBy(() -> LockHashEngine.parseAllowedHashListStrict("f", tooMany.toString()))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() -> LockHashEngine.parseAllowedHashListStrict("f", tooManyDup.toString()))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThat(LockHashEngine.constantTimeEqualsAnyHex(hashA, tooMany.toString())).isFalse();
        Assertions.assertThat(LockHashEngine.constantTimeEqualsAnyHex(hashA, tooManyDup.toString())).isFalse();
        Assertions.assertThat(LockHashEngine.matchesAnyConstantTime(SALT_HEX, "AAAA-1111-2222-3333", tooMany.toString(), ITERS)).isFalse();
    }
}

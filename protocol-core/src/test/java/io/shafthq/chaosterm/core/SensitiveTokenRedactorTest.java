package io.shafthq.chaosterm.core;

import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Unit verification for {@link SensitiveTokenRedactor} covering all zero-PII token classes,
 * RFC 4291 IPv6 vs timestamp/port/scope discrimination, 8192-char boundary safety, linear-time
 * ReDoS resistance, and idempotency.
 */
public final class SensitiveTokenRedactorTest {

    @Test
    public void redactsAllSupportedSecretAndPiiClasses() {
        String jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJvd25lciJ9.sigpart9876543210";
        String shortJwt = "eyJhbGci.eyJzdWIi.sig";
        String url = "wss://relay.domain.invalid:9443/ws?id_token=" + jwt;
        String email = "operator+tag" + "@" + "example.invalid";
        String macColon = "aa:bb:cc:dd:ee:ff";
        String macHyphen = "AA-BB-CC-DD-EE-FF";
        String ipv4 = "10.24.38.99";
        String hex32 = "0123456789abcdef0123456789abcdef";
        String hex31 = "0123456789abcdef0123456789abcde";
        String winPath = "C:\\Users\\alice\\secrets";
        String winEscaped = "C:\\\\Users\\\\bob\\\\keys";

        String sample = "jwt=" + jwt
                + " sj=" + shortJwt
                + " url=" + url
                + " email=" + email
                + " mac1=" + macColon
                + " mac2=" + macHyphen
                + " ip=" + ipv4
                + " home=" + "/" + "home/" + "carol/work"
                + " users=/Users/dave/repo"
                + " win=" + winPath
                + " winEsc=\"" + winEscaped + "\""
                + " h32=" + hex32
                + " h31=" + hex31
                + " hdr=\"Authorization: Bearer tok_hdr_987\""
                + " bare=bearer\ttok_bare_654"
                + " TUNNEL_TOKEN=cf_tun_abc=="
                + " \"client_secret\": \"cs_with \\\"esc\\\" val\""
                + " refresh_token='rt_single_123'"
                + " id_token=" + jwt
                + " CHAOSTERM_KEYSTORE_PASSWORD=pw" + "@" + "example.invalid"
                + " CHAOSTERM_PASSWORD=\"pass word\""
                + " valid_token=keep_me";

        String out = SensitiveTokenRedactor.redact(sample);
        Assert.assertFalse(out.contains("eyJhbGci"));
        Assert.assertFalse(out.contains("relay.domain.invalid"));
        Assert.assertFalse(out.contains(email));
        Assert.assertFalse(out.contains(macColon));
        Assert.assertFalse(out.contains(macHyphen));
        Assert.assertFalse(out.contains(ipv4));
        Assert.assertFalse(out.contains("carol"));
        Assert.assertFalse(out.contains("dave"));
        Assert.assertFalse(out.contains("alice"));
        Assert.assertFalse(out.contains("bob"));
        Assert.assertFalse(out.contains(hex32));
        Assert.assertFalse(out.contains("tok_hdr_987"));
        Assert.assertFalse(out.contains("tok_bare_654"));
        Assert.assertFalse(out.contains("cf_tun_abc"));
        Assert.assertFalse(out.contains("cs_with"));
        Assert.assertFalse(out.contains("rt_single_123"));
        Assert.assertFalse(out.contains("pw" + "@" + "example.invalid"));
        Assert.assertFalse(out.contains("pass word"));

        // Non-secrets and placeholder precision preserved
        Assert.assertTrue(out.contains("h31=" + hex31), "31-hex token must remain unredacted: " + out);
        Assert.assertTrue(out.contains("valid_token=keep_me"), "Non-secret valid_token must remain: " + out);
        Assert.assertTrue(out.contains("id_token=<redacted-jwt>"), "JWT placeholder should be preserved: " + out);
        Assert.assertTrue(out.contains("~/work"));
        Assert.assertTrue(out.contains("~/repo"));
        Assert.assertTrue(out.contains("~\\secrets"));
        Assert.assertTrue(out.contains("~\\\\keys"));

        // Idempotency check
        Assert.assertEquals(SensitiveTokenRedactor.redact(out), out);
        Assert.assertEquals(SensitiveTokenRedactor.redact("Authorization: Bearer " + jwt), "Authorization: Bearer <redacted-jwt>");
        Assert.assertEquals(SensitiveTokenRedactor.redact("Bearer Bearer realTok"), "Bearer Bearer <redacted-token>");
        Assert.assertEquals(SensitiveTokenRedactor.redact("client_secret=\"\""), "client_secret=\"\"");
        Assert.assertEquals(SensitiveTokenRedactor.redact("beyJnotjwt.a.b"), "beyJnotjwt.a.b");
        Assert.assertEquals(SensitiveTokenRedactor.redact(null), "");
        Assert.assertEquals(SensitiveTokenRedactor.redact("   \r\t "), "");
    }

    @Test
    public void redactsIpv6AddressesWithoutFalsePositivesOnTimestampsPortsOrScopes() {
        Assert.assertEquals(
                SensitiveTokenRedactor.redact("ll=fe80::1ff:fe23:4567:890a%eth0"),
                "ll=<redacted-ip>");
        Assert.assertEquals(
                SensitiveTokenRedactor.redact("zone=fe80::1%25wlan0."),
                "zone=<redacted-ip>.");
        Assert.assertEquals(
                SensitiveTokenRedactor.redact("ula=fc00::/7 fd=fd12:3456:789a::1"),
                "ula=<redacted-ip>/7 fd=<redacted-ip>");
        Assert.assertEquals(
                SensitiveTokenRedactor.redact("full=2001:0db8:85a3:0000:0000:8a2e:0370:7334"),
                "full=<redacted-ip>");
        Assert.assertEquals(
                SensitiveTokenRedactor.redact("peer=[2001:db8::1]:9443 local=[::1]:8080"),
                "peer=[<redacted-ip>]:9443 local=[<redacted-ip>]:8080");
        Assert.assertEquals(
                SensitiveTokenRedactor.redact("mapped=::ffff:192.0.2.128 emb=2001:db8::192.0.2.33"),
                "mapped=<redacted-ip> emb=<redacted-ip>");
        Assert.assertEquals(
                SensitiveTokenRedactor.redact("id:2001:db8::1 addr:::1 from fe80::1: timeout"),
                "id:<redacted-ip> addr:<redacted-ip> from <redacted-ip>: timeout");
        Assert.assertEquals(
                SensitiveTokenRedactor.redact("v6=2001:0db8:11:22:33:44:55:66 mac=02:00:aa:bb:00:01"),
                "v6=<redacted-ip> mac=<redacted-mac>");

        // Non-IPv6 literals must remain untouched
        String benign = "ts=12:34:56 ms=09:15:00.123 iso=2026-12-19T21:03:48Z host=localhost:9443 "
                + "op=Foo::bar cpp=std::vector ref=schema::1 bare=:: word=cafe:: "
                + "bad1=12345::1 bad2=1::2::3 bad3=1::2:3:4:5:6:7:8";
        Assert.assertEquals(SensitiveTokenRedactor.redact(benign), benign);
    }

    @Test
    public void redactBoundedProtects8192CharBoundaryAndSurrogatePairs() {
        int cap = SensitiveTokenRedactor.DEFAULT_MAX_INPUT_CHARS;
        String[] boundarySecrets = new String[]{
                "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJvd25lciJ9.boundarySig987654",
                "Bearer boundary_secret_token_987654",
                "TUNNEL_TOKEN=boundary_tunnel_secret_987654",
                "fe80::1ff:fe23:4567:890a%eth0",
                "C:\\\\Users\\\\boundaryuser\\\\key.p12",
                "0123456789abcdef0123456789abcdef"
        };
        for (String secret : boundarySecrets) {
            int padLen = cap - 10;
            String input = "p".repeat(padLen) + " " + secret;
            String out = SensitiveTokenRedactor.redactBounded(input);
            Assert.assertFalse(out.contains("boundary"), "Boundary secret leaked: " + out);
            Assert.assertFalse(out.contains("eyJhbGci"), "Boundary JWT leaked: " + out);
            Assert.assertFalse(out.contains("fe80::"), "Boundary IPv6 leaked: " + out);
            Assert.assertFalse(out.contains("0123456789abcdef"), "Boundary hex leaked: " + out);
            Assert.assertTrue(out.endsWith("<truncated>"), "Expected <truncated> marker: " + out);
            Assert.assertTrue(out.length() <= SensitiveTokenRedactor.DEFAULT_MAX_OUTPUT_CHARS);
        }

        // Unclosed quoted secret split by whitespace boundary at 8192 must fail closed
        String unclosedInput = "x".repeat(cap - 25) + " TUNNEL_TOKEN=\"part1 part2_over_8192\"";
        String unclosedOut = SensitiveTokenRedactor.redactBounded(unclosedInput);
        Assert.assertFalse(unclosedOut.contains("part1"), "Unclosed secret prefix leaked: " + unclosedOut);
        Assert.assertFalse(unclosedOut.contains("part2"), "Unclosed secret suffix leaked: " + unclosedOut);

        // No whitespace before 8192 yields <truncated>
        String solid = "a".repeat(cap + 50);
        Assert.assertEquals(SensitiveTokenRedactor.redactBounded(solid), "<truncated>");

        // Output truncation surrogate safety
        String emojiBounded = SensitiveTokenRedactor.redactBounded("a".repeat(511) + "\uD83D\uDE80");
        Assert.assertTrue(emojiBounded.length() <= 512);
        Assert.assertFalse(Character.isHighSurrogate(emojiBounded.charAt(emojiBounded.length() - 1)));
    }

    @Test
    public void handles10KbPathologicalInputsInLinearTime() {
        String[] probes = new String[]{
                "beyJ" + "-eyJ".repeat(3_000),
                "%".repeat(12_000),
                "a.".repeat(5_000) + "@",
                "a@" + "a.".repeat(5_000) + "1",
                "1:".repeat(5_000),
                ":".repeat(10_000),
                "CHAOSTERM_" + "A".repeat(10_000),
                "Bearer ".repeat(2_000),
                "client_secret=\"" + "a".repeat(10_000),
                "https://" + "a".repeat(10_000)
        };
        for (String probe : probes) {
            long startNs = System.nanoTime();
            String redacted = SensitiveTokenRedactor.redact(probe);
            long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
            Assert.assertNotNull(redacted);
            Assert.assertTrue(elapsedMs < 500L, "Redaction exceeded 500ms (" + elapsedMs + " ms)");
        }
    }
}

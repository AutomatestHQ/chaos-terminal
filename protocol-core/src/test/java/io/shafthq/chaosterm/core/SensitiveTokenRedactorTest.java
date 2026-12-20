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
        Assert.assertEquals(SensitiveTokenRedactor.redact("Authorization: Bearer Bearer realTok"), "Authorization: Bearer Bearer <redacted-token>");
        Assert.assertEquals(SensitiveTokenRedactor.redact("Authorization: Token Bearer realTok"), "Authorization: Token Bearer <redacted-token>");
        Assert.assertEquals(SensitiveTokenRedactor.redact("Authorization: Basic Bearer realTok"), "Authorization: Basic Bearer <redacted-token>");
        Assert.assertEquals(SensitiveTokenRedactor.redact("Authorization: Bearer \"tok_quoted\""), "Authorization: Bearer \"<redacted-token>\"");
        Assert.assertEquals(SensitiveTokenRedactor.redact("Bearer \\\"tok_esc\\\""), "Bearer \\\"<redacted-token>\\\"");
        Assert.assertEquals(SensitiveTokenRedactor.redact("TUNNEL_TOKEN=Bearer realSecret123"), "TUNNEL_TOKEN=<redacted-secret> <redacted-token>");
        Assert.assertEquals(SensitiveTokenRedactor.redact("client_secret=\"\""), "client_secret=\"\"");
        Assert.assertEquals(SensitiveTokenRedactor.redact("beyJnotjwt.a.b"), "beyJnotjwt.a.b");
        Assert.assertEquals(SensitiveTokenRedactor.redact(null), "");
        Assert.assertEquals(SensitiveTokenRedactor.redact("   \r\t "), "");
    }

    @Test
    public void redactsWindowsNbspPathsUnicodeSpacesAndLoneCarriageReturn() {
        String nbspBranch1 = "C:\\Users\\mary\u00A0\\secrets";
        String nbspBranch2 = "C:\\Users\\mary\u00A0a b\nnext";
        String out1 = SensitiveTokenRedactor.redact(nbspBranch1);
        String out2 = SensitiveTokenRedactor.redact(nbspBranch2);
        Assert.assertFalse(out1.contains("mary"), out1);
        Assert.assertFalse(out2.contains("mary"), out2);

        for (String spacer : new String[] {"\u1680", "\u2003", "\u205F"}) {
            String raw = "/" + "home/erin" + spacer + "docs/file";
            String redacted = SensitiveTokenRedactor.redact(raw);
            Assert.assertFalse(redacted.contains("erin"), spacer + " -> " + redacted);
        }

        String loneCr = "keep\ralice-secret";
        String loneOut = SensitiveTokenRedactor.redact(loneCr);
        Assert.assertFalse(loneOut.contains("\r"), "lone CR must be normalized: " + loneOut);

        String pathLf = "/Users/alice/repo\nBearer live-secret-token";
        String pathCr = "/Users/alice/repo\rBearer live-secret-token";
        String pathLfOut = SensitiveTokenRedactor.redact(pathLf);
        String pathCrOut = SensitiveTokenRedactor.redact(pathCr);
        Assert.assertEquals(pathCrOut, pathLfOut, "lone CR path/bearer redaction must match LF");
        Assert.assertFalse(pathCrOut.contains("alice"), pathCrOut);
        Assert.assertFalse(pathCrOut.contains("live-secret-token"), pathCrOut);
        Assert.assertTrue(pathCrOut.contains("<redacted-token>"), pathCrOut);
    }

    @Test
    public void redactsAuthorizationSchemesJsonEscapedMultilineAndPathsWithSpaces() {
        String rawAuth = "Authorization: Basic dXNlcjpwYXNz"
                + " | authorization: Token ghp_tok_123"
                + " | Authorization: ApiKey ak_live_456"
                + " | Authorization: Digest username=\"alice\", response=\"deadbeef\""
                + " | Authorization: raw_opaque_789";
        String outAuth = SensitiveTokenRedactor.redact(rawAuth);
        for (String leak : new String[]{"dXNlcjpwYXNz", "ghp_tok_123", "ak_live_456", "alice", "deadbeef", "raw_opaque_789"}) {
            Assert.assertFalse(outAuth.contains(leak), "Authorization header leaked " + leak + ": " + outAuth);
        }
        Assert.assertTrue(outAuth.contains("Authorization: Basic <redacted-token>"));
        Assert.assertTrue(outAuth.contains("authorization: Token <redacted-token>"));
        Assert.assertTrue(outAuth.contains("Authorization: ApiKey <redacted-token>"));
        Assert.assertTrue(outAuth.contains("Authorization: Digest <redacted-token>"));
        Assert.assertTrue(outAuth.contains("Authorization: <redacted-token>"));
        Assert.assertEquals(SensitiveTokenRedactor.redact(outAuth), outAuth);

        // Preserve known placeholder on raw/schemed Authorization headers
        Assert.assertEquals(SensitiveTokenRedactor.redact("Authorization: <redacted-jwt>"), "Authorization: <redacted-jwt>");
        Assert.assertEquals(SensitiveTokenRedactor.redact("Authorization: Basic <redacted-token>"), "Authorization: Basic <redacted-token>");

        // JSON-escaped keys and values
        String jsonEsc = "\\\"client_secret\\\": \\\"s3cr3t\\\" CHAOSTERM_FOO_PASSWORD=\\\"pass word\\\" \\\"Authorization\\\": \\\"Basic dXNlcg==\\\"";
        String outEsc = SensitiveTokenRedactor.redact(jsonEsc);
        Assert.assertFalse(outEsc.contains("s3cr3t"), outEsc);
        Assert.assertFalse(outEsc.contains("pass word"), outEsc);
        Assert.assertFalse(outEsc.contains("dXNlcg=="), outEsc);
        Assert.assertEquals(outEsc, "\\\"client_secret\\\": \\\"<redacted-secret>\\\" CHAOSTERM_FOO_PASSWORD=\\\"<redacted-secret>\\\" \\\"Authorization\\\": \\\"Basic <redacted-token>\\\"");
        Assert.assertEquals(SensitiveTokenRedactor.redact(outEsc), outEsc);

        // Double-JSON-escaped inner quotes (\\\" -> 3 backslashes) and trailing escaped backslashes (\\\\\" -> 5 backslashes)
        String dblEscDigest = "\\\"Authorization\\\": \\\"Digest username=\\\\\\\"alice\\\\\\\", response=\\\\\\\"deadbeef\\\\\\\"\\\"";
        String outDblDigest = SensitiveTokenRedactor.redact(dblEscDigest);
        Assert.assertFalse(outDblDigest.contains("alice"), outDblDigest);
        Assert.assertFalse(outDblDigest.contains("deadbeef"), outDblDigest);
        Assert.assertEquals(outDblDigest, "\\\"Authorization\\\": \\\"Digest <redacted-token>\\\"");

        String dblEscSecret = "\\\"client_secret\\\": \\\"cs_with \\\\\\\"esc\\\\\\\" val\\\"";
        String outDblSecret = SensitiveTokenRedactor.redact(dblEscSecret);
        Assert.assertFalse(outDblSecret.contains("cs_with"), outDblSecret);
        Assert.assertFalse(outDblSecret.contains("esc"), outDblSecret);
        Assert.assertEquals(outDblSecret, "\\\"client_secret\\\": \\\"<redacted-secret>\\\"");

        String fiveBs = "\\\"client_secret\\\": \\\"tok\\\\\\\\\\\" next=ok";
        String outFiveBs = SensitiveTokenRedactor.redact(fiveBs);
        Assert.assertFalse(outFiveBs.contains("tok"), outFiveBs);
        Assert.assertEquals(outFiveBs, "\\\"client_secret\\\": \\\"<redacted-secret>\\\" next=ok");

        // Unquoted Digest must not split inside quoted parameter values containing ';' or '|'
        String digestQuotedDelims = "Authorization: Digest username=\"a;b\", response=\"c|d\" | Authorization: raw_after_digest";
        String outDigestQuoted = SensitiveTokenRedactor.redact(digestQuotedDelims);
        Assert.assertFalse(outDigestQuoted.contains("a;b"), outDigestQuoted);
        Assert.assertFalse(outDigestQuoted.contains("c|d"), outDigestQuoted);
        Assert.assertFalse(outDigestQuoted.contains("raw_after_digest"), outDigestQuoted);
        Assert.assertEquals(outDigestQuoted, "Authorization: Digest <redacted-token> | Authorization: <redacted-token>");

        // Multiline quoted secrets (closed & unclosed)
        String multilineClosed = "client_secret=\"line1\nline2\" ok=1";
        Assert.assertEquals(SensitiveTokenRedactor.redact(multilineClosed), "client_secret=\"<redacted-secret>\" ok=1");
        String multilineUnclosed = "client_secret=\"line1\nstill_secret_tail";
        Assert.assertEquals(SensitiveTokenRedactor.redact(multilineUnclosed), "client_secret=\"<redacted-secret>");

        // Spaces in Windows & macOS user directory names (with and without trailing delimiter)
        String spacedPaths = "win1=C:\\Users\\First Last\\secrets win2=\"C:\\\\Users\\\\John Doe\\\\key.p12\" mac=/Users/John Doe/repo";
        String outPaths = SensitiveTokenRedactor.redact(spacedPaths);
        for (String leak : new String[]{"First", "Last", "John", "Doe"}) {
            Assert.assertFalse(outPaths.contains(leak), "Spaced user path leaked " + leak + ": " + outPaths);
        }
        Assert.assertEquals(outPaths, "win1=~\\secrets win2=\"~\\\\key.p12\" mac=~/repo");
        Assert.assertEquals(SensitiveTokenRedactor.redact(outPaths), outPaths);

        String[] undelimitedSpaced = new String[]{
                "/Users/John Doe",
                "/Users/Mary Jane Watson",
                "/Users/mary jane watson",
                "C:\\Users\\John Doe",
                "C:\\Users\\Mary Jane Watson",
                "C:\\\\Users\\\\Mary Jane Watson"
        };
        for (String path : undelimitedSpaced) {
            Assert.assertEquals(SensitiveTokenRedactor.redact(path), "~", "Undelimited path leaked: " + path);
        }
        Assert.assertEquals(SensitiveTokenRedactor.redact("mac=\"/Users/John Doe\", ok=1"), "mac=\"~\", ok=1");
        Assert.assertEquals(SensitiveTokenRedactor.redact("mac=/Users/Mary Jane Watson: denied"), "mac=~: denied");
        Assert.assertEquals(SensitiveTokenRedactor.redact("mac=/Users/Mary Jane Watson\nnext"), "mac=~\nnext");
        Assert.assertEquals(SensitiveTokenRedactor.redact("win=\"C:\\Users\\Mary Jane Watson\", ok=1"), "win=\"~\", ok=1");
        Assert.assertEquals(SensitiveTokenRedactor.redact("win=C:\\Users\\John Doe: denied"), "win=~: denied");
        Assert.assertEquals(SensitiveTokenRedactor.redact("mac=/Users/John Doe failed to open"), "mac=~ failed to open");
        Assert.assertEquals(SensitiveTokenRedactor.redact("mac=/Users/John Doe win=C:\\Users\\Mary Jane Watson"), "mac=~ win=~");
        // Colon is a path-end delimiter (see lines 179/182), so fail-closed redaction consumes up to ':'
        Assert.assertEquals(SensitiveTokenRedactor.redact("win=C:\\Users\\John Doe Error: denied"), "win=~: denied");
        Assert.assertEquals(SensitiveTokenRedactor.redact("mac=/Users/Alice Next=1"), "mac=~ Next=1");

        // Negative cases: prose after delimited paths and lowercase single-word paths must remain intact
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/alice/repo failed to open"), "~/repo failed to open");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/John Doe/repo Next Step"), "~/repo Next Step");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\alice\\repo failed to open"), "~\\repo failed to open");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\John Doe\\repo Next Step"), "~\\repo Next Step");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\\\Users\\\\alice\\\\repo Next Step"), "~\\\\repo Next Step");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/" + "home/" + "carol/work is healthy"), "~/work is healthy");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/alice failed to open"), "~ failed to open");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/alice Permission Denied"), "~ Permission Denied");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/Alice Error: denied"), "~: denied");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\alice failed to open"), "~ failed to open");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\alice Permission Denied"), "~ Permission Denied");
        Assert.assertEquals(SensitiveTokenRedactor.redact("Failed to open /Users/John Doe and /Users/alice"), "Failed to open ~ and ~");

        // Non-ASCII Unicode letters/combining marks, apostrophes, and trailing punctuation preservation
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/José García/repo"), "~/repo");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/Jose\u0301 Garci\u0301a/repo"), "~/repo");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/José García"), "~");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/josé garcía"), "~");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\José García\\repo"), "~\\repo");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/Jane O'Connor/repo"), "~/repo");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/Jane O'Connor"), "~");
        Assert.assertEquals(SensitiveTokenRedactor.redact("'/Users/Jane O'Connor', ok=1"), "'~', ok=1");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/O'Connor, ok=1"), "~, ok=1");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\Jane O'Connor\\repo"), "~\\repo");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\O'Connor, ok=1"), "~, ok=1");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/alice, ok=1"), "~, ok=1");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/alice; ok=1"), "~; ok=1");
        Assert.assertEquals(SensitiveTokenRedactor.redact("(/Users/alice)"), "(~)");
        Assert.assertEquals(SensitiveTokenRedactor.redact("[/Users/alice]"), "[~]");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\alice, ok=1"), "~, ok=1");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\alice; ok=1"), "~; ok=1");
        Assert.assertEquals(SensitiveTokenRedactor.redact("(C:\\Users\\alice)"), "(~)");
        Assert.assertEquals(SensitiveTokenRedactor.redact("[C:\\Users\\alice]"), "[~]");

        // #107: mid-string CRLF lowercase multi-word usernames must not leak word 2+
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/mary jane\r\nnext"), "~\nnext");
        Assert.assertEquals(SensitiveTokenRedactor.redact("mac=/Users/mary jane\r\nnext"), "mac=~\nnext");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\mary jane\r\nnext"), "~\nnext");
        Assert.assertEquals(SensitiveTokenRedactor.redact("win=C:\\Users\\mary jane\r\nnext"), "win=~\nnext");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\\\Users\\\\mary jane\r\nnext"), "~\nnext");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\mary jane\r\n"), "~");

        // Adv R1: bare '\r' mid-string Unix/Windows; lowercase EOF intentionally capped at {1,2}+ (3 words)
        // so 4-word "/Users/alice failed to open" preserves trailing prose while 3-word lowercase EOF redacts.
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/mary jane\rnext"), "~\nnext");
        Assert.assertEquals(SensitiveTokenRedactor.redact("mac=/Users/mary jane\rnext"), "mac=~\nnext");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\mary jane\rnext"), "~\nnext");
        Assert.assertEquals(SensitiveTokenRedactor.redact("win=C:\\Users\\mary jane\rnext"), "win=~\nnext");
        // Loop 1 Adv R2 MINOR #1: Unicode/ASCII line-break terminators (\f, \u000B, \u0085, \u2028, \u2029)
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/mary jane\fnext"), "~\fnext");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\mary jane\u000Bnext"), "~\u000Bnext");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/mary jane\u000Bnext"), "~\u000Bnext");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\mary jane\fnext"), "~\fnext");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/mary jane\u0085next"), "~\u0085next");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\mary jane\u0085next"), "~\u0085next");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/mary jane\u2028next"), "~\u2028next");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\mary jane\u2028next"), "~\u2028next");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/mary jane\u2029next"), "~\u2029next");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\mary jane\u2029next"), "~\u2029next");
        // Loop 2 Adv R2 MINOR #3: non-ASCII \p{Z} separators (NBSP, NNBSP, ideographic space)
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/mary jane\u00A0next"), "~\u00A0next");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\mary jane\u00A0next"), "~\u00A0next");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\\\Users\\\\mary jane\u00A0next"), "~\u00A0next");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/mary jane\u202Fnext"), "~\u202Fnext");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\mary jane\u3000next"), "~\u3000next");
        // Adv R1 MINOR #1: single-word and branch-1/2 negated classes must stop at NON_ASCII_Z (NBSP)
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/alice\u00A0next"), "~\u00A0next");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\alice\u00A0next"), "~\u00A0next");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/mary\u00A0/etc/passwd"), "~\u00A0/etc/passwd");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/mary\u00A0a b\nnext"), "~\u00A0a b\nnext");
        // Adv R1 MINOR #2: single-word and branch-1/2 negated classes must stop at NEL/LS/PS
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/alice\u0085next"), "~\u0085next");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/alice\u2028next"), "~\u2028next");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/alice\u2029next"), "~\u2029next");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\alice\u0085next"), "~\u0085next");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\alice\u2028next"), "~\u2028next");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\alice\u2029next"), "~\u2029next");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/mary\u0085/etc/passwd"), "~\u0085/etc/passwd");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\mary\u2028\\secrets"), "~\u2028\\secrets");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/mary\u0085a b\n"), "~\u0085a b");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\mary\u2029a b\nnext"), "~\u2029a b\nnext");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/mary jane watson"), "~");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\mary jane watson"), "~");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/alice failed to open"), "~ failed to open");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\alice failed to open"), "~ failed to open");

        // #107: Windows lowercase Unicode EOF (NFC & NFD), single-word ':', and lone/trailing apostrophe
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\josé garcía"), "~");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\jose\u0301 garci\u0301a"), "~");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/alice:"), "~:");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\alice:"), "~:");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/alice: denied"), "~: denied");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\alice: denied"), "~: denied");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/'"), "/Users/'");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/alice'"), "~'");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\alice'"), "~'");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/O'Connor'"), "~'");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\O'Connor'"), "~'");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/Jane O'Connor'"), "~'");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/mary jane' next"), "~' next");

        // #107: undelimited caseless Unicode (\p{Lo}) multi-word names (Arabic/CJK)
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/أحمد علي"), "~");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\أحمد علي"), "~");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/محمد عبد الله"), "~");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/山田 太郎"), "~");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/أحمد علي failed to open"), "~ failed to open");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/أحمد علي: denied"), "~: denied");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\山田 太郎\\docs"), "~\\docs");

        // #107: curly apostrophe U+2019 in usernames and surrounding quotes
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/O\u2019Connor/repo"), "~/repo");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/Jane O\u2019Connor"), "~");
        Assert.assertEquals(SensitiveTokenRedactor.redact("C:\\Users\\Jane O\u2019Connor\\repo"), "~\\repo");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/d\u2019artagnan/repo"), "~/repo");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/O\u2019Connor\u2019"), "~\u2019");
        Assert.assertEquals(SensitiveTokenRedactor.redact("\u2019/Users/Jane O\u2019Connor\u2019, ok=1"), "\u2019~\u2019, ok=1");
        Assert.assertEquals(SensitiveTokenRedactor.redact("/Users/mary jane\u2019 next"), "~\u2019 next");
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
        Assert.assertEquals(
                SensitiveTokenRedactor.redact("fe80::1:timeout fe80::1:refused 2001:db8::1:denied ::1:error fe80::1.local"),
                "<redacted-ip>:timeout <redacted-ip>:refused <redacted-ip>:denied <redacted-ip>:error <redacted-ip>.local");
        Assert.assertEquals(
                SensitiveTokenRedactor.redact("foo.fe80::1 err...::1"),
                "foo.<redacted-ip> err...<redacted-ip>");

        // Non-IPv6 literals must remain untouched
        String benign = "ts=12:34:56 ms=09:15:00.123 iso=2026-12-19T21:03:48Z host=localhost:9443 "
                + "op=Foo::bar cpp=std::vector ref=schema::1 bare=:: word=cafe:: "
                + "bad1=12345::1 bad2=1::2::3 bad3=1::2:3:4:5:6:7:8 bad4=fe80::1xyz bad5=a::timeout";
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
            // Shrinkable https:// prefix guarantees output fits inside cap+128 so any leaked boundary secret would appear
            String input = "https://" + "a".repeat(cap - 18) + " " + secret;
            String out = SensitiveTokenRedactor.redactBounded(input, cap, cap + 128);
            Assert.assertFalse(out.contains("boundary"), "Boundary secret leaked: " + out);
            Assert.assertFalse(out.contains("eyJhbGci"), "Boundary JWT leaked: " + out);
            Assert.assertFalse(out.contains("fe80::"), "Boundary IPv6 leaked: " + out);
            Assert.assertFalse(out.contains("0123456789abcdef"), "Boundary hex leaked: " + out);
            Assert.assertTrue(out.startsWith("<redacted-url> "), "Expected redacted prefix preserved: " + out);
            Assert.assertTrue(out.endsWith("<truncated>"), "Expected <truncated> marker: " + out);
            Assert.assertTrue(out.length() <= cap + 128);
            // Idempotency across <truncated> marker
            Assert.assertEquals(SensitiveTokenRedactor.redact(out), out);
        }
        Assert.assertEquals(SensitiveTokenRedactor.redact("Bearer <truncated>"), "Bearer <truncated>");
        Assert.assertEquals(SensitiveTokenRedactor.redact("TUNNEL_TOKEN=<truncated>"), "TUNNEL_TOKEN=<truncated>");

        // Unclosed quoted secret split by whitespace boundary at 8192 must fail closed
        String unclosedInput = "x".repeat(cap - 25) + " TUNNEL_TOKEN=\"part1 part2_over_8192\"";
        String unclosedOut = SensitiveTokenRedactor.redactBounded(unclosedInput);
        Assert.assertFalse(unclosedOut.contains("part1"), "Unclosed secret prefix leaked: " + unclosedOut);
        Assert.assertFalse(unclosedOut.contains("part2"), "Unclosed secret suffix leaked: " + unclosedOut);

        // Multi-word usernames truncated mid-username at the 8192 whitespace boundary must not leak trailing words
        String[] truncSpaced = new String[]{
                "https://" + "a".repeat(cap - 25) + " /Users/Mary Jane Watson/secrets",
                "https://" + "a".repeat(cap - 27) + " C:\\Users\\Mary Jane Watson\\secrets"
        };
        for (String input : truncSpaced) {
            String out = SensitiveTokenRedactor.redactBounded(input, cap, cap + 128);
            for (String leak : new String[]{"Mary", "Jane", "Watson"}) {
                Assert.assertFalse(out.contains(leak), "Truncated spaced username leaked " + leak + ": " + out);
            }
            Assert.assertTrue(out.startsWith("<redacted-url> ~"), "Expected redacted truncated home path: " + out);
            Assert.assertTrue(out.endsWith("<truncated>"), "Expected <truncated> marker: " + out);
            Assert.assertEquals(SensitiveTokenRedactor.redact(out), out);
        }

        // Trailing whitespace (CRLF or double-space) right after lowercase multi-word usernames at 8192 boundary
        String[] wsBoundaryProbes = new String[]{
                "https://" + "a".repeat(cap - 26) + " /Users/mary jane\r\nnext",
                "https://" + "a".repeat(cap - 26) + " /Users/mary jane  next",
                "https://" + "a".repeat(cap - 28) + " C:\\Users\\mary jane\r\nnext",
                "https://" + "a".repeat(cap - 28) + " C:\\Users\\mary jane  next"
        };
        for (String probe : wsBoundaryProbes) {
            Assert.assertTrue(Character.isWhitespace(probe.replace('\r', ' ').charAt(cap)), "Expected whitespace at cap");
            String out = SensitiveTokenRedactor.redactBounded(probe, cap, cap + 128);
            Assert.assertFalse(out.contains("mary"), "Whitespace boundary leaked mary: " + out);
            Assert.assertFalse(out.contains("jane"), "Whitespace boundary leaked jane: " + out);
            Assert.assertEquals(out, "<redacted-url> ~ <truncated>");
            Assert.assertEquals(SensitiveTokenRedactor.redact(out), out);
        }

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
                "Authorization: " + "Bearer ".repeat(2_000),
                "/Users/" + "a ".repeat(5_000),
                "/Users/" + "A ".repeat(5_000),
                "/Users/" + "أ ".repeat(5_000),
                "C:\\Users\\" + "a ".repeat(5_000),
                "C:\\Users\\" + "A ".repeat(5_000),
                "C:\\Users\\" + "山 ".repeat(5_000),
                "/Users/mary jane\r\n".repeat(500),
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

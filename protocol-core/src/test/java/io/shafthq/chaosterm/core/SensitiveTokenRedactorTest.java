package io.shafthq.chaosterm.core;

import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Unit verification for {@link SensitiveTokenRedactor} covering all zero-PII token classes,
 * RFC 4291 IPv6 vs timestamp/port/scope discrimination, 8192-char boundary safety, linear-time
 * ReDoS resistance, and idempotency.
 */
public final class SensitiveTokenRedactorTest {

    @Test
    public void redactsAllSupportedSecretAndPiiClasses() {
        String jwt = "eyJ" + "hbGciOiJSUzI1NiJ9." + "eyJ" + "zdWIiOiJvd25lciJ9.sigpart9876543210";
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
        Assertions.assertThat(out.contains("eyJhbGci")).isFalse();
        Assertions.assertThat(out.contains("relay.domain.invalid")).isFalse();
        Assertions.assertThat(out.contains(email)).isFalse();
        Assertions.assertThat(out.contains(macColon)).isFalse();
        Assertions.assertThat(out.contains(macHyphen)).isFalse();
        Assertions.assertThat(out.contains(ipv4)).isFalse();
        Assertions.assertThat(out.contains("carol")).isFalse();
        Assertions.assertThat(out.contains("dave")).isFalse();
        Assertions.assertThat(out.contains("alice")).isFalse();
        Assertions.assertThat(out.contains("bob")).isFalse();
        Assertions.assertThat(out.contains(hex32)).isFalse();
        Assertions.assertThat(out.contains("tok_hdr_987")).isFalse();
        Assertions.assertThat(out.contains("tok_bare_654")).isFalse();
        Assertions.assertThat(out.contains("cf_tun_abc")).isFalse();
        Assertions.assertThat(out.contains("cs_with")).isFalse();
        Assertions.assertThat(out.contains("rt_single_123")).isFalse();
        Assertions.assertThat(out.contains("pw" + "@" + "example.invalid")).isFalse();
        Assertions.assertThat(out.contains("pass word")).isFalse();

        // Non-secrets and placeholder precision preserved
        Assertions.assertThat(out.contains("h31=" + hex31)).as("%s", "31-hex token must remain unredacted: " + out).isTrue();
        Assertions.assertThat(out.contains("valid_token=keep_me")).as("%s", "Non-secret valid_token must remain: " + out).isTrue();
        Assertions.assertThat(out.contains("id_token=<redacted-jwt>")).as("%s", "JWT placeholder should be preserved: " + out).isTrue();
        Assertions.assertThat(out.contains("~/work")).isTrue();
        Assertions.assertThat(out.contains("~/repo")).isTrue();
        Assertions.assertThat(out.contains("~\\secrets")).isTrue();
        Assertions.assertThat(out.contains("~\\\\keys")).isTrue();

        // Idempotency check
        Assertions.assertThat(SensitiveTokenRedactor.redact(out)).isEqualTo(out);
        Assertions.assertThat(SensitiveTokenRedactor.redact("Authorization: Bearer " + jwt)).isEqualTo("Authorization: Bearer <redacted-jwt>");
        Assertions.assertThat(SensitiveTokenRedactor.redact("Bearer Bearer realTok")).isEqualTo("Bearer Bearer <redacted-token>");
        Assertions.assertThat(SensitiveTokenRedactor.redact("Authorization: Bearer Bearer realTok")).isEqualTo("Authorization: Bearer Bearer <redacted-token>");
        Assertions.assertThat(SensitiveTokenRedactor.redact("Authorization: Token Bearer realTok")).isEqualTo("Authorization: Token Bearer <redacted-token>");
        Assertions.assertThat(SensitiveTokenRedactor.redact("Authorization: Basic Bearer realTok")).isEqualTo("Authorization: Basic Bearer <redacted-token>");
        Assertions.assertThat(SensitiveTokenRedactor.redact("Authorization: Bearer \"tok_quoted\"")).isEqualTo("Authorization: Bearer \"<redacted-token>\"");
        Assertions.assertThat(SensitiveTokenRedactor.redact("Bearer \\\"tok_esc\\\"")).isEqualTo("Bearer \\\"<redacted-token>\\\"");
        Assertions.assertThat(SensitiveTokenRedactor.redact("TUNNEL_TOKEN=Bearer realSecret123")).isEqualTo("TUNNEL_TOKEN=<redacted-secret> <redacted-token>");
        Assertions.assertThat(SensitiveTokenRedactor.redact("client_secret=\"\"")).isEqualTo("client_secret=\"\"");
        Assertions.assertThat(SensitiveTokenRedactor.redact("beyJnotjwt.a.b")).isEqualTo("beyJnotjwt.a.b");
        Assertions.assertThat(SensitiveTokenRedactor.redact(null)).isEqualTo("");
        Assertions.assertThat(SensitiveTokenRedactor.redact("   \r\t ")).isEqualTo("");
    }

    @Test
    public void redactsWindowsNbspPathsUnicodeSpacesAndLoneCarriageReturn() {
        String nbspBranch1 = "C:\\Users\\mary\u00A0\\secrets";
        String nbspBranch2 = "C:\\Users\\mary\u00A0a b\nnext";
        String out1 = SensitiveTokenRedactor.redact(nbspBranch1);
        String out2 = SensitiveTokenRedactor.redact(nbspBranch2);
        Assertions.assertThat(out1.contains("mary")).as("%s", out1).isFalse();
        Assertions.assertThat(out2.contains("mary")).as("%s", out2).isFalse();

        for (String spacer : new String[] {"\u1680", "\u2003", "\u205F"}) {
            String raw = "/" + "home/erin" + spacer + "docs/file";
            String redacted = SensitiveTokenRedactor.redact(raw);
            Assertions.assertThat(redacted.contains("erin")).as("%s", spacer + " -> " + redacted).isFalse();
        }

        String loneCr = "keep\ralice-secret";
        String loneOut = SensitiveTokenRedactor.redact(loneCr);
        Assertions.assertThat(loneOut.contains("\r")).as("%s", "lone CR must be normalized: " + loneOut).isFalse();

        String pathLf = "/Users/alice/repo\nBearer live-secret-token";
        String pathCr = "/Users/alice/repo\rBearer live-secret-token";
        String pathLfOut = SensitiveTokenRedactor.redact(pathLf);
        String pathCrOut = SensitiveTokenRedactor.redact(pathCr);
        Assertions.assertThat(pathCrOut).as("%s", "lone CR path/bearer redaction must match LF").isEqualTo(pathLfOut);
        Assertions.assertThat(pathCrOut.contains("alice")).as("%s", pathCrOut).isFalse();
        Assertions.assertThat(pathCrOut.contains("live-secret-token")).as("%s", pathCrOut).isFalse();
        Assertions.assertThat(pathCrOut.contains("<redacted-token>")).as("%s", pathCrOut).isTrue();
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
            Assertions.assertThat(outAuth.contains(leak)).as("%s", "Authorization header leaked " + leak + ": " + outAuth).isFalse();
        }
        Assertions.assertThat(outAuth.contains("Authorization: Basic <redacted-token>")).isTrue();
        Assertions.assertThat(outAuth.contains("authorization: Token <redacted-token>")).isTrue();
        Assertions.assertThat(outAuth.contains("Authorization: ApiKey <redacted-token>")).isTrue();
        Assertions.assertThat(outAuth.contains("Authorization: Digest <redacted-token>")).isTrue();
        Assertions.assertThat(outAuth.contains("Authorization: <redacted-token>")).isTrue();
        Assertions.assertThat(SensitiveTokenRedactor.redact(outAuth)).isEqualTo(outAuth);

        // Preserve known placeholder on raw/schemed Authorization headers
        Assertions.assertThat(SensitiveTokenRedactor.redact("Authorization: <redacted-jwt>")).isEqualTo("Authorization: <redacted-jwt>");
        Assertions.assertThat(SensitiveTokenRedactor.redact("Authorization: Basic <redacted-token>")).isEqualTo("Authorization: Basic <redacted-token>");

        // JSON-escaped keys and values
        String jsonEsc = "\\\"client_secret\\\": \\\"s3cr3t\\\" CHAOSTERM_FOO_PASSWORD=\\\"pass word\\\" \\\"Authorization\\\": \\\"Basic dXNlcg==\\\"";
        String outEsc = SensitiveTokenRedactor.redact(jsonEsc);
        Assertions.assertThat(outEsc.contains("s3cr3t")).as("%s", outEsc).isFalse();
        Assertions.assertThat(outEsc.contains("pass word")).as("%s", outEsc).isFalse();
        Assertions.assertThat(outEsc.contains("dXNlcg==")).as("%s", outEsc).isFalse();
        Assertions.assertThat(outEsc).isEqualTo("\\\"client_secret\\\": \\\"<redacted-secret>\\\" CHAOSTERM_FOO_PASSWORD=\\\"<redacted-secret>\\\" \\\"Authorization\\\": \\\"Basic <redacted-token>\\\"");
        Assertions.assertThat(SensitiveTokenRedactor.redact(outEsc)).isEqualTo(outEsc);

        // Double-JSON-escaped inner quotes (\\\" -> 3 backslashes) and trailing escaped backslashes (\\\\\" -> 5 backslashes)
        String dblEscDigest = "\\\"Authorization\\\": \\\"Digest username=\\\\\\\"alice\\\\\\\", response=\\\\\\\"deadbeef\\\\\\\"\\\"";
        String outDblDigest = SensitiveTokenRedactor.redact(dblEscDigest);
        Assertions.assertThat(outDblDigest.contains("alice")).as("%s", outDblDigest).isFalse();
        Assertions.assertThat(outDblDigest.contains("deadbeef")).as("%s", outDblDigest).isFalse();
        Assertions.assertThat(outDblDigest).isEqualTo("\\\"Authorization\\\": \\\"Digest <redacted-token>\\\"");

        String dblEscSecret = "\\\"client_secret\\\": \\\"cs_with \\\\\\\"esc\\\\\\\" val\\\"";
        String outDblSecret = SensitiveTokenRedactor.redact(dblEscSecret);
        Assertions.assertThat(outDblSecret.contains("cs_with")).as("%s", outDblSecret).isFalse();
        Assertions.assertThat(outDblSecret.contains("esc")).as("%s", outDblSecret).isFalse();
        Assertions.assertThat(outDblSecret).isEqualTo("\\\"client_secret\\\": \\\"<redacted-secret>\\\"");

        String fiveBs = "\\\"client_secret\\\": \\\"tok\\\\\\\\\\\" next=ok";
        String outFiveBs = SensitiveTokenRedactor.redact(fiveBs);
        Assertions.assertThat(outFiveBs.contains("tok")).as("%s", outFiveBs).isFalse();
        Assertions.assertThat(outFiveBs).isEqualTo("\\\"client_secret\\\": \\\"<redacted-secret>\\\" next=ok");

        // Unquoted Digest must not split inside quoted parameter values containing ';' or '|'
        String digestQuotedDelims = "Authorization: Digest username=\"a;b\", response=\"c|d\" | Authorization: raw_after_digest";
        String outDigestQuoted = SensitiveTokenRedactor.redact(digestQuotedDelims);
        Assertions.assertThat(outDigestQuoted.contains("a;b")).as("%s", outDigestQuoted).isFalse();
        Assertions.assertThat(outDigestQuoted.contains("c|d")).as("%s", outDigestQuoted).isFalse();
        Assertions.assertThat(outDigestQuoted.contains("raw_after_digest")).as("%s", outDigestQuoted).isFalse();
        Assertions.assertThat(outDigestQuoted).isEqualTo("Authorization: Digest <redacted-token> | Authorization: <redacted-token>");

        // Multiline quoted secrets (closed & unclosed)
        String multilineClosed = "client_secret=\"line1\nline2\" ok=1";
        Assertions.assertThat(SensitiveTokenRedactor.redact(multilineClosed)).isEqualTo("client_secret=\"<redacted-secret>\" ok=1");
        String multilineUnclosed = "client_secret=\"line1\nstill_secret_tail";
        Assertions.assertThat(SensitiveTokenRedactor.redact(multilineUnclosed)).isEqualTo("client_secret=\"<redacted-secret>");

        // Spaces in Windows & macOS user directory names (with and without trailing delimiter)
        String spacedPaths = "win1=C:\\Users\\First Last\\secrets win2=\"C:\\\\Users\\\\John Doe\\\\key.p12\" mac=/Users/John Doe/repo";
        String outPaths = SensitiveTokenRedactor.redact(spacedPaths);
        for (String leak : new String[]{"First", "Last", "John", "Doe"}) {
            Assertions.assertThat(outPaths.contains(leak)).as("%s", "Spaced user path leaked " + leak + ": " + outPaths).isFalse();
        }
        Assertions.assertThat(outPaths).isEqualTo("win1=~\\secrets win2=\"~\\\\key.p12\" mac=~/repo");
        Assertions.assertThat(SensitiveTokenRedactor.redact(outPaths)).isEqualTo(outPaths);

        String[] undelimitedSpaced = new String[]{
                "/Users/John Doe",
                "/Users/Mary Jane Watson",
                "/Users/mary jane watson",
                "C:\\Users\\John Doe",
                "C:\\Users\\Mary Jane Watson",
                "C:\\\\Users\\\\Mary Jane Watson"
        };
        for (String path : undelimitedSpaced) {
            Assertions.assertThat(SensitiveTokenRedactor.redact(path)).as("%s", "Undelimited path leaked: " + path).isEqualTo("~");
        }
        Assertions.assertThat(SensitiveTokenRedactor.redact("mac=\"/Users/John Doe\", ok=1")).isEqualTo("mac=\"~\", ok=1");
        Assertions.assertThat(SensitiveTokenRedactor.redact("mac=/Users/Mary Jane Watson: denied")).isEqualTo("mac=~: denied");
        Assertions.assertThat(SensitiveTokenRedactor.redact("mac=/Users/Mary Jane Watson\nnext")).isEqualTo("mac=~\nnext");
        Assertions.assertThat(SensitiveTokenRedactor.redact("win=\"C:\\Users\\Mary Jane Watson\", ok=1")).isEqualTo("win=\"~\", ok=1");
        Assertions.assertThat(SensitiveTokenRedactor.redact("win=C:\\Users\\John Doe: denied")).isEqualTo("win=~: denied");
        Assertions.assertThat(SensitiveTokenRedactor.redact("mac=/Users/John Doe failed to open")).isEqualTo("mac=~ failed to open");
        Assertions.assertThat(SensitiveTokenRedactor.redact("mac=/Users/John Doe win=C:\\Users\\Mary Jane Watson")).isEqualTo("mac=~ win=~");
        // Colon is a path-end delimiter (see lines 179/182), so fail-closed redaction consumes up to ':'
        Assertions.assertThat(SensitiveTokenRedactor.redact("win=C:\\Users\\John Doe Error: denied")).isEqualTo("win=~: denied");
        Assertions.assertThat(SensitiveTokenRedactor.redact("mac=/Users/Alice Next=1")).isEqualTo("mac=~ Next=1");

        // Negative cases: prose after delimited paths and lowercase single-word paths must remain intact
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/alice/repo failed to open")).isEqualTo("~/repo failed to open");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/John Doe/repo Next Step")).isEqualTo("~/repo Next Step");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\alice\\repo failed to open")).isEqualTo("~\\repo failed to open");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\John Doe\\repo Next Step")).isEqualTo("~\\repo Next Step");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\\\Users\\\\alice\\\\repo Next Step")).isEqualTo("~\\\\repo Next Step");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/" + "home/" + "carol/work is healthy")).isEqualTo("~/work is healthy");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/alice failed to open")).isEqualTo("~ failed to open");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/alice Permission Denied")).isEqualTo("~ Permission Denied");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/Alice Error: denied")).isEqualTo("~: denied");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\alice failed to open")).isEqualTo("~ failed to open");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\alice Permission Denied")).isEqualTo("~ Permission Denied");
        Assertions.assertThat(SensitiveTokenRedactor.redact("Failed to open /Users/John Doe and /Users/alice")).isEqualTo("Failed to open ~ and ~");

        // Non-ASCII Unicode letters/combining marks, apostrophes, and trailing punctuation preservation
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/José García/repo")).isEqualTo("~/repo");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/Jose\u0301 Garci\u0301a/repo")).isEqualTo("~/repo");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/José García")).isEqualTo("~");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/josé garcía")).isEqualTo("~");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\José García\\repo")).isEqualTo("~\\repo");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/Jane O'Connor/repo")).isEqualTo("~/repo");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/Jane O'Connor")).isEqualTo("~");
        Assertions.assertThat(SensitiveTokenRedactor.redact("'/Users/Jane O'Connor', ok=1")).isEqualTo("'~', ok=1");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/O'Connor, ok=1")).isEqualTo("~, ok=1");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\Jane O'Connor\\repo")).isEqualTo("~\\repo");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\O'Connor, ok=1")).isEqualTo("~, ok=1");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/alice, ok=1")).isEqualTo("~, ok=1");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/alice; ok=1")).isEqualTo("~; ok=1");
        Assertions.assertThat(SensitiveTokenRedactor.redact("(/Users/alice)")).isEqualTo("(~)");
        Assertions.assertThat(SensitiveTokenRedactor.redact("[/Users/alice]")).isEqualTo("[~]");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\alice, ok=1")).isEqualTo("~, ok=1");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\alice; ok=1")).isEqualTo("~; ok=1");
        Assertions.assertThat(SensitiveTokenRedactor.redact("(C:\\Users\\alice)")).isEqualTo("(~)");
        Assertions.assertThat(SensitiveTokenRedactor.redact("[C:\\Users\\alice]")).isEqualTo("[~]");

        // #107: mid-string CRLF lowercase multi-word usernames must not leak word 2+
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/mary jane\r\nnext")).isEqualTo("~\nnext");
        Assertions.assertThat(SensitiveTokenRedactor.redact("mac=/Users/mary jane\r\nnext")).isEqualTo("mac=~\nnext");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\mary jane\r\nnext")).isEqualTo("~\nnext");
        Assertions.assertThat(SensitiveTokenRedactor.redact("win=C:\\Users\\mary jane\r\nnext")).isEqualTo("win=~\nnext");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\\\Users\\\\mary jane\r\nnext")).isEqualTo("~\nnext");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\mary jane\r\n")).isEqualTo("~");

        // Adv R1: bare '\r' mid-string Unix/Windows; lowercase EOF intentionally capped at {1,2}+ (3 words)
        // so 4-word "/Users/alice failed to open" preserves trailing prose while 3-word lowercase EOF redacts.
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/mary jane\rnext")).isEqualTo("~\nnext");
        Assertions.assertThat(SensitiveTokenRedactor.redact("mac=/Users/mary jane\rnext")).isEqualTo("mac=~\nnext");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\mary jane\rnext")).isEqualTo("~\nnext");
        Assertions.assertThat(SensitiveTokenRedactor.redact("win=C:\\Users\\mary jane\rnext")).isEqualTo("win=~\nnext");
        // Loop 1 Adv R2 MINOR #1: Unicode/ASCII line-break terminators (\f, \u000B, \u0085, \u2028, \u2029)
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/mary jane\fnext")).isEqualTo("~\fnext");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\mary jane\u000Bnext")).isEqualTo("~\u000Bnext");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/mary jane\u000Bnext")).isEqualTo("~\u000Bnext");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\mary jane\fnext")).isEqualTo("~\fnext");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/mary jane\u0085next")).isEqualTo("~\u0085next");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\mary jane\u0085next")).isEqualTo("~\u0085next");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/mary jane\u2028next")).isEqualTo("~\u2028next");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\mary jane\u2028next")).isEqualTo("~\u2028next");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/mary jane\u2029next")).isEqualTo("~\u2029next");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\mary jane\u2029next")).isEqualTo("~\u2029next");
        // Loop 2 Adv R2 MINOR #3: non-ASCII \p{Z} separators (NBSP, NNBSP, ideographic space)
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/mary jane\u00A0next")).isEqualTo("~\u00A0next");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\mary jane\u00A0next")).isEqualTo("~\u00A0next");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\\\Users\\\\mary jane\u00A0next")).isEqualTo("~\u00A0next");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/mary jane\u202Fnext")).isEqualTo("~\u202Fnext");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\mary jane\u3000next")).isEqualTo("~\u3000next");
        // Adv R1 MINOR #1: single-word and branch-1/2 negated classes must stop at NON_ASCII_Z (NBSP)
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/alice\u00A0next")).isEqualTo("~\u00A0next");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\alice\u00A0next")).isEqualTo("~\u00A0next");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/mary\u00A0/etc/passwd")).isEqualTo("~\u00A0/etc/passwd");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/mary\u00A0a b\nnext")).isEqualTo("~\u00A0a b\nnext");
        // Adv R1 MINOR #2: single-word and branch-1/2 negated classes must stop at NEL/LS/PS
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/alice\u0085next")).isEqualTo("~\u0085next");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/alice\u2028next")).isEqualTo("~\u2028next");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/alice\u2029next")).isEqualTo("~\u2029next");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\alice\u0085next")).isEqualTo("~\u0085next");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\alice\u2028next")).isEqualTo("~\u2028next");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\alice\u2029next")).isEqualTo("~\u2029next");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/mary\u0085/etc/passwd")).isEqualTo("~\u0085/etc/passwd");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\mary\u2028\\secrets")).isEqualTo("~\u2028\\secrets");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/mary\u0085a b\n")).isEqualTo("~\u0085a b");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\mary\u2029a b\nnext")).isEqualTo("~\u2029a b\nnext");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/mary jane watson")).isEqualTo("~");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\mary jane watson")).isEqualTo("~");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/alice failed to open")).isEqualTo("~ failed to open");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\alice failed to open")).isEqualTo("~ failed to open");

        // #107: Windows lowercase Unicode EOF (NFC & NFD), single-word ':', and lone/trailing apostrophe
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\josé garcía")).isEqualTo("~");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\jose\u0301 garci\u0301a")).isEqualTo("~");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/alice:")).isEqualTo("~:");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\alice:")).isEqualTo("~:");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/alice: denied")).isEqualTo("~: denied");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\alice: denied")).isEqualTo("~: denied");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/'")).isEqualTo("/Users/'");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/alice'")).isEqualTo("~'");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\alice'")).isEqualTo("~'");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/O'Connor'")).isEqualTo("~'");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\O'Connor'")).isEqualTo("~'");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/Jane O'Connor'")).isEqualTo("~'");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/mary jane' next")).isEqualTo("~' next");

        // #107: undelimited caseless Unicode (\p{Lo}) multi-word names (Arabic/CJK)
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/أحمد علي")).isEqualTo("~");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\أحمد علي")).isEqualTo("~");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/محمد عبد الله")).isEqualTo("~");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/山田 太郎")).isEqualTo("~");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/أحمد علي failed to open")).isEqualTo("~ failed to open");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/أحمد علي: denied")).isEqualTo("~: denied");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\山田 太郎\\docs")).isEqualTo("~\\docs");

        // #107: curly apostrophe U+2019 in usernames and surrounding quotes
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/O\u2019Connor/repo")).isEqualTo("~/repo");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/Jane O\u2019Connor")).isEqualTo("~");
        Assertions.assertThat(SensitiveTokenRedactor.redact("C:\\Users\\Jane O\u2019Connor\\repo")).isEqualTo("~\\repo");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/d\u2019artagnan/repo")).isEqualTo("~/repo");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/O\u2019Connor\u2019")).isEqualTo("~\u2019");
        Assertions.assertThat(SensitiveTokenRedactor.redact("\u2019/Users/Jane O\u2019Connor\u2019, ok=1")).isEqualTo("\u2019~\u2019, ok=1");
        Assertions.assertThat(SensitiveTokenRedactor.redact("/Users/mary jane\u2019 next")).isEqualTo("~\u2019 next");
    }

    @Test
    public void redactsIpv6AddressesWithoutFalsePositivesOnTimestampsPortsOrScopes() {
        Assertions.assertThat(SensitiveTokenRedactor.redact("ll=fe80::1ff:fe23:4567:890a%eth0")).isEqualTo("ll=<redacted-ip>");
        Assertions.assertThat(SensitiveTokenRedactor.redact("zone=fe80::1%25wlan0.")).isEqualTo("zone=<redacted-ip>.");
        Assertions.assertThat(SensitiveTokenRedactor.redact("ula=fc00::/7 fd=fd12:3456:789a::1")).isEqualTo("ula=<redacted-ip>/7 fd=<redacted-ip>");
        Assertions.assertThat(SensitiveTokenRedactor.redact("full=2001:0db8:85a3:0000:0000:8a2e:0370:7334")).isEqualTo("full=<redacted-ip>");
        Assertions.assertThat(SensitiveTokenRedactor.redact("peer=[2001:db8::1]:9443 local=[::1]:8080")).isEqualTo("peer=[<redacted-ip>]:9443 local=[<redacted-ip>]:8080");
        Assertions.assertThat(SensitiveTokenRedactor.redact("mapped=::ffff:192.0.2.128 emb=2001:db8::192.0.2.33")).isEqualTo("mapped=<redacted-ip> emb=<redacted-ip>");
        Assertions.assertThat(SensitiveTokenRedactor.redact("id:2001:db8::1 addr:::1 from fe80::1: timeout")).isEqualTo("id:<redacted-ip> addr:<redacted-ip> from <redacted-ip>: timeout");
        Assertions.assertThat(SensitiveTokenRedactor.redact("v6=2001:0db8:11:22:33:44:55:66 mac=02:00:aa:bb:00:01")).isEqualTo("v6=<redacted-ip> mac=<redacted-mac>");
        Assertions.assertThat(SensitiveTokenRedactor.redact("fe80::1:timeout fe80::1:refused 2001:db8::1:denied ::1:error fe80::1.local")).isEqualTo("<redacted-ip>:timeout <redacted-ip>:refused <redacted-ip>:denied <redacted-ip>:error <redacted-ip>.local");
        Assertions.assertThat(SensitiveTokenRedactor.redact("foo.fe80::1 err...::1")).isEqualTo("foo.<redacted-ip> err...<redacted-ip>");

        // Non-IPv6 literals must remain untouched
        String benign = "ts=12:34:56 ms=09:15:00.123 iso=2026-12-19T21:03:48Z host=localhost:9443 "
                + "op=Foo::bar cpp=std::vector ref=schema::1 bare=:: word=cafe:: "
                + "bad1=12345::1 bad2=1::2::3 bad3=1::2:3:4:5:6:7:8 bad4=fe80::1xyz bad5=a::timeout";
        Assertions.assertThat(SensitiveTokenRedactor.redact(benign)).isEqualTo(benign);
    }

    @Test
    public void redactBoundedProtects8192CharBoundaryAndSurrogatePairs() {
        int cap = SensitiveTokenRedactor.DEFAULT_MAX_INPUT_CHARS;
        String[] boundarySecrets = new String[]{
                "eyJ" + "hbGciOiJSUzI1NiJ9." + "eyJ" + "zdWIiOiJvd25lciJ9.boundarySig987654",
                "Bearer " + "boundary_secret_token_987654",
                "TUNNEL_TOKEN=" + "boundary_tunnel_secret_987654",
                "fe80::1ff:fe23:4567:890a%eth0",
                "C:\\\\Users\\\\boundaryuser\\\\key.p12",
                "0123456789abcdef0123456789abcdef"
        };
        for (String secret : boundarySecrets) {
            // Shrinkable https:// prefix guarantees output fits inside cap+128 so any leaked boundary secret would appear
            String input = "https://" + "a".repeat(cap - 18) + " " + secret;
            String out = SensitiveTokenRedactor.redactBounded(input, cap, cap + 128);
            Assertions.assertThat(out.contains("boundary")).as("%s", "Boundary secret leaked: " + out).isFalse();
            Assertions.assertThat(out.contains("eyJhbGci")).as("%s", "Boundary JWT leaked: " + out).isFalse();
            Assertions.assertThat(out.contains("fe80::")).as("%s", "Boundary IPv6 leaked: " + out).isFalse();
            Assertions.assertThat(out.contains("0123456789abcdef")).as("%s", "Boundary hex leaked: " + out).isFalse();
            Assertions.assertThat(out.startsWith("<redacted-url> ")).as("%s", "Expected redacted prefix preserved: " + out).isTrue();
            Assertions.assertThat(out.endsWith("<truncated>")).as("%s", "Expected <truncated> marker: " + out).isTrue();
            Assertions.assertThat(out.length() <= cap + 128).isTrue();
            // Idempotency across <truncated> marker
            Assertions.assertThat(SensitiveTokenRedactor.redact(out)).isEqualTo(out);
        }
        Assertions.assertThat(SensitiveTokenRedactor.redact("Bearer <truncated>")).isEqualTo("Bearer <truncated>");
        Assertions.assertThat(SensitiveTokenRedactor.redact("TUNNEL_TOKEN=<truncated>")).isEqualTo("TUNNEL_TOKEN=<truncated>");

        // Unclosed quoted secret split by whitespace boundary at 8192 must fail closed
        String unclosedInput = "x".repeat(cap - 25) + " TUNNEL_TOKEN=\"part1 part2_over_8192\"";
        String unclosedOut = SensitiveTokenRedactor.redactBounded(unclosedInput);
        Assertions.assertThat(unclosedOut.contains("part1")).as("%s", "Unclosed secret prefix leaked: " + unclosedOut).isFalse();
        Assertions.assertThat(unclosedOut.contains("part2")).as("%s", "Unclosed secret suffix leaked: " + unclosedOut).isFalse();

        // Multi-word usernames truncated mid-username at the 8192 whitespace boundary must not leak trailing words
        String[] truncSpaced = new String[]{
                "https://" + "a".repeat(cap - 25) + " /Users/Mary Jane Watson/secrets",
                "https://" + "a".repeat(cap - 27) + " C:\\Users\\Mary Jane Watson\\secrets"
        };
        for (String input : truncSpaced) {
            String out = SensitiveTokenRedactor.redactBounded(input, cap, cap + 128);
            for (String leak : new String[]{"Mary", "Jane", "Watson"}) {
                Assertions.assertThat(out.contains(leak)).as("%s", "Truncated spaced username leaked " + leak + ": " + out).isFalse();
            }
            Assertions.assertThat(out.startsWith("<redacted-url> ~")).as("%s", "Expected redacted truncated home path: " + out).isTrue();
            Assertions.assertThat(out.endsWith("<truncated>")).as("%s", "Expected <truncated> marker: " + out).isTrue();
            Assertions.assertThat(SensitiveTokenRedactor.redact(out)).isEqualTo(out);
        }

        // Trailing whitespace (CRLF or double-space) right after lowercase multi-word usernames at 8192 boundary
        String[] wsBoundaryProbes = new String[]{
                "https://" + "a".repeat(cap - 26) + " /Users/mary jane\r\nnext",
                "https://" + "a".repeat(cap - 26) + " /Users/mary jane  next",
                "https://" + "a".repeat(cap - 28) + " C:\\Users\\mary jane\r\nnext",
                "https://" + "a".repeat(cap - 28) + " C:\\Users\\mary jane  next"
        };
        for (String probe : wsBoundaryProbes) {
            Assertions.assertThat(Character.isWhitespace(probe.replace('\r', ' ').charAt(cap))).as("%s", "Expected whitespace at cap").isTrue();
            String out = SensitiveTokenRedactor.redactBounded(probe, cap, cap + 128);
            Assertions.assertThat(out.contains("mary")).as("%s", "Whitespace boundary leaked mary: " + out).isFalse();
            Assertions.assertThat(out.contains("jane")).as("%s", "Whitespace boundary leaked jane: " + out).isFalse();
            Assertions.assertThat(out).isEqualTo("<redacted-url> ~ <truncated>");
            Assertions.assertThat(SensitiveTokenRedactor.redact(out)).isEqualTo(out);
        }

        // No whitespace before 8192 yields <truncated>
        String solid = "a".repeat(cap + 50);
        Assertions.assertThat(SensitiveTokenRedactor.redactBounded(solid)).isEqualTo("<truncated>");

        // Output truncation surrogate safety
        String emojiBounded = SensitiveTokenRedactor.redactBounded("a".repeat(511) + "\uD83D\uDE80");
        Assertions.assertThat(emojiBounded.length() <= 512).isTrue();
        Assertions.assertThat(Character.isHighSurrogate(emojiBounded.charAt(emojiBounded.length() - 1))).isFalse();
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
            Assertions.assertThat(redacted).isNotNull();
            Assertions.assertThat(elapsedMs < 500L).as("%s", "Redaction exceeded 500ms (" + elapsedMs + " ms)").isTrue();
        }
    }
}

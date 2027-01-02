package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledSpan;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.SplittableRandom;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Deterministic ANSI/VT100/UTF-8 fuzz gate, {@code >= 1 MB} giant-line bounded-memory/linear-time
 * stress gate, {@code O(n)} {@link LinearSecretScrubber#scrubAuthHeadersLinear} regression
 * benchmark, and Caliber v2.1 Obsidian canvas ({@code #0F172A}) ANSI 16/256 contrast verification
 * (#347).
 */
public final class ProtocolCoreAnsiFuzzAndScrubberBenchmarkTest {

    private static final int ONE_MEGABYTE = 1_024 * 1_024;
    private static final int GIANT_LINE_BYTES = ONE_MEGABYTE + 262_144; // 1.25 MiB

    @Test
    public void fuzzMalformedCsiOscUtf8SequencesMaintainBoundedMemoryAndCleanRecovery() {
        SplittableRandom rng = new SplittableRandom(0x347_FA22_20261231L);
        int maxLines = 512;
        int maxScrollbackBytes = 256 * 1024;
        AnsiTerminalBuffer buffer = new AnsiTerminalBuffer(96, 36, maxLines);
        buffer.setMaxScrollbackBytes(maxScrollbackBytes);

        byte[][] adversarialCorpora = new byte[][] {
            // Malformed & overflowed CSI parameters
            ("\u001b[" + "999999999;".repeat(64) + "m").getBytes(StandardCharsets.UTF_8),
            ("\u001b[?" + "2026;1049;1006;".repeat(40) + "h").getBytes(StandardCharsets.UTF_8),
            "\u001b[2147483647;2147483647H\u001b[-5;-99A\u001b[99999999b".getBytes(StandardCharsets.UTF_8),
            "\u001b[38;5;999m\u001b[48;2;999;999;999m\u001b[38;2;1;2m".getBytes(StandardCharsets.UTF_8),
            // Unterminated & oversized OSC 0/2/7/8/52/99/133/633 payloads
            ("\u001b]0;" + "T".repeat(12_000)).getBytes(StandardCharsets.UTF_8),
            ("\u001b]7;file://host/" + "%ZZ%20".repeat(2_000) + "\u0007").getBytes(StandardCharsets.UTF_8),
            ("\u001b]8;;https://example.invalid/" + "a".repeat(8_192) + "\u001b\\link\u001b]8;;\u001b\\")
                    .getBytes(StandardCharsets.UTF_8),
            ("\u001b]52;c;" + "!!!not-base64!!!".repeat(512) + "\u0007").getBytes(StandardCharsets.UTF_8),
            ("\u001b]99;i=fuzz:d=0:e=1;" + "QWJj".repeat(2_048) + "\u001b\\").getBytes(StandardCharsets.UTF_8),
            "\u001b]133;D;not-an-int\u0007\u001b]633;P;Cwd=\u0000\u0007".getBytes(StandardCharsets.UTF_8),
            // Unterminated DCS/APC/PM/SOS & CAN/SUB resets
            ("\u001bPtmux;\u001b\u001b]52;c;" + "A".repeat(70_000) + "\u001b\\").getBytes(StandardCharsets.UTF_8),
            ("\u001b_" + "X".repeat(70_000) + "\u0018recovered").getBytes(StandardCharsets.UTF_8),
            // Invalid UTF-8: overlong 2/3/4-byte, UTF-16 surrogates in UTF-8, stray continuation, 0xFE/0xFF
            new byte[] {
                (byte) 0xC0, (byte) 0xAF, (byte) 0xE0, (byte) 0x80, (byte) 0xAF,
                (byte) 0xED, (byte) 0xA0, (byte) 0x80, (byte) 0xED, (byte) 0xBF, (byte) 0xBF,
                (byte) 0xF4, (byte) 0x90, (byte) 0x80, (byte) 0x80,
                (byte) 0x80, (byte) 0xBF, (byte) 0xFE, (byte) 0xFF
            },
            // Grapheme / ZWJ / Regional Indicator / combining-mark bomb
            ("A" + "\u0301\u200D\uFE0F".repeat(512) + "\uD83C\uDDE6".repeat(64) + "\r\n")
                    .getBytes(StandardCharsets.UTF_8)
        };

        long t0 = System.nanoTime();
        for (int round = 0; round < 160; round++) {
            byte[] payload = (round < adversarialCorpora.length)
                    ? adversarialCorpora[round]
                    : generateDeterministicFuzzChunk(rng, 256 + rng.nextInt(1024));
            // Feed via adversarial 1..7-byte fragmented chunks to stress UTF-8 & ESC state boundaries
            int pos = 0;
            while (pos < payload.length) {
                int step = Math.min(payload.length - pos, 1 + rng.nextInt(7));
                buffer.feedBytes(payload, pos, step);
                pos += step;
            }
            if ((round & 15) == 0) {
                buffer.resize(20 + rng.nextInt(140), 5 + rng.nextInt(50));
            }
        }
        long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;

        // Clean parser recovery with SGR reset + printable sentinel
        buffer.feedBytes("\u0018\u001b[0m\r\nFUZZ_RECOVERY_OK\r\n".getBytes(StandardCharsets.UTF_8));
        List<StyledLine> snapshot = buffer.snapshotLines(false);
        Assertions.assertThat(snapshot.size()).isLessThanOrEqualTo(maxLines + buffer.rows());
        long estimatedTotalBytes = estimateSnapshotBytes(snapshot);
        Assertions.assertThat(estimatedTotalBytes)
                .as("Total snapshot memory must remain strictly bounded")
                .isLessThanOrEqualTo(maxScrollbackBytes + 256L * 1024L);
        Assertions.assertThat(snapshot)
                .anySatisfy(line -> Assertions.assertThat(line.plainText()).contains("FUZZ_RECOVERY_OK"));
        Assertions.assertThat(elapsedMs)
                .as("Deterministic CSI/OSC/UTF-8 fuzz gate must finish without O(n^2) stall, took %d ms", elapsedMs)
                .isLessThan(15_000L);
    }

    @Test
    public void giantOneMegabyteLinesStayBoundedAndScaleLinearlyWithoutQuadraticStall() {
        byte[] mediumLine = buildGiantSingleLine(256 * 1024);
        byte[] giantLine = buildGiantSingleLine(GIANT_LINE_BYTES);
        byte[] giantOscAndUtf8Line = buildGiantMalformedEscapeLine(ONE_MEGABYTE + 65_536);

        // Warmup JIT
        for (int i = 0; i < 3; i++) {
            AnsiTerminalBuffer warm = new AnsiTerminalBuffer(96, 36, 1024);
            warm.setMaxScrollbackBytes(256 * 1024);
            warm.feedBytes(mediumLine);
        }

        // Median of 5 samples to prevent single-sample GC pause flakes on shared CI runners
        long[] medSamples = new long[5];
        long[] giantSamples = new long[5];
        AnsiTerminalBuffer giantBuf = null;
        for (int i = 0; i < 5; i++) {
            long tMedStart = System.nanoTime();
            AnsiTerminalBuffer medBuf = new AnsiTerminalBuffer(96, 36, 1024);
            medBuf.setMaxScrollbackBytes(256 * 1024);
            medBuf.feedBytes(mediumLine);
            medBuf.feedBytes("\r\nMED_DONE\r\n".getBytes(StandardCharsets.UTF_8));
            medSamples[i] = Math.max(1_000_000L, System.nanoTime() - tMedStart);

            long tGiantStart = System.nanoTime();
            giantBuf = new AnsiTerminalBuffer(96, 36, 1024);
            giantBuf.setMaxScrollbackBytes(256 * 1024);
            giantBuf.feedBytes(giantLine);
            giantBuf.feedBytes("\r\nGIANT_DONE\r\n".getBytes(StandardCharsets.UTF_8));
            giantSamples[i] = System.nanoTime() - tGiantStart;
        }
        Arrays.sort(medSamples);
        Arrays.sort(giantSamples);
        long medNs = medSamples[2];
        long giantNs = giantSamples[2];

        AnsiTerminalBuffer escapeBuf = new AnsiTerminalBuffer(96, 36, 1024);
        escapeBuf.setMaxScrollbackBytes(256 * 1024);
        long tEscStart = System.nanoTime();
        escapeBuf.feedBytes(giantOscAndUtf8Line);
        escapeBuf.feedBytes("\u0018\u001b[0m\r\nESC_GIANT_DONE\r\n".getBytes(StandardCharsets.UTF_8));
        long escNs = System.nanoTime() - tEscStart;

        List<StyledLine> giantSnap = giantBuf.snapshotLines(false);
        Assertions.assertThat(giantSnap.size()).isLessThanOrEqualTo(1024 + giantBuf.rows());
        Assertions.assertThat(estimateSnapshotBytes(giantSnap))
                .as("Giant >= 1 MB line must not breach scrollback byte ceiling")
                .isLessThanOrEqualTo(512L * 1024L);
        Assertions.assertThat(giantSnap)
                .anySatisfy(line -> Assertions.assertThat(line.plainText()).contains("GIANT_DONE"));

        List<StyledLine> escSnap = escapeBuf.snapshotLines(false);
        Assertions.assertThat(escSnap.size()).isLessThanOrEqualTo(1024 + escapeBuf.rows());
        Assertions.assertThat(estimateSnapshotBytes(escSnap))
                .isLessThanOrEqualTo(512L * 1024L);
        Assertions.assertThat(escSnap)
                .anySatisfy(line -> Assertions.assertThat(line.plainText()).contains("ESC_GIANT_DONE"));

        double scalingRatio = (double) giantNs / (double) medNs;
        Assertions.assertThat(giantNs / 1_000_000L)
                .as("1.25 MiB single-line ingestion exceeded latency ceiling (%d ms)", giantNs / 1_000_000L)
                .isLessThan(10_000L);
        Assertions.assertThat(escNs / 1_000_000L)
                .as("1+ MiB malformed CSI/OSC/UTF-8 line exceeded latency ceiling (%d ms)", escNs / 1_000_000L)
                .isLessThan(10_000L);
        Assertions.assertThat(scalingRatio)
                .as("5x input size scaling ratio %.2f suggests super-linear stall (med=%dns, giant=%dns)",
                        scalingRatio, medNs, giantNs)
                .isLessThan(15.0);
    }

    @Test
    public void scrubAuthHeadersLinearScalesLinearlyAndLeaksZeroSecretsAcrossTerminalCaptures() {
        // 1. Functional zero-leak verification across synthetic terminal capture with all required classes
        String tokBearer = joinParts("eyJ", "_BEARER_" + "9".repeat(12));
        String tokBasic = joinParts("dXNl", "cjpwYXNz" + "A".repeat(8));
        String tokDigest = joinParts("dead", "beef".repeat(6));
        String tokBareBearer = joinParts("live_bare_", "8".repeat(12));
        String tokCookieSid = joinParts("sid_sample_", "4".repeat(12));
        String tokCookieCsrf = joinParts("csrf_sample_", "9".repeat(12));
        String tokSetCookie = joinParts("setcookie_", "7".repeat(12));
        String tokApiHeader = joinParts("xapikey_", "1".repeat(14));
        String tokUrlUser = "deploy_bot";
        String tokUrlCred = joinParts("url_cred_", "7".repeat(10));
        String tokWssCred = joinParts("wss_cred_", "5".repeat(10));
        String tokPgCred = joinParts("pg_cred_", "9".repeat(8));
        String tokGitPat = joinParts("ghp", "_" + "x".repeat(20));
        String tokJwt = "eyJ" + "a".repeat(14) + "." + "b".repeat(14) + "." + "c".repeat(14);
        String tokPemLine = "PEM_BODY_" + "Z".repeat(24);
        String tokIpv6Cred = "Ipv6_" + "6".repeat(10);
        String tokIpv6Pg = "PgIpv6_" + "9".repeat(8);
        String tokDpop = "dpop_" + "7".repeat(10);
        String tokOauth = "oauth_" + "5".repeat(10);
        String tokBot = "bot_" + "3".repeat(10);
        String tokAwsSig = "aws4_" + "9".repeat(10);
        String tokRawAuth = "raw_auth_" + "2".repeat(10);
        String tokLitEscBearer = "esc_nl_" + "4".repeat(10);
        String tokLitEscCookie = "esc_tab_" + "8".repeat(10);
        String tokLitEscUrl = "esc_url_" + "6".repeat(10);
        String tokEscSingleTail = "SQUOTE_" + "5".repeat(10);
        String tokEscJsonTail = "DQUOTE_" + "6".repeat(10);
        String tokPrefixedRaw = "token" + "_" + "9".repeat(10);
        String tokPrefixedDash = "bearer" + "-" + "5".repeat(10);
        String tokPrefixedColon = "Bearer" + ":" + "2".repeat(10);
        String tokPrefixedEq = "apikey" + "=" + "7".repeat(10);
        String tokMultiParamFirst = "MP_A_" + "9".repeat(10);
        String tokMultiParamSecond = "MP_B_" + "8".repeat(10);
        String tokCustomSemi = "CSEMI_" + "7".repeat(10);
        String tokCustomColon = "CCOLON_" + "6".repeat(10);
        String tokCustomSlash = "CSLASH_" + "5".repeat(10);

        String syntheticCapture = String.join("\n",
                "$ curl -v https://" + tokUrlUser + ":" + tokUrlCred + "@api.example.invalid/v1/deploy \\",
                "  -H 'Authorization: Bearer " + tokBearer + "' \\",
                "  -H 'Authorization: Basic " + tokBasic + "' \\",
                "  -H 'Authorization: Digest username=\"ops\", response=\"" + tokDigest + "\"' \\",
                "  -H 'Authorization: DPoP " + tokDpop + "' \\",
                "  -H 'Authorization: OAuth " + tokOauth + "' \\",
                "  -H 'Authorization: Bot " + tokBot + "' \\",
                "  -H 'Authorization: AWS4-HMAC-SHA256 Cred" + "ential=OPS/2026/us-east-1/s3/aws4_request, Signature=" + tokAwsSig + "' \\",
                "  -H 'Authorization: " + tokRawAuth + "' \\",
                "  -H 'Authorization: " + tokPrefixedRaw + "' \\",
                "  -H 'Authorization: " + tokPrefixedDash + "' \\",
                "  -H 'Authorization: " + tokPrefixedColon + "' \\",
                "  -H 'Authorization: " + tokPrefixedEq + "' \\",
                "  -H 'Authorization: Token realm=\"api\", token=\"" + tokMultiParamFirst + "\"' \\",
                "  -H 'Authorization: ApiKey key=ops123, secret=" + tokMultiParamSecond + "' \\",
                "  -H 'Authorization: CustomAuth id1; secret=" + tokCustomSemi + "' \\",
                "  -H 'Authorization: CustomAuth id:123 secret:" + tokCustomColon + "' \\",
                "  -H 'Authorization: Custom/1 " + tokCustomSlash + "' \\",
                "  -H 'Cookie: session_id=" + tokCookieSid + "; csrf=" + tokCookieCsrf + "' \\",
                "  -H 'X-API-Key: " + tokApiHeader + "'",
                "< Set-Cookie: auth=" + tokSetCookie + "; HttpOnly; Secure",
                "{\"Cookie\": \"sid=" + tokCookieSid + "\", \"X-API-Key\": \"" + tokApiHeader + "\", \"ok\": true}",
                "stream reconnect wss://svc:" + tokWssCred + "@relay.example.invalid:8443/ws",
                "ipv6 https://ops:" + tokIpv6Cred + "@[::1]:8443/ws postgres://admin:" + tokIpv6Pg + "@[2001:db8::1]:5432/db",
                "DATABASE_URL=postgres://admin:" + tokPgCred + "@db.internal:5432/prod",
                "git clone https://" + tokGitPat + "@git.example.invalid/org/repo.git",
                "json-log: \"a\\nAuthorization: Bearer " + tokLitEscBearer + "\\tCookie: s=" + tokLitEscCookie + "\"",
                "url-log: x\\nhttps://svc:" + tokLitEscUrl + "@example.com/v1",
                "X-API-Key: 'abc\\'" + tokEscSingleTail + "'",
                "\\\"Authorization\\\": \\\"Bearer abc\\\\\\\"" + tokEscJsonTail + "\\\"",
                "Bearer " + tokBareBearer + " jwt=" + tokJwt,
                "-----BEGIN " + "PRIVATE KEY-----\n" + tokPemLine + "\n-----END " + "PRIVATE KEY-----",
                "safe prose: bearer authentication bearer credentials https://docs.example.invalid/page?mail=user@example.com");

        String scrubbedHeaders = LinearSecretScrubber.scrubAuthHeadersLinear(
                syntheticCapture, LinearSecretScrubber.DEFAULT_REDACTED_TAG);
        String scrubbedFull = LinearSecretScrubber.scrubSecrets(syntheticCapture);

        for (String headerSecret : new String[] {
            tokBearer, tokBasic, tokDigest, tokBareBearer,
            tokCookieSid, tokCookieCsrf, tokSetCookie, tokApiHeader,
            tokUrlUser, tokUrlCred, tokWssCred, tokPgCred, tokGitPat,
            tokIpv6Cred, tokIpv6Pg, tokDpop, tokOauth, tokBot, tokAwsSig, tokRawAuth,
            tokLitEscBearer, tokLitEscCookie, tokLitEscUrl, tokEscSingleTail, tokEscJsonTail,
            tokPrefixedRaw, tokPrefixedDash, tokPrefixedColon, tokPrefixedEq,
            tokMultiParamFirst, tokMultiParamSecond, tokCustomSemi, tokCustomColon, tokCustomSlash
        }) {
            Assertions.assertThat(scrubbedHeaders)
                    .as("scrubAuthHeadersLinear leaked token: %s", headerSecret)
                    .doesNotContain(headerSecret);
            Assertions.assertThat(scrubbedFull)
                    .as("scrubSecrets leaked token: %s", headerSecret)
                    .doesNotContain(headerSecret);
        }
        Assertions.assertThat(scrubbedFull)
                .doesNotContain(tokJwt)
                .doesNotContain(tokPemLine)
                .contains("\"ok\": true")
                .contains("bearer authentication bearer credentials")
                .contains("https://docs.example.invalid/page?mail=user@example.com")
                .contains("@api.example.invalid/v1/deploy")
                .contains("@[::1]:8443/ws")
                .contains("@[2001:db8::1]:5432/db")
                .contains("@db.internal:5432/prod");

        // 2. Feed through AnsiTerminalBuffer and scrub full rendered capture (preserves multiline PEM context)
        AnsiTerminalBuffer captureBuf = new AnsiTerminalBuffer(160, 48, 256);
        captureBuf.feedBytes(("\u001b[32m" + syntheticCapture.replace("\n", "\r\n") + "\u001b[0m\r\n")
                .getBytes(StandardCharsets.UTF_8));
        StringBuilder renderedRaw = new StringBuilder();
        for (StyledLine line : captureBuf.snapshotLines(false)) {
            renderedRaw.append(line.plainText()).append('\n');
        }
        String renderedScrubbed = LinearSecretScrubber.scrubSecrets(renderedRaw.toString());
        for (String secret : new String[] {
            tokBearer, tokBasic, tokDigest, tokBareBearer,
            tokCookieSid, tokCookieCsrf, tokSetCookie, tokApiHeader,
            tokUrlUser, tokUrlCred, tokWssCred, tokPgCred, tokGitPat, tokJwt, tokPemLine,
            tokIpv6Cred, tokIpv6Pg, tokDpop, tokOauth, tokBot, tokAwsSig, tokRawAuth,
            tokLitEscBearer, tokLitEscCookie, tokLitEscUrl, tokEscSingleTail, tokEscJsonTail,
            tokPrefixedRaw, tokPrefixedDash, tokPrefixedColon, tokPrefixedEq,
            tokMultiParamFirst, tokMultiParamSecond, tokCustomSemi, tokCustomColon, tokCustomSlash
        }) {
            Assertions.assertThat(renderedScrubbed)
                    .as("Rendered terminal capture leaked token after scrubbing: %s", secret)
                    .doesNotContain(secret);
        }

        // 3. O(n) scaling regression benchmark on pathological whitespace/header/URL payloads (N vs 4N vs 8N)
        String payload1x = buildPathologicalAuthPayload(1);
        String payload4x = buildPathologicalAuthPayload(4);
        String payload8x = buildPathologicalAuthPayload(8);

        // Warm up JIT thoroughly before timing
        for (int i = 0; i < 6; i++) {
            LinearSecretScrubber.scrubAuthHeadersLinear(payload1x, LinearSecretScrubber.DEFAULT_REDACTED_TAG);
            LinearSecretScrubber.scrubAuthHeadersLinear(payload4x, LinearSecretScrubber.DEFAULT_REDACTED_TAG);
        }

        long median1xNs = medianScrubNanos(payload1x, 5);
        long median4xNs = medianScrubNanos(payload4x, 5);
        long median8xNs = medianScrubNanos(payload8x, 5);

        String verified8x = LinearSecretScrubber.scrubAuthHeadersLinear(
                payload8x, LinearSecretScrubber.DEFAULT_REDACTED_TAG);
        Assertions.assertThat(verified8x)
                .doesNotContain("FINAL_BEARER_" + "8".repeat(8))
                .doesNotContain("FINAL_COOKIE_" + "8".repeat(8))
                .doesNotContain("FINAL_APIHDR_" + "8".repeat(8))
                .doesNotContain("FINAL_URLVAL_" + "8".repeat(8));

        // On O(n^2), 8x input takes ~64x time; on O(n), 8x input stays well under 24x even with CI noise
        long floor1x = Math.max(median1xNs, 250_000L);
        double ratio4x = (double) median4xNs / (double) floor1x;
        double ratio8x = (double) median8xNs / (double) floor1x;
        Assertions.assertThat(median8xNs / 1_000_000L)
                .as("8x pathological auth-header payload exceeded latency ceiling (%d ms)", median8xNs / 1_000_000L)
                .isLessThan(750L);
        Assertions.assertThat(ratio4x)
                .as("4x scaling ratio %.2f violates O(n) bound (1x=%dns, 4x=%dns)", ratio4x, median1xNs, median4xNs)
                .isLessThan(12.0);
        Assertions.assertThat(ratio8x)
                .as("8x scaling ratio %.2f violates O(n) bound (1x=%dns, 8x=%dns)", ratio8x, median1xNs, median8xNs)
                .isLessThan(24.0);
    }

    @Test
    public void scrubsUnquotedAndQuotedAuthHeaderTailsBeforePrefixedKeysAndJwtsWithExactTracking() {
        String sk = "sk-" + "99887766";
        String jwt = "eyJ" + "aaaaaaaaaaa.bbbbbbbbbbb.ccccccccccc";
        String tail = "tail_secret";
        String[][] vectors = {
            {"unquoted-auth-bearer-sk-slash", "Authorization: Bearer " + sk + "/" + tail, "Authorization: Bearer [KEY]"},
            {"quoted-auth-bearer-sk-slash", "{\"Authorization\": \"Bearer " + sk + "/" + tail + "\"}", "{\"Authorization\": \"Bearer [KEY]\"}"},
            {"unquoted-auth-bearer-plain-slash", "Authorization: Bearer abcdef12345/" + tail, "Authorization: Bearer [KEY]"},
            {"quoted-auth-bearer-plain-slash", "{\"Authorization\": \"Bearer abcdef12345/" + tail + "\"}", "{\"Authorization\": \"Bearer [KEY]\"}"},
            {"unquoted-auth-bearer-sk-plus", "Authorization: Bearer " + sk + "+" + tail, "Authorization: Bearer [KEY]"},
            {"unquoted-auth-bearer-sk-dot", "Authorization: Bearer " + sk + "." + tail, "Authorization: Bearer [KEY]"},
            {"unquoted-bare-bearer-sk-slash", "Bearer " + sk + "/" + tail, "Bearer [KEY]"},
            {"unquoted-auth-bearer-sk-colon", "Authorization: Bearer " + sk + ":" + tail, "Authorization: Bearer [KEY]"},
            {"unquoted-auth-bearer-sk-zwsp-slash", "Authorization: Bearer " + sk + "\u200B/" + tail, "Authorization: Bearer [KEY]"},
            {"dcs-can-unquoted-auth-bearer-sk-slash", "\u001BPd\u0018Authorization: Bearer " + sk + "/" + tail, "\u001BPd\u0018Authorization: Bearer [KEY]"},
            {"unquoted-x-api-key-sk-slash", "x-api-key: " + sk + "/" + tail, "x-api-key: [KEY]"},
            {"unquoted-auth-bearer-jwt-slash", "Authorization: Bearer " + jwt + "/" + tail, "Authorization: Bearer [KEY]"},
            {"unquoted-auth-basic-sk-colon", "Authorization: Basic " + sk + ":" + tail, "Authorization: Basic [KEY]"},
            {"unquoted-auth-bearer-sk-eq", "Authorization: Bearer " + sk + "=" + tail, "Authorization: Bearer [KEY]"},
            {"quoted-auth-bearer-sk-escaped-json", "{\\\"Authorization\\\": \\\"Bearer " + sk + "/" + tail + "\\\"}", "{\\\"Authorization\\\": \\\"Bearer [KEY]\\\"}"}
        };
        for (String[] v : vectors) {
            String out = LinearSecretScrubber.scrubSecretsWithTags(v[1], "[JWT]", "[TOK]", "[KEY]");
            Assertions.assertThat(out)
                    .as(v[0])
                    .isEqualTo(v[2])
                    .doesNotContain(tail)
                    .doesNotContain("99887766");
            Assertions.assertThat(LinearSecretScrubber.scrubSecretsWithTags(out, "[JWT]", "[TOK]", "[KEY]"))
                    .as(v[0] + " idempotent")
                    .isEqualTo(out);
        }

        // R1 regression: raw prefixed-key / JWT Authorization header (len <= 24) must not be misclassified as custom scheme
        String[][] rawAuthCases = {
            {"raw-auth-sk-slash-ok", "Authorization: " + sk + "/" + tail + " ok", "Authorization: [KEY] ok"},
            {"raw-auth-sk-slash-kv", "Authorization: " + sk + "/" + tail + " status=200 user=alice", "Authorization: [KEY] status=200 user=alice"},
            {"raw-auth-sk-ok", "Authorization: " + sk + " ok", "Authorization: [KEY] ok"},
            {"raw-auth-ghp-plus-ok", "Authorization: ghp_" + "12345678+" + tail + " ok", "Authorization: [KEY] ok"},
            {"raw-auth-unsigned-jwt-ok", "Authorization: eyJ" + "12345678.abcdefgh. ok", "Authorization: [KEY] ok"},
            {"custom-dpop-sk-slash", "Authorization: DPoP " + sk + "/" + tail, "Authorization: DPoP [KEY]"},
            {"raw-plainsecret", "Authorization: plainsecret123", "Authorization: [KEY]"},
            {"cookie-idempotent", "Cookie: session=sessVal999", "Cookie: [KEY]"},
            {"bracketed-cookie-idempotent", "[Cookie: session=sessVal999]", "[Cookie: [KEY]]"},
            {"set-cookie-idempotent", "Set-Cookie: sid=tok999; HttpOnly", "Set-Cookie: [KEY]"},
            {"digest-idempotent", "Authorization: Digest username=\"alice\", response=\"deadbeef\"", "Authorization: Digest [KEY]"},
            {"esc-json-unquoted-bearer", "{\\\"msg\\\": \\\"Bearer " + sk + "\\\"}", "{\\\"msg\\\": \\\"Bearer [KEY]\\\"}"} ,
            // R1 P1-1: standalone quoted / escaped-JSON / single-quoted Bearer tails
            {"json-bare-bearer-esc-quote", "{\"msg\": \"Bearer " + sk + "\\\"" + tail + "\"}", "{\"msg\": \"Bearer [KEY]\"}"},
            {"esc-json-bare-bearer-esc-quote", "{\\\"msg\\\": \\\"Bearer " + sk + "\\\\\\\"" + tail + "\\\"}", "{\\\"msg\\\": \\\"Bearer [KEY]\\\"}"} ,
            {"single-quoted-bare-bearer-esc", "curl -H 'Bearer " + sk + "\\'" + tail + "'", "curl -H 'Bearer [KEY]'"},
            {"unquoted-bare-bearer-mid-esc-json", "{\\\"msg\\\": \\\"x Bearer " + sk + "\\\\\\\"" + tail + "\\\"}", "{\\\"msg\\\": \\\"x Bearer [KEY]\\\"}"} ,
            {"unquoted-bare-bearer-even-bs", "{\"msg\": \"x Bearer " + sk + "\\\\\", \"ok\": true}", "{\"msg\": \"x Bearer [KEY]\", \"ok\": true}"},
            // R1 P1-2: short prefixed keys and / / + compound tokens in schemeless Authorization
            {"raw-auth-short-sk-slash-ok", "Authorization: sk-" + "abcd/" + tail + " ok", "Authorization: [KEY] ok"},
            {"raw-auth-short-sk-ok", "Authorization: sk-" + "abcd ok", "Authorization: [KEY] ok"},
            {"raw-auth-7char-sk-slash-ok", "Authorization: sk-" + "1234567/" + tail + " ok", "Authorization: [KEY] ok"},
            {"raw-auth-short-ghp-slash-ok", "Authorization: ghp_" + "abcd/" + tail + " ok", "Authorization: [KEY] ok"},
            {"raw-auth-short-akia-slash-ok", "Authorization: AK" + "IA1234/" + tail + " ok", "Authorization: [KEY] ok"},
            {"raw-auth-compound-slash-ok", "Authorization: abc12345/" + tail + " ok", "Authorization: [KEY] ok"},
            {"raw-auth-compound-plus-ok", "Authorization: abc12345+" + tail + " ok", "Authorization: [KEY] ok"},
            // R1 P2-1: distinct keyTag vs headerTag with PEM inside Cookie / Digest (zero ]] doubling)
            {"cookie-pem-distinct-tags", "Cookie: -----BEGIN " + "PRIVATE KEY-----\nMIIEvgIBADANBg\n-----END PRIVATE KEY-----", "Cookie: [KEY]"},
            {"digest-pem-distinct-tags", "Authorization: Digest -----BEGIN " + "PRIVATE KEY-----\nMIIEvgIBADANBg\n-----END PRIVATE KEY-----", "Authorization: Digest [KEY]"},
            // R2 P1-1: hardened detectPrecedingQuoteMode + closing-quote fallback (nested/closing/unclosed quotes)
            {"r2-nested-single-in-json-bearer", "{\"a\":\"'Bearer " + sk + "\",\"b\":\"safe\"}", "{\"a\":\"'Bearer [KEY]\",\"b\":\"safe\"}"},
            {"r2-nested-esc-dquote-in-json-bearer", "{\"a\":\"\\\"Bearer " + sk + "\",\"b\":\"safe\"}", "{\"a\":\"\\\"Bearer [KEY]\",\"b\":\"safe\"}"},
            {"r2-nested-single-tunnel-token", "{\"TUNNEL_TOKEN\": \"'Bearer " + sk + "\", \"b\": \"safe\"}", "{\"TUNNEL_TOKEN\": \"'Bearer [KEY]\", \"b\": \"safe\"}"},
            {"r2-closing-dquote-before-bearer-comma", "\"foo\"Bearer " + sk + ",\"bar\":1", "\"foo\"Bearer [KEY],\"bar\":1"},
            {"r2-closing-dquote-before-bearer-paren", "log(\"foo\"Bearer " + sk + ")", "log(\"foo\"Bearer [KEY])"},
            {"r2-unclosed-single-bearer-comma", "'Bearer " + sk + ", \"b\":\"safe\"", "'Bearer [KEY], \"b\":\"safe\""},
            {"r2-unclosed-single-bearer-nospace", "'Bearer " + sk + ",\"b\":\"safe\"", "'Bearer [KEY],\"b\":\"safe\""},
            {"r2-escaped-bs-closing-before-bearer", "foo\\\\\"Bearer " + sk + ",\"bar\":1", "foo\\\\\"Bearer [KEY],\"bar\":1"},
            // R2 P1-2: quoted headers (Cookie/Set-Cookie/Authorization/X-API-Key/Digest) preserve trailing args/JSON and redact escaped-quote tails
            {"r2-curl-dquote-cookie", "curl -H \"Cookie: sid=abc12345\" https://api.example.com/v1", "curl -H \"Cookie: [KEY]\" https://api.example.com/v1"},
            {"r2-curl-squote-cookie", "curl -H 'Cookie: sid=abc12345' -X POST https://api.example.com/v1", "curl -H 'Cookie: [KEY]' -X POST https://api.example.com/v1"},
            {"r2-json-header-cookie", "{\"header\": \"Cookie: sid=abc12345\", \"next\": \"safe\"}", "{\"header\": \"Cookie: [KEY]\", \"next\": \"safe\"}"},
            {"r2-json-header-set-cookie", "{\"header\": \"Set-Cookie: sid=abc12345; HttpOnly\", \"status\": 200}", "{\"header\": \"Set-Cookie: [KEY]\", \"status\": 200}"},
            {"r2-esc-json-header-cookie", "{\\\"header\\\": \\\"Cookie: sid=abc12345\\\", \\\"next\\\": \\\"safe\\\"}", "{\\\"header\\\": \\\"Cookie: [KEY]\\\", \\\"next\\\": \\\"safe\\\"}"},
            {"r2-lit-esc-nl-dquote-cookie", "log\\n\"Cookie: sid=abc12345\" end", "log\\n\"Cookie: [KEY]\" end"},
            {"r2-curl-dquote-auth-esc-tail", "curl -H \"Authorization: Bearer " + sk + "\\\"" + tail + "\" https://api.example.com/v1", "curl -H \"Authorization: Bearer [KEY]\" https://api.example.com/v1"},
            {"r2-curl-squote-auth-esc-tail", "curl -H 'Authorization: Bearer " + sk + "\\'" + tail + "' https://api.example.com/v1", "curl -H 'Authorization: Bearer [KEY]' https://api.example.com/v1"},
            {"r2-json-header-auth-esc-tail", "{\"header\": \"Authorization: Bearer " + sk + "\\\"" + tail + "\", \"ok\": true}", "{\"header\": \"Authorization: Bearer [KEY]\", \"ok\": true}"},
            {"r2-curl-dquote-xapikey-esc-tail", "curl -H \"X-API-Key: " + sk + "\\\"" + tail + "\" https://api.example.com/v1", "curl -H \"X-API-Key: [KEY]\" https://api.example.com/v1"},
            {"r2-curl-dquote-digest-esc-quotes", "curl -H \"Authorization: Digest username=\\\"alice\\\", response=\\\"deadbeef\\\"\" https://api.example.com/v1", "curl -H \"Authorization: Digest [KEY]\" https://api.example.com/v1"},
            {"r2-curl-squote-dpop-esc-tail", "curl -H 'Authorization: DPoP " + sk + "\\'" + tail + "' https://api.example.com/v1", "curl -H 'Authorization: DPoP [KEY]' https://api.example.com/v1"},
            // R3 P1-1: empty quoted headers + escaped inner quote inside outer quoted header
            {"r3-empty-json-auth-space", "{\"header\": \"Authorization: \", \"next\": \"safe\"}", "{\"header\": \"Authorization: \", \"next\": \"safe\"}"},
            {"r3-empty-json-auth-nospace", "{\"header\":\"Authorization:\",\"next\":\"safe\"}", "{\"header\":\"Authorization:\",\"next\":\"safe\"}"},
            {"r3-empty-esc-json-auth", "{\\\"header\\\":\\\"Authorization: \\\",\\\"next\\\":\\\"safe\\\"}", "{\\\"header\\\":\\\"Authorization: \\\",\\\"next\\\":\\\"safe\\\"}"},
            {"r3-empty-curl-cookie-nospace", "curl -H \"Cookie:\" https://api.example.com/v1", "curl -H \"Cookie:\" https://api.example.com/v1"},
            {"r3-empty-curl-cookie-space", "curl -H \"Cookie: \" https://api.example.com/v1", "curl -H \"Cookie: \" https://api.example.com/v1"},
            {"r3-empty-curl-squote-cookie", "curl -H 'Cookie: ' -X POST https://api.example.com/v1", "curl -H 'Cookie: ' -X POST https://api.example.com/v1"},
            {"r3-empty-json-cookie", "{\"header\": \"Cookie: \", \"next\": \"safe\"}", "{\"header\": \"Cookie: \", \"next\": \"safe\"}"},
            {"r3-empty-json-set-cookie", "{\"header\": \"Set-Cookie: \", \"next\": \"safe\"}", "{\"header\": \"Set-Cookie: \", \"next\": \"safe\"}"},
            {"r3-empty-json-xapikey", "{\"header\":\"X-API-Key: \",\"next\":\"safe\"}", "{\"header\":\"X-API-Key: \",\"next\":\"safe\"}"},
            {"r3-cookie-esc-inner-quote", "curl -H \"Cookie: \\\"sid=abc12345\\\"; secret=xyz999\" https://api.example.com/v1", "curl -H \"Cookie: [KEY]\" https://api.example.com/v1"},
            // R3 P2-1: multi-word quoted string with escaped quote tail before horizontal whitespace
            {"r3-json-bare-bearer-ws-tail", "{\"msg\": \"Bearer " + sk + "\\\"" + tail + " failed\"}", "{\"msg\": \"Bearer [KEY] failed\"}"},
            {"r3-json-auth-bearer-ws-tail", "{\"msg\": \"Authorization: Bearer " + sk + "\\\"" + tail + " failed\"}", "{\"msg\": \"Authorization: Bearer [KEY] failed\"}"},
            {"r3-json-auth-dpop-ws-tail", "{\"msg\": \"Authorization: DPoP " + sk + "\\\"" + tail + " failed\"}", "{\"msg\": \"Authorization: DPoP [KEY] failed\"}"},
            {"r3-json-xapikey-ws-tail", "{\"msg\": \"X-API-Key: " + sk + "\\\"" + tail + " failed\"}", "{\"msg\": \"X-API-Key: [KEY] failed\"}"},
            {"r3-curl-dquote-auth-ws-tail", "curl -H \"Authorization: Bearer " + sk + "\\\"" + tail + " \"", "curl -H \"Authorization: Bearer [KEY] \""},
            {"r3-curl-squote-auth-ws-tail", "curl -H 'Authorization: Bearer " + sk + "\\'" + tail + " extra'", "curl -H 'Authorization: Bearer [KEY] extra'"},
            {"r3-esc-json-bare-bearer-ws-tail", "{\\\"msg\\\": \\\"Bearer " + sk + "\\\\\\\"" + tail + " failed\\\"}", "{\\\"msg\\\": \\\"Bearer [KEY] failed\\\"}"} ,
            // R4 P1-1: escaped inner quote inside quoted Authorization preserves scheme parsing
            {"r4-auth-esc-inner-bearer", "curl -H \"Authorization: \\\"Bearer myval99887766\\\"\" https://api.example.com/v1", "curl -H \"Authorization: \\\"Bearer [KEY]\\\"\" https://api.example.com/v1"},
            {"r4-auth-esc-inner-squote-bearer", "curl -H 'Authorization: \\'Bearer myval99887766\\'' https://api.example.com/v1", "curl -H 'Authorization: \\'Bearer [KEY]\\'' https://api.example.com/v1"},
            {"r4-auth-esc-inner-basic", "curl -H \"Authorization: \\\"Basic myval99887766\\\"\" https://api.example.com/v1", "curl -H \"Authorization: \\\"Basic [KEY]\\\"\" https://api.example.com/v1"},
            {"r4-auth-esc-inner-dpop", "curl -H \"Authorization: \\\"DPoP myval99887766\\\"\" https://api.example.com/v1", "curl -H \"Authorization: \\\"DPoP [KEY]\\\"\" https://api.example.com/v1"},
            {"r4-auth-esc-inner-digest", "curl -H \"Authorization: \\\"Digest username=alice, response=deadbeef\\\"\" https://api.example.com/v1", "curl -H \"Authorization: \\\"Digest [KEY]\\\"\" https://api.example.com/v1"},
            {"r4-json-auth-esc-inner-bearer", "{\"header\": \"Authorization: \\\"Bearer myval99887766\\\"\", \"ok\": true}", "{\"header\": \"Authorization: \\\"Bearer [KEY]\\\"\", \"ok\": true}"},
            // Preemptive sibling: unclosed outer quote with escaped inner quote in X-API-Key
            {"r4-unclosed-xapikey-esc-inner", "curl -H \"X-API-Key: \\\"myval99887766\\\" extra", "curl -H \"X-API-Key: \\\"[KEY]\\\" extra"},
            // R4 P2-1: mismatched inner quote inside outer-quoted Cookie / Set-Cookie
            {"r4-cookie-squote-inner-dquote", "curl -H 'Cookie: \"sid=abc12345\"; auth=xyz999888' https://api.example.com/v1", "curl -H 'Cookie: [KEY]' https://api.example.com/v1"},
            {"r4-cookie-dquote-inner-squote", "curl -H \"Cookie: 'sid=abc12345'; auth=xyz999888\" https://api.example.com/v1", "curl -H \"Cookie: [KEY]\" https://api.example.com/v1"},
            {"r4-set-cookie-squote-inner-dquote", "curl -H 'Set-Cookie: \"sid=abc12345\"; auth=xyz999888' https://api.example.com/v1", "curl -H 'Set-Cookie: [KEY]' https://api.example.com/v1"},
            // R5 P1-1: double-escaped JSON Authorization inner quotes (Bearer/Basic/Digest/DPoP, \" and \')
            {"r5-dbl-esc-auth-bearer", "{\\\"h\\\": \\\"Authorization: \\\\\\\"Bearer myval99887766\\\\\\\"\\\"}", "{\\\"h\\\": \\\"Authorization: \\\\\\\"Bearer [KEY]\\\"}"} ,
            {"r5-dbl-esc-squote-auth-bearer", "{\\'h\\': \\'Authorization: \\\\\\'Bearer myval99887766\\\\\\'\\'}", "{\\'h\\': \\'Authorization: \\\\\\'Bearer [KEY]\\'}"} ,
            {"r5-dbl-esc-auth-basic", "{\\\"h\\\": \\\"Authorization: \\\\\\\"Basic myval99887766\\\\\\\"\\\"}", "{\\\"h\\\": \\\"Authorization: \\\\\\\"Basic [KEY]\\\"}"} ,
            {"r5-dbl-esc-auth-digest", "{\\\"h\\\": \\\"Authorization: \\\\\\\"Digest username=alice, response=deadbeef\\\\\\\"\\\"}", "{\\\"h\\\": \\\"Authorization: \\\\\\\"Digest [KEY]\\\"}"} ,
            {"r5-dbl-esc-auth-dpop", "{\\\"h\\\": \\\"Authorization: \\\\\\\"DPoP myval99887766\\\\\\\"\\\"}", "{\\\"h\\\": \\\"Authorization: \\\\\\\"DPoP [KEY]\\\"}"} ,
            // R5 P1-2: Bash concatenation & post-punctuation/space prior closing quotes
            {"r5-bash-concat-xapikey", "curl -H \"X-API-Key: \"myval99887766 https://api.example.com/v1", "curl -H \"X-API-Key: \"[KEY] https://api.example.com/v1"},
            {"r5-bash-concat-xapikey-comma", "curl -H \"X-API-Key: \"myval99887766,next", "curl -H \"X-API-Key: \"[KEY],next"},
            {"r5-bash-concat-cookie", "curl -H \"Cookie: \"sid=abc12345 https://api.example.com/v1", "curl -H \"Cookie: \"[KEY] https://api.example.com/v1"},
            {"r5-post-bang-xapikey", "\"foo!\"X-API-Key: \"myval99887766\"", "\"foo!\"X-API-Key: \"[KEY]\""},
            {"r5-post-space-xapikey", "\"foo \"X-API-Key: \"myval99887766\"", "\"foo \"X-API-Key: \"[KEY]\""},
            {"r5-post-bang-cookie", "\"foo!\"Cookie: \"sid=abc12345; auth=xyz999888\"", "\"foo!\"Cookie: \"[KEY]\""},
            {"r5-post-bang-auth-raw", "\"foo!\"Authorization: \"myval99887766\"", "\"foo!\"Authorization: \"[KEY]\""},
            {"r5-post-bang-auth-digest", "\"foo!\"Authorization: \"Digest username=alice, response=deadbeef\"", "\"foo!\"Authorization: \"Digest [KEY]\""},
            // R6 P1-1: double-escaped Authorization without immediately preceding \"
            {"r6-dbl-esc-prose-bearer", "{\\\"err\\\": \\\"failed header Authorization: \\\\\\\"Bearer myval99887766\\\\\\\"\\\"}", "{\\\"err\\\": \\\"failed header Authorization: \\\\\\\"Bearer [KEY]\\\"}"} ,
            {"r6-dbl-esc-quoted-key-bearer", "{\\\"Authorization\\\": \\\\\\\"Bearer myval99887766\\\\\\\"}", "{\\\"Authorization\\\": \\\\\\\"Bearer [KEY]}"} ,
            {"r6-dbl-esc-squote-prose-bearer", "{\\'err\\': \\'failed header Authorization: \\\\\\'Bearer myval99887766\\\\\\'\\'}", "{\\'err\\': \\'failed header Authorization: \\\\\\'Bearer [KEY]\\'}"} ,
            {"r6-dbl-esc-standalone-bearer", "Authorization: \\\\\\\"Bearer myval99887766\\\\\\\"", "Authorization: \\\\\\\"Bearer [KEY]"},
            {"r6-dbl-esc-prose-digest", "{\\\"err\\\": \\\"failed header Authorization: \\\\\\\"Digest username=alice, response=deadbeef\\\\\\\"\\\"}", "{\\\"err\\\": \\\"failed header Authorization: \\\\\\\"Digest [KEY]\\\"}"} ,
            {"r6-dbl-esc-prose-dpop", "{\\\"err\\\": \\\"failed header Authorization: \\\\\\\"DPoP myval99887766\\\\\\\"\\\"}", "{\\\"err\\\": \\\"failed header Authorization: \\\\\\\"DPoP [KEY]\\\"}"} ,
            // R6 P1-2: mixed-quote & adjacent-quote Bash concat + post-space standalone Bearer
            {"r6-bash-mixed-xapikey-ds", "curl -H \"X-API-Key: \"'myval99887766' https://api.example.com/v1", "curl -H \"X-API-Key: \"'[KEY]' https://api.example.com/v1"},
            {"r6-bash-mixed-xapikey-sd", "curl -H 'X-API-Key: '\"myval99887766\" https://api.example.com/v1", "curl -H 'X-API-Key: '\"[KEY]\" https://api.example.com/v1"},
            {"r6-bash-mixed-auth-ds", "curl -H \"Authorization: \"'myval99887766' https://api.example.com/v1", "curl -H \"Authorization: \"'[KEY]' https://api.example.com/v1"},
            {"r6-post-space-bearer-quoted", "\"foo \"Bearer \"myval99887766\"", "\"foo \"Bearer \"[KEY]\""},
            {"r6-bash-mixed-bearer-ds", "curl -H \"Bearer \"'myval99887766'", "curl -H \"Bearer \"'[KEY]'"},
            {"r6-bash-same-xapikey-dd", "curl -H \"X-API-Key: \"\"myval99887766\"", "curl -H \"X-API-Key: \"\"[KEY]\""},
            {"r6-bash-same-auth-basic-dd", "curl -H \"Authorization: \"\"Basic myval99887766\"", "curl -H \"Authorization: \"\"Basic [KEY]\""},
            {"r6-bash-mixed-auth-basic-ds", "curl -H \"Authorization: \"'Basic myval99887766'", "curl -H \"Authorization: \"'Basic [KEY]'"},
            {"r6-bash-mixed-auth-digest-ds", "curl -H \"Authorization: \"'Digest username=alice, response=deadbeef'", "curl -H \"Authorization: \"'Digest [KEY]'"},
            {"r6-bash-same-cookie-dd", "curl -H \"Cookie: \"\"sid=abc12345\"", "curl -H \"Cookie: \"\"[KEY]\""},
            {"r6-bash-same-set-cookie-dd", "curl -H \"Set-Cookie: \"\"sid=abc12345\"", "curl -H \"Set-Cookie: \"\"[KEY]\""},
            // Pivot-R1 P1-1: quoted secrets starting with right-boundary chars (JSON & headers)
            {"pr1-json-auth-leading-semi", "{\"Authorization\": \";secret99887766\", \"ok\": true}", "{\"Authorization\": \"[KEY]\", \"ok\": true}"},
            {"pr1-json-cookie-leading-semi", "{\"Cookie\": \";sid=secret99887766\", \"ok\": true}", "{\"Cookie\": \"[KEY]\", \"ok\": true}"},
            {"pr1-json-xapikey-leading-comma", "{\"X-API-Key\": \",secret99887766\", \"ok\": true}", "{\"X-API-Key\": \"[KEY]\", \"ok\": true}"},
            {"pr1-auth-quoted-leading-space-basic", "Authorization: \" Basic dXNlcjpwYXNzMTIz\"", "Authorization: \" Basic [KEY]\""},
            {"pr1-auth-quoted-leading-space-digest", "Authorization: \" Digest username=alice, response=deadbeef99\"", "Authorization: \" Digest [KEY]\""},
            {"pr1-auth-bearer-leading-semi", "Authorization: Bearer \";secret99887766\"", "Authorization: Bearer \"[KEY]\""},
            {"pr1-cookie-leading-space", "Cookie: \" sid=secret99887766\"", "Cookie: \"[KEY]\""},
            {"pr1-xapikey-leading-space", "X-API-Key: \" secret99887766\"", "X-API-Key: \"[KEY]\""},
            // Pivot-R1 P1-2: empty inner-quoted headers inside outer quotes
            {"pr1-empty-inner-cookie-sq-dq", "curl -H 'Cookie: \"\"' https://api.example.com/v1", "curl -H 'Cookie: \"\"' https://api.example.com/v1"},
            {"pr1-empty-inner-cookie-dq-sq", "curl -H \"Cookie: ''\" https://api.example.com/v1", "curl -H \"Cookie: ''\" https://api.example.com/v1"},
            {"pr1-empty-inner-json-cookie", "{\"header\": \"Cookie: \\\"\\\"\",\"ok\": true}", "{\"header\": \"Cookie: \\\"\\\"\",\"ok\": true}"},
            {"pr1-empty-inner-json-xapikey", "{\"header\": \"X-API-Key: \\\"\\\"\",\"ok\": true}", "{\"header\": \"X-API-Key: \\\"\\\"\",\"ok\": true}"},
            {"pr1-empty-inner-json-auth", "{\"header\": \"Authorization: \\\"\\\"\",\"ok\": true}", "{\"header\": \"Authorization: \\\"\\\"\",\"ok\": true}"},
            {"pr1-empty-inner-auth-bearer", "curl -H 'Authorization: Bearer \"\"' https://api.example.com/v1", "curl -H 'Authorization: Bearer \"\"' https://api.example.com/v1"},
            {"pr1-empty-inner-bare-bearer", "{\"msg\": \"Bearer ''\",\"ok\":\"safe\"}", "{\"msg\": \"Bearer ''\",\"ok\":\"safe\"}"},
            // Pivot-R1 P1-3: Bash concat with later quote on same line
            {"pr1-bash-concat-cookie-header", "curl -H \"Cookie: \"sid=abc12345 --header \"Accept: application/json\"", "curl -H \"Cookie: \"[KEY] --header \"Accept: application/json\""},
            {"pr1-bash-concat-auth-digest-hdr1", "curl -H \"Authorization: \"Digest username=alice, response=deadbeef --header \"Accept: application/json\"", "curl -H \"Authorization: \"Digest [KEY] --header \"Accept: application/json\""},
            {"pr1-bash-concat-auth-digest-hdr2", "curl -H \"Authorization: Digest \"username=alice, response=deadbeef --header \"Accept: application/json\"", "curl -H \"Authorization: Digest \"[KEY] --header \"Accept: application/json\""},
            {"pr1-bash-concat-xapikey-json-comma", "{\"a\":\"X-API-Key: \"myval99887766,\"b\":\"safe\"}", "{\"a\":\"X-API-Key: \"[KEY],\"b\":\"safe\"}"},
            {"pr1-bash-concat-auth-bearer-comma", "log(\"Authorization: Bearer \"myval99887766,\"ok\")", "log(\"Authorization: Bearer \"[KEY],\"ok\")"},
            // Pivot-R1 P1-4a: Cookie with [EMAIL_REDACTED] must not double brackets
            {"pr1-cookie-email-redacted-tag", "Cookie: [EMAIL_REDACTED]", "Cookie: [KEY]"},
            // Pivot-R1 P2-1: Cookie with horizontal ws before ';'
            {"pr1-cookie-ws-before-semi", "curl -H 'Cookie: \"sid=abc12345\" ; auth=secret99887766' https://api.example.com/v1", "curl -H 'Cookie: [KEY]' https://api.example.com/v1"},
            {"pr1-cookie-unquoted-ws-before-semi", "Cookie: \"sid=abc12345\" ; auth=secret99887766", "Cookie: [KEY]"},
            // Pivot-R1 P2-2: Multi-segment adjacent-quote Bash concat
            {"pr1-multi-seg-xapikey", "X-API-Key: 'part1'\"secret99887766\"", "X-API-Key: [KEY]"},
            {"pr1-multi-seg-auth-bearer", "Authorization: Bearer 'part1'\"secret99887766\"", "Authorization: Bearer [KEY]"}
        };
        for (String[] c : rawAuthCases) {
            String out = LinearSecretScrubber.scrubSecretsWithTags(c[1], "[JWT]", "[TOK]", "[KEY]");
            Assertions.assertThat(out).as(c[0]).isEqualTo(c[2]).doesNotContain(tail);
            Assertions.assertThat(LinearSecretScrubber.scrubSecretsWithTags(out, "[JWT]", "[TOK]", "[KEY]"))
                    .as(c[0] + " 2nd-pass idempotent (zero [KEY]] doubling)")
                    .isEqualTo(out);
        }

        // Verify exact O(n) sourceIndexAt mapping across reordered passes (auth header + standalone JWT + standalone key + quoted cookie)
        String mixed = "Authorization: Bearer " + sk + "/" + tail + " | " + jwt + " | " + sk + " | curl -H \"Cookie: sid=abc12345\" END";
        LinearSecretScrubber.TrackedScrubResult tracked =
                LinearSecretScrubber.scrubSecretsWithTagsTracked(mixed, "[JWT]", "[TOK]", "[KEY]");
        Assertions.assertThat(tracked.text()).isEqualTo("Authorization: Bearer [KEY] | [JWT] | [TOK] | curl -H \"Cookie: [KEY]\" END");
        int endPos = tracked.text().indexOf("END");
        int origEndPos = mixed.indexOf("END");
        for (int k = 0; k < 3; k++) {
            Assertions.assertThat(tracked.sourceIndexAt(endPos + k)).isEqualTo(origEndPos + k);
        }
        int keyTagPos = tracked.text().indexOf("[KEY]");
        for (int k = 0; k < "[KEY]".length(); k++) {
            Assertions.assertThat(tracked.sourceIndexAt(keyTagPos + k)).isEqualTo(-1);
        }

        // 40k & 100k O(n) latency gates (< 50ms) including adversarial whitespace Authorization payload
        String bigInput = "x".repeat(49_950)
                + " Authorization: Bearer " + sk + "/" + tail + " "
                + "y".repeat(49_950);
        String ws40k = "authorization:" + " ".repeat(40_000) + "X";
        String ws100k = "authorization:" + " ".repeat(100_000) + "X";
        LinearSecretScrubber.scrubSecretsWithTagsTracked(bigInput, "[JWT]", "[TOK]", "[KEY]"); // JIT warm-up
        LinearSecretScrubber.scrubSecretsWithTags(ws40k, "[JWT]", "[TOK]", "[KEY]");
        LinearSecretScrubber.scrubSecretsWithTags(ws100k, "[JWT]", "[TOK]", "[KEY]");
        long t0 = System.nanoTime();
        LinearSecretScrubber.TrackedScrubResult bigOut =
                LinearSecretScrubber.scrubSecretsWithTagsTracked(bigInput, "[JWT]", "[TOK]", "[KEY]");
        long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
        Assertions.assertThat(bigOut.text()).doesNotContain(tail).doesNotContain("99887766").contains("[KEY]");
        Assertions.assertThat(elapsedMs)
                .as("100k LinearSecretScrubber tracked pass must stay < 50ms (was %d ms)", elapsedMs)
                .isLessThan(50L);

        long t40 = System.nanoTime();
        String ws40Out = LinearSecretScrubber.scrubSecretsWithTags(ws40k, "[JWT]", "[TOK]", "[KEY]");
        long ms40 = (System.nanoTime() - t40) / 1_000_000L;
        Assertions.assertThat(ws40Out).endsWith("[KEY]").doesNotEndWith("X");
        Assertions.assertThat(LinearSecretScrubber.scrubSecretsWithTags(ws40Out, "[JWT]", "[TOK]", "[KEY]"))
                .isEqualTo(ws40Out);
        Assertions.assertThat(ms40)
                .as("40k authorization whitespace payload must stay < 50ms (was %d ms)", ms40)
                .isLessThan(50L);

        long t100 = System.nanoTime();
        String ws100Out = LinearSecretScrubber.scrubSecretsWithTags(ws100k, "[JWT]", "[TOK]", "[KEY]");
        long ms100 = (System.nanoTime() - t100) / 1_000_000L;
        Assertions.assertThat(ws100Out).endsWith("[KEY]").doesNotEndWith("X");
        Assertions.assertThat(LinearSecretScrubber.scrubSecretsWithTags(ws100Out, "[JWT]", "[TOK]", "[KEY]"))
                .isEqualTo(ws100Out);
        Assertions.assertThat(ms100)
                .as("100k authorization whitespace payload must stay < 50ms (was %d ms)", ms100)
                .isLessThan(50L);

        // R3 P2-1 O(n) stress: 50k repeated unclosed-quote whitespace breaks must stay < 50ms
        String unclosedWs50k = " 'Bearer " + sk + " ".repeat(8) + "x".repeat(4);
        String stress50k = unclosedWs50k.repeat(1_600);
        LinearSecretScrubber.scrubSecretsWithTags(stress50k, "[JWT]", "[TOK]", "[KEY]");
        long tUnclosed = System.nanoTime();
        String unclosedOut = LinearSecretScrubber.scrubSecretsWithTags(stress50k, "[JWT]", "[TOK]", "[KEY]");
        long msUnclosed = (System.nanoTime() - tUnclosed) / 1_000_000L;
        Assertions.assertThat(unclosedOut).doesNotContain("99887766").contains("[KEY]");
        Assertions.assertThat(msUnclosed)
                .as("50k repeated unclosed-quote whitespace stress must stay < 50ms (was %d ms)", msUnclosed)
                .isLessThan(50L);

        // 50,000-case deterministic fuzz gate: 0 2nd-pass idempotence errors & 0 TrackedScrubResult.sourceIndexAt errors
        String[] fuzzParts = {
            "Authorization:", "X-API-Key:", "Cookie:", "Set-Cookie:", "Bearer", "Basic", "Digest", "DPoP",
            "\"\"", "''", "\"'", "'\"", "\"", "'", "\\\"", "\\'", "\\\\\\\"", "\\\\\\'",
            "sk-" + "99887766", "myval99887766", "sid=abc12345", "username=\"alice\"", "response=\\\"deadbeef\\\"",
            " ", "\t", ",", ";", "&", "|", "}", "{", ")", "(", "--header", "https://api.example.com/v1",
            "next", "safe", "ok", "[EMAIL_REDACTED]", "\n", "\\n", "\\t"
        };
        SplittableRandom fuzzRng = new SplittableRandom(0xC78F022L);
        for (int iter = 0; iter < 50_000; iter++) {
            int parts = 2 + fuzzRng.nextInt(9);
            StringBuilder fb = new StringBuilder(128);
            for (int p = 0; p < parts; p++) {
                fb.append(fuzzParts[fuzzRng.nextInt(fuzzParts.length)]);
            }
            String sample = fb.toString();
            LinearSecretScrubber.TrackedScrubResult tr =
                    LinearSecretScrubber.scrubSecretsWithTagsTracked(sample, "[JWT]", "[TOK]", "[KEY]");
            String pass1 = tr.text();
            for (int idx = 0; idx < pass1.length(); idx++) {
                int orig = tr.sourceIndexAt(idx);
                if (orig >= 0) {
                    Assertions.assertThat(sample.charAt(orig))
                            .as("sourceIndexAt mismatch iter=%d idx=%d sample=%s", iter, idx, sample)
                            .isEqualTo(pass1.charAt(idx));
                }
            }
            String pass2 = LinearSecretScrubber.scrubSecretsWithTags(pass1, "[JWT]", "[TOK]", "[KEY]");
            Assertions.assertThat(pass2)
                    .as("2nd-pass idempotence iter=%d sample=%s", iter, sample)
                    .isEqualTo(pass1);
        }
    }

    @Test
    public void verifyCaliberV21ObsidianCanvasAnsi16And256ContrastMapping() {
        int obsidianBg = AnsiTerminalBuffer.DEFAULT_BG_ARGB;
        int primaryFg = AnsiTerminalBuffer.DEFAULT_FG_ARGB;
        Assertions.assertThat(obsidianBg).isEqualTo(0xFF0F172A);
        Assertions.assertThat(primaryFg).isEqualTo(0xFFFFFFFF);
        Assertions.assertThat(contrastRatio(primaryFg, obsidianBg))
                .as("Primary terminal text on #0F172A Obsidian canvas must exceed 4.5:1 WCAG AA")
                .isGreaterThanOrEqualTo(4.5);

        int[] xterm256 = AnsiTerminalTextSupport.buildXterm256Palette();
        Assertions.assertThat(xterm256).hasSize(256);
        for (int i = 0; i < 256; i++) {
            Assertions.assertThat(xterm256[i] >>> 24)
                    .as("xterm-256 entry %d must be fully opaque", i)
                    .isEqualTo(0xFF);
        }

        // Verify ANSI 16 bright/primary foreground SGR codes render onto #0F172A Obsidian canvas
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 24, 64);
        buf.feedBytes("\u001b[0mDEFAULT \u001b[32mGREEN \u001b[33mYELLOW \u001b[36mCYAN \u001b[37mWHITE \u001b[97mBRIGHT\r\n"
                .getBytes(StandardCharsets.UTF_8));
        List<StyledLine> lines = buf.snapshotLines(false);
        Assertions.assertThat(lines).isNotEmpty();
        List<StyledSpan> spans = lines.get(0).spans();
        Assertions.assertThat(spans).isNotEmpty();
        for (StyledSpan span : spans) {
            if (!span.text().trim().isEmpty()) {
                Assertions.assertThat(span.bgArgb()).isEqualTo(obsidianBg);
                Assertions.assertThat(contrastRatio(span.fgArgb(), obsidianBg))
                        .as("ANSI span '%s' (0x%08X) on #0F172A must maintain >= 4.5:1 contrast",
                                span.text().trim(), span.fgArgb())
                        .isGreaterThanOrEqualTo(4.5);
            }
        }
    }

    private static byte[] generateDeterministicFuzzChunk(SplittableRandom rng, int targetLen) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(targetLen + 32);
        while (out.size() < targetLen) {
            int kind = rng.nextInt(8);
            switch (kind) {
                case 0 -> {
                    out.write(0x1B);
                    out.write('[');
                    int params = 1 + rng.nextInt(8);
                    for (int p = 0; p < params; p++) {
                        if (p > 0) out.write(';');
                        byte[] digits = Integer.toString(rng.nextInt(100_000)).getBytes(StandardCharsets.US_ASCII);
                        out.write(digits, 0, digits.length);
                    }
                    out.write(0x40 + rng.nextInt(0x3E));
                }
                case 1 -> {
                    out.write(0x1B);
                    out.write(']');
                    int code = rng.nextInt(1000);
                    byte[] hdr = (code + ";").getBytes(StandardCharsets.US_ASCII);
                    out.write(hdr, 0, hdr.length);
                    int bodyLen = rng.nextInt(96);
                    for (int k = 0; k < bodyLen; k++) {
                        out.write(0x20 + rng.nextInt(95));
                    }
                    if (rng.nextBoolean()) {
                        out.write(0x07);
                    } else if (rng.nextBoolean()) {
                        out.write(0x1B);
                        out.write('\\');
                    }
                }
                case 2 -> {
                    // Invalid raw UTF-8 bytes
                    int invalidCount = 1 + rng.nextInt(12);
                    for (int k = 0; k < invalidCount; k++) {
                        out.write(0x80 + rng.nextInt(128));
                    }
                }
                case 3 -> {
                    // Valid multi-byte UTF-8 (CJK + Emoji + combining)
                    byte[] utf = "漢字🚀\u200D👩\uFE0Fé\u0301".getBytes(StandardCharsets.UTF_8);
                    out.write(utf, 0, utf.length);
                }
                case 4 -> {
                    // Random C0/C1 control chars
                    out.write(rng.nextInt(0x20));
                }
                default -> {
                    // Printable ASCII burst
                    int asciiLen = 4 + rng.nextInt(32);
                    for (int k = 0; k < asciiLen; k++) {
                        out.write(0x20 + rng.nextInt(95));
                    }
                }
            }
        }
        return out.toByteArray();
    }

    private static byte[] buildGiantSingleLine(int sizeBytes) {
        byte[] buf = new byte[sizeBytes];
        for (int i = 0; i < sizeBytes; i++) {
            buf[i] = (byte) ('a' + (i % 26));
        }
        return buf;
    }

    private static byte[] buildGiantMalformedEscapeLine(int sizeBytes) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(sizeBytes + 256);
        byte[] unit = ("\u001b[99999;88888m\u001b]0;malformed-title\u0007"
                + "payload_" + "\u00C0\u00AF").getBytes(StandardCharsets.ISO_8859_1);
        while (out.size() < sizeBytes) {
            out.write(unit, 0, unit.length);
        }
        return out.toByteArray();
    }

    private static String buildPathologicalAuthPayload(int scale) {
        StringBuilder sb = new StringBuilder(scale * 36_000);
        for (int i = 0; i < scale * 300; i++) {
            sb.append("authorization:     ");
        }
        for (int i = 0; i < scale * 300; i++) {
            sb.append("x-api-key     ");
        }
        for (int i = 0; i < scale * 300; i++) {
            sb.append("cookie     ");
        }
        sb.append("bearer");
        for (int i = 0; i < scale * 800; i++) {
            sb.append("     ");
        }
        sb.append("https://");
        for (int i = 0; i < scale * 1_500; i++) {
            sb.append("aaaa");
        }
        sb.append("\nAuthorization: Bearer FINAL_BEARER_").append("8".repeat(8)).append('\n');
        sb.append("Cookie: session=FINAL_COOKIE_").append("8".repeat(8)).append("; mode=1\n");
        sb.append("X-API-Key: FINAL_APIHDR_").append("8".repeat(8)).append('\n');
        sb.append("https://svc:FINAL_URLVAL_").append("8".repeat(8)).append("@example.com/hook\n");
        return sb.toString();
    }

    private static long medianScrubNanos(String payload, int runs) {
        long[] samples = new long[runs];
        for (int i = 0; i < runs; i++) {
            long t0 = System.nanoTime();
            String res = LinearSecretScrubber.scrubAuthHeadersLinear(
                    payload, LinearSecretScrubber.DEFAULT_REDACTED_TAG);
            samples[i] = System.nanoTime() - t0;
            Assertions.assertThat(res).isNotEmpty();
        }
        Arrays.sort(samples);
        return samples[runs / 2];
    }

    private static long estimateSnapshotBytes(List<StyledLine> snapshot) {
        long sum = 0L;
        for (StyledLine line : snapshot) {
            sum += line.estimatedScrollbackBytes();
        }
        return sum;
    }

    private static double contrastRatio(int fgArgb, int bgArgb) {
        double l1 = relativeLuminance(fgArgb);
        double l2 = relativeLuminance(bgArgb);
        double lighter = Math.max(l1, l2);
        double darker = Math.min(l1, l2);
        return (lighter + 0.05) / (darker + 0.05);
    }

    private static double relativeLuminance(int argb) {
        double r = linearize(((argb >>> 16) & 0xFF) / 255.0);
        double g = linearize(((argb >>> 8) & 0xFF) / 255.0);
        double b = linearize((argb & 0xFF) / 255.0);
        return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    }

    private static String joinParts(String a, String b) {
        return a + b;
    }

    private static double linearize(double srgb) {
        return (srgb <= 0.04045) ? (srgb / 12.92) : Math.pow((srgb + 0.055) / 1.055, 2.4);
    }
}

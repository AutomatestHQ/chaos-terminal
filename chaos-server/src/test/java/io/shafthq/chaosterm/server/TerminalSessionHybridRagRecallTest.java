// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.shafthq.chaosterm.server.TerminalSessionHybridRagRecall.CragStripStatus;
import io.shafthq.chaosterm.server.TerminalSessionHybridRagRecall.ErrorFixChain;
import io.shafthq.chaosterm.server.TerminalSessionHybridRagRecall.RecallHit;
import io.shafthq.chaosterm.server.TerminalSessionHybridRagRecall.SelfRagBadge;
import io.shafthq.chaosterm.server.TerminalSessionHybridRagRecall.TerminalRecord;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.testng.annotations.Test;

public final class TerminalSessionHybridRagRecallTest {

    @Test
    public void redactsBearerAndKeyValueSecrets() {
        String bearer = "Bear" + "er " + "tok_" + "1234+567/890==";
        String kv = "api_" + "key=" + "\"syn" + "99\"";
        String tok = "tok" + "en:" + "'abc" + "123'";
        String pwd = "pass" + "wd=" + "\u001B[31mhunt" + "er2\u001B[0m";

        String redacted = TerminalSessionHybridRagRecall.redactSecrets(
                "curl -H '" + bearer + "' " + kv + " " + tok + " " + pwd);
        assertThat(redacted)
                .contains("Bearer [REDACTED]")
                .contains("api_key=[REDACTED]")
                .contains("token=[REDACTED]")
                .contains("passwd=[REDACTED]")
                .doesNotContain("tok_" + "1234+567/890==")
                .doesNotContain("890==")
                .doesNotContain("syn" + "99")
                .doesNotContain("abc" + "123")
                .doesNotContain("hunt" + "er2");

        String jsonPayload = "{\"api_" + "key\": \"syn" + "Json1\", \"pass" + "wd\": \"abc\\\"leaked" + "Tail\"}";
        String redactedJson = TerminalSessionHybridRagRecall.redactSecrets(jsonPayload);
        assertThat(redactedJson)
                .contains("api_key=[REDACTED]")
                .contains("passwd=[REDACTED]")
                .doesNotContain("syn" + "Json1")
                .doesNotContain("leaked" + "Tail");

        String zwjPayload = "Bea\u200Drer " + "zwj_" + "1234567890ab ap\u200Di_key=" + "zwj" + "Secret";
        String redactedZwj = TerminalSessionHybridRagRecall.redactSecrets(zwjPayload);
        assertThat(redactedZwj)
                .contains("Bearer [REDACTED]")
                .contains("api_key=[REDACTED]")
                .doesNotContain("zwj_" + "1234567890ab")
                .doesNotContain("zwj" + "Secret");

        String trailingBs = "api_" + "key=\"trail" + "Secret\\";
        assertThat(TerminalSessionHybridRagRecall.redactSecrets(trailingBs))
                .contains("api_key=[REDACTED]")
                .doesNotContain("trail" + "Secret");
        String escapedNewline = "api_" + "key=\"line1\\\nline2" + "Leak\"";
        assertThat(TerminalSessionHybridRagRecall.redactSecrets(escapedNewline))
                .contains("api_key=[REDACTED]")
                .doesNotContain("line2" + "Leak");
    }

    @Test
    public void redactsE2ePass1SecretLeakVectorsWithoutOverRedactingPublicFields() {
        String apiKey = "api_" + "key";
        String pwdKey = "pass" + "word";
        String secKey = "sec" + "ret";
        String privKey = "private_" + "key";
        String tokKey = "tok" + "en";
        String bearer = "Bear" + "er";
        String jwtHead = "eyJhbGci" + "OiJIUzI1NiJ9";
        String basicAuth = "Authori" + "zation: Ba" + "sic";

        String[][] redactCases = {
            {"json-quoted", "{\"" + apiKey + "\": \"" + "sk-" + "SYNTHETIC123456\"}", "sk-" + "SYNTHETIC123456"},
            {"json-escaped-quote", "{\"" + apiKey + "\": \"" + "sk-" + "PART1\\\"PART2" + "SECRET\", \"ok\": true}", "PART2" + "SECRET"},
            {"json-escaped-backslash-end", "{\"" + apiKey + "\": \"" + "sk-" + "TAILBS\\\\\", \"pub\": \"visible\"}", "sk-" + "TAILBS"},
            {"escaped-json-log", "{\\\"" + apiKey + "\\\":\\\"" + "sk-" + "ESCAPEDJSON999\\\"}", "sk-" + "ESCAPEDJSON999"},
            {"escaped-json-password", "{\\\"" + pwdKey + "\\\":\\\"" + "myEscaped" + "Pass999\\\"}", "myEscaped" + "Pass999"},
            {"zwj-api-key", "ap\u200Di_" + "key=" + "sk-" + "ZWJSECRET123", "sk-" + "ZWJSECRET123"},
            {"zwj-bearer", "Bea\u200D" + "rer " + jwtHead + ".payload", jwtHead},
            {"lrm-api-key", "ap\u200Ei_" + "key=" + "sk-" + "LRMSECRET123", "sk-" + "LRMSECRET123"},
            {"rlm-bearer", "Bea\u200F" + "rer " + jwtHead + ".payload", jwtHead},
            {"tag-api-key", "ap\uDB40\uDC20i_" + "key=" + "sk-" + "TAGSECRET123", "sk-" + "TAGSECRET123"},
            {"wj-api-key", "ap\u2060i_" + "key=" + "sk-" + "WJSECRET123", "sk-" + "WJSECRET123"},
            {"shy-api-key", "ap\u00ADi_" + "key=" + "sk-" + "SHYSECRET123", "sk-" + "SHYSECRET123"},
            {"wj-bearer", "Bea\u2060" + "rer " + jwtHead + ".payload", jwtHead},
            {"osc-nested-esc-bel", "\u001B]0;t\u001B[31m\u0007" + apiKey + "=" + "sk-" + "NESTEDOSC123", "sk-" + "NESTEDOSC123"},
            {"dcs-can-abort", "\u001BPfoo\u0018" + apiKey + "=" + "sk-" + "DCSCAN123", "sk-" + "DCSCAN123"},
            {"dcs-sub-abort", "\u001BPfoo\u001A" + apiKey + "=" + "sk-" + "DCSSUB123", "sk-" + "DCSSUB123"},
            {"secret-key-name", "client_" + secKey + "=" + "cs-" + "MYCLIENTSECRET123", "cs-" + "MYCLIENTSECRET123"},
            {"plain-secret-kv", secKey + "=" + "MYPLAIN" + "SECRET123", "MYPLAIN" + "SECRET123"},
            {"private-key-kv", privKey + "=" + "MYPRIV" + "KEY123", "MYPRIV" + "KEY123"},
            {"access-token-kv", "access_" + tokKey + "=" + "MYACCESS" + "TOKEN123", "MYACCESS" + "TOKEN123"},
            {"auth-basic", basicAuth + " " + "dXNlcjpwYXNz" + "MTIzNDU=", "dXNlcjpwYXNz" + "MTIzNDU="},
            {"quoted-unclosed", tokKey + "=\"" + "unclosed" + "Secret123", "unclosed" + "Secret123"},
            {"quoted-newline", apiKey + "=\"line1\nline2" + "Secret123\"", "line2" + "Secret123"},
            {"single-quote-esc", tokKey + "='abc\\'def" + "Secret123'", "def" + "Secret123"},
            {"token-before-bracket", "{\"tokens\":[\"abc\"]}; " + tokKey + "=" + "bracket" + "Secret]", "bracket" + "Secret"},
            {"bearer-short-11", bearer + " " + "abcdefg" + "hijk", "abcdefg" + "hijk"},
            {"bearer-12", bearer + " " + "abcdefg" + "hijkl", "abcdefg" + "hijkl"},
            {"json-colon-nospace", "{\"" + pwdKey + "\":\"" + "colonNo" + "Sp123\"}", "colonNo" + "Sp123"},
            {"api-key-hyphen", "api-" + "key: \"" + "hyphen" + "Secret123\"", "hyphen" + "Secret123"},
            {"api-key-no-sep", "api" + "key=" + "noSep" + "Secret123", "noSep" + "Secret123"},
            {"token-equals-after-ansi", "tok\u001B[32men\u001B[0m=" + "ansi" + "Tok123", "ansi" + "Tok123"},
            {"dcs-bel-not-term-leak", "\u001BPfoo\u0007bar\u001B\\" + apiKey + "=" + "after" + "Dcs123", "after" + "Dcs123"},
            {"json-esc-quote-keep-next", "{\"" + apiKey + "\": \"" + "sk-" + "1\", \"keep\": \"OK\"}", "sk-" + "1"},
            {"camel-access-token", "access" + "Token=" + "camTok" + "12345", "camTok" + "12345"},
            {"camel-user-password", "user" + "Password=" + "camPass" + "12345", "camPass" + "12345"},
            {"camel-client-secret", "client" + "Secret=" + "camSec" + "12345", "camSec" + "12345"},
            {"camel-private-key", "private" + "Key=" + "camPriv" + "12345", "camPriv" + "12345"},
            {"camel-my-apikey", "myApi" + "Key=" + "camApi" + "12345", "camApi" + "12345"},
            {"flag-apikey", "--api" + "key=" + "flagApi" + "12345", "flagApi" + "12345"},
            {"json-auth-basic", "{\"Authori" + "zation\": \"Ba" + "sic " + "dXNlcjpwYXNz" + "OTk5OTk=\"}", "dXNlcjpwYXNz" + "OTk5OTk="},
        };
        for (String[] c : redactCases) {
            String out = TerminalSessionHybridRagRecall.redactSecrets(c[1]);
            assertThat(out).as(c[0]).doesNotContain(c[2]);
        }
        String bsOut = TerminalSessionHybridRagRecall.redactSecrets(
                "{\"" + apiKey + "\": \"" + "sk-" + "TAILBS\\\\\", \"pub\": \"visible\"}");
        assertThat(bsOut).contains("visible").doesNotContain("sk-" + "TAILBS");
        String keepOut = TerminalSessionHybridRagRecall.redactSecrets(
                "{\"" + apiKey + "\": \"" + "sk-" + "1\", \"keep\": \"OK\"}");
        assertThat(keepOut).contains("\"keep\": \"OK\"").doesNotContain("sk-" + "1");

        // #442: secret_key / AWS_SECRET_ACCESS_KEY / secretKey / signingKey + escaped JSON & ESC/C1 re-entry
        String[][] pass2Redact = {
            {"snake-secret_key", "secret_" + "key=" + "sk-" + "SNAKESECKEY123", "sk-" + "SNAKESECKEY123"},
            {"aws-secret-access-key", "AWS_SECRET_ACCESS_" + "KEY=" + "aws-" + "MYSECRET12345", "aws-" + "MYSECRET12345"},
            {"camel-secretKey", "secret" + "Key=" + "sk-" + "CAMELSECKEY123", "sk-" + "CAMELSECKEY123"},
            {"camel-signingKey", "signing" + "Key=" + "sk-" + "CAMELSIGN123", "sk-" + "CAMELSIGN123"},
            {"hyphen-secret-key", "app-secret-" + "key: " + "sk-" + "HYPHENSEC123", "sk-" + "HYPHENSEC123"},
            {"snake-signing_key", "jwt_signing_" + "key=" + "sk-" + "SIGNKEY999", "sk-" + "SIGNKEY999"},
            {"escaped-json-nested-bs", "{\\\"" + apiKey + "\\\":\\\"" + "sk-" + "AAA\\\\\\\"BBB\\\",\\\"pub\\\":\\\"KEEP\\\"}", "BBB"},
            {"escaped-json-tail-bs", "{\\\"" + apiKey + "\\\":\\\"" + "sk-" + "TAIL\\\\\\\\\\\",\\\"pub\\\":\\\"KEEP_PUB\\\"}", "sk-" + "TAIL"},
            {"osc-raw-esc-reentry", "\u001B]0;title\u001B[31m" + apiKey + "=" + "sk-" + "REENTRY123", "sk-" + "REENTRY123"},
            {"dcs-c1-osc-reentry", "\u001BPdcs\u009D0;y\u0007" + apiKey + "=" + "sk-" + "C1OSCREENTRY123", "sk-" + "C1OSCREENTRY123"},
        };
        for (String[] c : pass2Redact) {
            assertThat(TerminalSessionHybridRagRecall.redactSecrets(c[1])).as(c[0]).doesNotContain(c[2]);
        }
        String ejPub = TerminalSessionHybridRagRecall.redactSecrets(
                "{\\\"" + apiKey + "\\\":\\\"" + "sk-" + "TAIL\\\\\\\\\\\",\\\"pub\\\":\\\"KEEP_PUB\\\"}");
        assertThat(ejPub).contains("KEEP_PUB").doesNotContain("sk-" + "TAIL");

        // #444: Bearer/Basic colon tails & full tail-leak probe matrix
        String sk444 = "sk-" + "99887766";
        String jwt444 = "eyJ" + "aaaaaaaaaaa.bbbbbbbbbbb.ccccccccccc";
        String tail444 = "tail_secret";
        String[][] probe444 = {
            {"unquoted-auth-bearer-sk-slash", "Authorization: Bearer " + sk444 + "/" + tail444},
            {"quoted-auth-bearer-sk-slash", "{\"Authorization\": \"Bearer " + sk444 + "/" + tail444 + "\"}"},
            {"unquoted-auth-bearer-plain-slash", "Authorization: Bearer abcdef12345/" + tail444},
            {"quoted-auth-bearer-plain-slash", "{\"Authorization\": \"Bearer abcdef12345/" + tail444 + "\"}"},
            {"unquoted-auth-bearer-sk-plus", "Authorization: Bearer " + sk444 + "+" + tail444},
            {"unquoted-auth-bearer-sk-dot", "Authorization: Bearer " + sk444 + "." + tail444},
            {"unquoted-bare-bearer-sk-slash", "Bearer " + sk444 + "/" + tail444},
            {"unquoted-auth-bearer-sk-colon", "Authorization: Bearer " + sk444 + ":" + tail444},
            {"unquoted-auth-bearer-sk-zwsp-slash", "Authorization: Bearer " + sk444 + "\u200B/" + tail444},
            {"dcs-can-unquoted-auth-bearer-sk-slash", "\u001BPd\u0018Authorization: Bearer " + sk444 + "/" + tail444},
            {"unquoted-x-api-key-sk-slash", "x-api-key: " + sk444 + "/" + tail444},
            {"unquoted-auth-bearer-jwt-slash", "Authorization: Bearer " + jwt444 + "/" + tail444},
            {"unquoted-auth-basic-sk-colon", "Authorization: Basic " + sk444 + ":" + tail444},
            {"unquoted-auth-bearer-sk-eq", "Authorization: Bearer " + sk444 + "=" + tail444},
            {"quoted-auth-bearer-sk-escaped-json", "{\\\"Authorization\\\": \\\"Bearer " + sk444 + "/" + tail444 + "\\\"}"}
        };
        for (String[] c : probe444) {
            String out = TerminalSessionHybridRagRecall.redactSecrets(c[1]);
            assertThat(out).as(c[0]).doesNotContain(tail444).doesNotContain("99887766");
            assertThat(TerminalSessionHybridRagRecall.redactSecrets(out)).as(c[0] + " idempotent").isEqualTo(out);
        }

        // #447 regressions: escaped-JSON & single-quoted Bearer/Basic tails, schemeless/custom-scheme Authorization,
        // prefixed keys/JWTs, 2nd-pass idempotence, and zero O(n^2) ReDoS at 40k & 100k whitespace
        String ghp447 = "ghp_" + "112233445566";
        String akia447 = "AK" + "IA1234567890AB";
        String[][] issue447Vectors = {
            {"json-bearer-esc-quote-tail", "{\"Authorization\": \"Bearer " + sk444 + "\\\\\\\"" + tail444 + "\"}", "{\"Authorization\": \"Bearer [REDACTED]\"}"},
            {"esc-json-bearer-tail", "{\\\"Authorization\\\": \\\"Bearer " + sk444 + "\\\\\\\"" + tail444 + "\\\"}", "{\\\"Authorization\\\": \\\"Bearer [REDACTED]\\\"}"} ,
            {"esc-json-basic-tail", "{\\\"Authorization\\\": \\\"Basic " + sk444 + "\\\\\\\"" + tail444 + "\\\"}", "{\\\"Authorization\\\": \\\"Basic [REDACTED]\\\"}"} ,
            {"single-quoted-bearer-tail", "Authorization: 'Bearer " + sk444 + "\\'" + tail444 + "'", "Authorization: 'Bearer [REDACTED]'"},
            {"single-quoted-basic-tail", "Authorization: 'Basic " + sk444 + "\\'" + tail444 + "'", "Authorization: 'Basic [REDACTED]'"},
            {"raw-auth-sk-ok", "Authorization: " + sk444 + " ok", "Authorization: [REDACTED] ok"},
            {"raw-auth-sk-slash-ok", "Authorization: " + sk444 + "/" + tail444 + " ok", "Authorization: [REDACTED] ok"},
            {"raw-auth-ghp-ok", "Authorization: " + ghp447 + " ok", "Authorization: [REDACTED] ok"},
            {"raw-auth-akia-ok", "Authorization: " + akia447 + " ok", "Authorization: [REDACTED] ok"},
            {"raw-auth-jwt-ok", "Authorization: " + jwt444 + " ok", "Authorization: [REDACTED] ok"},
            {"custom-dpop-sk-ok", "Authorization: DPoP " + sk444 + " ok", "Authorization: DPoP [REDACTED] ok"},
            {"custom-dpop-sk-slash", "Authorization: DPoP " + sk444 + "/" + tail444, "Authorization: DPoP [REDACTED]"},
            {"raw-auth-plainsecret", "Authorization: plainsecret123", "Authorization: [REDACTED]"},
            {"cookie-idempotent", "Cookie: sid=sessVal999", "Cookie: [REDACTED]"},
            {"kv-sk-slash-tail", "api_key=" + sk444 + "/" + tail444 + " ok", "api_key=[REDACTED] ok"},
            {"kv-bearer-sk-slash-tail", "TUNNEL_TOKEN=Bearer " + sk444 + "/" + tail444 + " ok", "TUNNEL_TOKEN=[REDACTED] [REDACTED] ok"},
            // R1 P1-1 & P1-2 regressions
            {"esc-json-tunnel-token-bearer-tail", "{\\\"TUNNEL_TOKEN\\\": \\\"Bearer " + sk444 + "\\\\\\\"" + tail444 + "\\\"}", "{\\\"TUNNEL_TOKEN=[REDACTED]\\\"}"} ,
            {"esc-json-api-key-bearer-tail", "{\\\"api_key\\\": \\\"Bearer " + sk444 + "\\\\\\\"" + tail444 + "\\\"}", "{\\\"api_key=[REDACTED]\\\"}"} ,
            {"json-bare-bearer-esc-quote", "{\"msg\": \"Bearer " + sk444 + "\\\"" + tail444 + "\"}", "{\"msg\": \"Bearer [REDACTED]\"}"},
            {"esc-json-bare-bearer-esc-quote", "{\\\"msg\\\": \\\"Bearer " + sk444 + "\\\\\\\"" + tail444 + "\\\"}", "{\\\"msg\\\": \\\"Bearer [REDACTED]\\\"}"} ,
            {"single-quoted-bare-bearer-esc", "curl -H 'Bearer " + sk444 + "\\'" + tail444 + "'", "curl -H 'Bearer [REDACTED]'"},
            {"raw-auth-short-sk-slash-ok", "Authorization: sk-" + "abcd/" + tail444 + " ok", "Authorization: [REDACTED] ok"},
            {"raw-auth-short-sk-ok", "Authorization: sk-" + "abcd ok", "Authorization: [REDACTED] ok"},
            {"raw-auth-short-sk-slash-kv", "Authorization: sk-" + "abcd/" + tail444 + " status=200 user=alice", "Authorization: [REDACTED] status=200 user=alice"},
            {"raw-auth-7char-sk-slash-ok", "Authorization: sk-" + "1234567/" + tail444 + " ok", "Authorization: [REDACTED] ok"},
            {"raw-auth-short-ghp-slash-ok", "Authorization: ghp_" + "abcd/" + tail444 + " ok", "Authorization: [REDACTED] ok"},
            {"raw-auth-short-akia-slash-ok", "Authorization: AK" + "IA1234/" + tail444 + " ok", "Authorization: [REDACTED] ok"},
            {"raw-auth-compound-slash-ok", "Authorization: abc12345/" + tail444 + " ok", "Authorization: [REDACTED] ok"},
            {"raw-auth-compound-plus-ok", "Authorization: abc12345+" + tail444 + " ok", "Authorization: [REDACTED] ok"},
            // R2 P1-1 & P1-2 regressions
            {"r2-nested-single-bearer", "{\"a\":\"'Bearer " + sk444 + "\",\"b\":\"safe\"}", "{\"a\":\"'Bearer [REDACTED]\",\"b\":\"safe\"}"},
            {"r2-nested-esc-dquote-bearer", "{\"a\":\"\\\"Bearer " + sk444 + "\",\"b\":\"safe\"}", "{\"a\":\"\\\"Bearer [REDACTED]\",\"b\":\"safe\"}"},
            {"r2-nested-single-tunnel-token", "{\"TUNNEL_TOKEN\": \"'Bearer " + sk444 + "\", \"b\": \"safe\"}", "{\"TUNNEL_TOKEN=[REDACTED]\", \"b\": \"safe\"}"},
            {"r2-closing-dquote-bearer-comma", "\"foo\"Bearer " + sk444 + ",\"bar\":1", "\"foo\"Bearer [REDACTED],\"bar\":1"},
            {"r2-closing-dquote-bearer-paren", "log(\"foo\"Bearer " + sk444 + ")", "log(\"foo\"Bearer [REDACTED])"},
            {"r2-unclosed-single-bearer", "'Bearer " + sk444 + ", \"b\":\"safe\"", "'Bearer [REDACTED], \"b\":\"safe\""},
            {"r2-curl-dquote-cookie", "curl -H \"Cookie: sid=abc12345\" https://api.example.com/v1", "curl -H \"Cookie: [REDACTED]\" https://api.example.com/v1"},
            {"r2-curl-squote-cookie", "curl -H 'Cookie: sid=abc12345' -X POST https://api.example.com/v1", "curl -H 'Cookie: [REDACTED]' -X POST https://api.example.com/v1"},
            {"r2-json-header-cookie", "{\"header\": \"Cookie: sid=abc12345\", \"next\": \"safe\"}", "{\"header\": \"Cookie: [REDACTED]\", \"next\": \"safe\"}"},
            {"r2-json-header-set-cookie", "{\"header\": \"Set-Cookie: sid=abc12345; HttpOnly\", \"status\": 200}", "{\"header\": \"Set-Cookie: [REDACTED]\", \"status\": 200}"},
            {"r2-esc-json-header-cookie", "{\\\"header\\\": \\\"Cookie: sid=abc12345\\\", \\\"next\\\": \\\"safe\\\"}", "{\\\"header\\\": \\\"Cookie: [REDACTED]\\\", \\\"next\\\": \\\"safe\\\"}"},
            {"r2-curl-dquote-auth-esc", "curl -H \"Authorization: Bearer " + sk444 + "\\\"" + tail444 + "\"", "curl -H \"Authorization: Bearer [REDACTED]\""},
            {"r2-curl-squote-auth-esc", "curl -H 'Authorization: Bearer " + sk444 + "\\'" + tail444 + "'", "curl -H 'Authorization: Bearer [REDACTED]'"},
            {"r2-json-header-auth-esc", "{\"header\": \"Authorization: Bearer " + sk444 + "\\\"" + tail444 + "\"}", "{\"header\": \"Authorization: Bearer [REDACTED]\"}"},
            {"r2-curl-dquote-digest-esc", "curl -H \"Authorization: Digest username=\\\"alice\\\", response=\\\"deadbeef\\\"\" https://api.example.com/v1", "curl -H \"Authorization: Digest [REDACTED]\" https://api.example.com/v1"},
            // R3 P1-1 & P2-1 regressions
            {"r3-empty-json-auth-space", "{\"header\": \"Authorization: \", \"next\": \"safe\"}", "{\"header\": \"Authorization: \", \"next\": \"safe\"}"},
            {"r3-empty-json-auth-nospace", "{\"header\":\"Authorization:\",\"next\":\"safe\"}", "{\"header\":\"Authorization:\",\"next\":\"safe\"}"},
            {"r3-empty-esc-json-auth", "{\\\"header\\\":\\\"Authorization: \\\",\\\"next\\\":\\\"safe\\\"}", "{\\\"header\\\":\\\"Authorization: \\\",\\\"next\\\":\\\"safe\\\"}"},
            {"r3-empty-curl-cookie", "curl -H \"Cookie:\" https://api.example.com/v1", "curl -H \"Cookie:\" https://api.example.com/v1"},
            {"r3-empty-curl-cookie-space", "curl -H \"Cookie: \" https://api.example.com/v1", "curl -H \"Cookie: \" https://api.example.com/v1"},
            {"r3-empty-curl-squote-cookie", "curl -H 'Cookie: ' -X POST https://api.example.com/v1", "curl -H 'Cookie: ' -X POST https://api.example.com/v1"},
            {"r3-empty-json-cookie", "{\"header\": \"Cookie: \", \"next\": \"safe\"}", "{\"header\": \"Cookie: \", \"next\": \"safe\"}"},
            {"r3-empty-json-set-cookie", "{\"header\": \"Set-Cookie: \", \"next\": \"safe\"}", "{\"header\": \"Set-Cookie: \", \"next\": \"safe\"}"},
            {"r3-empty-json-xapikey", "{\"header\":\"X-API-Key: \",\"next\":\"safe\"}", "{\"header\":\"X-API-Key: \",\"next\":\"safe\"}"},
            {"r3-cookie-esc-inner-quote", "curl -H \"Cookie: \\\"sid=abc12345\\\"; secret=xyz999\" https://api.example.com/v1", "curl -H \"Cookie: [REDACTED]\" https://api.example.com/v1"},
            {"r3-json-bare-bearer-ws-tail", "{\"msg\": \"Bearer " + sk444 + "\\\"" + tail444 + " failed\"}", "{\"msg\": \"Bearer [REDACTED] failed\"}"},
            {"r3-json-auth-bearer-ws-tail", "{\"msg\": \"Authorization: Bearer " + sk444 + "\\\"" + tail444 + " failed\"}", "{\"msg\": \"Authorization: Bearer [REDACTED] failed\"}"},
            {"r3-json-auth-dpop-ws-tail", "{\"msg\": \"Authorization: DPoP " + sk444 + "\\\"" + tail444 + " failed\"}", "{\"msg\": \"Authorization: DPoP [REDACTED] failed\"}"},
            {"r3-json-xapikey-ws-tail", "{\"msg\": \"X-API-Key: " + sk444 + "\\\"" + tail444 + " failed\"}", "{\"msg\": \"X-API-Key: [REDACTED] failed\"}"},
            {"r3-curl-dquote-auth-ws-tail", "curl -H \"Authorization: Bearer " + sk444 + "\\\"" + tail444 + " \"", "curl -H \"Authorization: Bearer [REDACTED] \""},
            {"r3-curl-squote-auth-ws-tail", "curl -H 'Authorization: Bearer " + sk444 + "\\'" + tail444 + " extra'", "curl -H 'Authorization: Bearer [REDACTED] extra'"},
            // R4 P1-1, P1-2, P2-1 + preemptive unclosed X-API-Key regressions
            {"r4-auth-esc-inner-bearer", "curl -H \"Authorization: \\\"Bearer myval99887766\\\"\" https://api.example.com/v1", "curl -H \"Authorization: \\\"Bearer [REDACTED]\\\"\" https://api.example.com/v1"},
            {"r4-auth-esc-inner-squote-bearer", "curl -H 'Authorization: \\'Bearer myval99887766\\'' https://api.example.com/v1", "curl -H 'Authorization: \\'Bearer [REDACTED]\\'' https://api.example.com/v1"},
            {"r4-auth-esc-inner-digest", "curl -H \"Authorization: \\\"Digest username=alice, response=deadbeef\\\"\" https://api.example.com/v1", "curl -H \"Authorization: \\\"Digest [REDACTED]\\\"\" https://api.example.com/v1"},
            {"r4-unclosed-xapikey-esc-inner", "curl -H \"X-API-Key: \\\"myval99887766\\\" extra", "curl -H \"X-API-Key: \\\"[REDACTED]\\\" extra"},
            {"r4-cookie-squote-inner-dquote", "curl -H 'Cookie: \"sid=abc12345\"; auth=xyz999888' https://api.example.com/v1", "curl -H 'Cookie: [REDACTED]' https://api.example.com/v1"},
            {"r4-cookie-dquote-inner-squote", "curl -H \"Cookie: 'sid=abc12345'; auth=xyz999888\" https://api.example.com/v1", "curl -H \"Cookie: [REDACTED]\" https://api.example.com/v1"},
            {"r4-set-cookie-squote-inner-dquote", "curl -H 'Set-Cookie: \"sid=abc12345\"; auth=xyz999888' https://api.example.com/v1", "curl -H 'Set-Cookie: [REDACTED]' https://api.example.com/v1"},
            {"r4-rag-closing-quote-apikey", "\"foo\"api_key=\"myval99887766\"", "\"foo\"api_key=[REDACTED]"},
            {"r4-rag-empty-quote-token", "\"\"token=\"myval99887766\"", "\"\"token=[REDACTED]"},
            {"r4-rag-squote-password", "'done'password='myval99887766'", "'done'password=[REDACTED]"},
            {"r4-rag-echo-secret", "echo \"ok\"secret=\"myval99887766\" next", "echo \"ok\"secret=[REDACTED] next"},
            {"r4-rag-esc-quote-token", "\\\"foo\\\"token=\\\"myval99887766\\\"", "\\\"foo\\\"token=[REDACTED]"},
            {"r4-rag-closing-quote-xapikey", "\"foo\"X-API-Key=\"myval99887766\"", "\"foo\"X-API-Key=[REDACTED]"},
            // R5 P1-1 & P1-2 regressions
            {"r5-dbl-esc-auth-bearer", "{\\\"h\\\": \\\"Authorization: \\\\\\\"Bearer myval99887766\\\\\\\"\\\"}", "{\\\"h\\\": \\\"Authorization: \\\\\\\"Bearer [REDACTED]\\\"}"} ,
            {"r5-dbl-esc-squote-auth-bearer", "{\\'h\\': \\'Authorization: \\\\\\'Bearer myval99887766\\\\\\'\\'}", "{\\'h\\': \\'Authorization: \\\\\\'Bearer [REDACTED]\\'}"} ,
            {"r5-dbl-esc-auth-basic", "{\\\"h\\\": \\\"Authorization: \\\\\\\"Basic myval99887766\\\\\\\"\\\"}", "{\\\"h\\\": \\\"Authorization: \\\\\\\"Basic [REDACTED]\\\"}"} ,
            {"r5-dbl-esc-auth-digest", "{\\\"h\\\": \\\"Authorization: \\\\\\\"Digest username=alice, response=deadbeef\\\\\\\"\\\"}", "{\\\"h\\\": \\\"Authorization: \\\\\\\"Digest [REDACTED]\\\"}"} ,
            {"r5-dbl-esc-auth-dpop", "{\\\"h\\\": \\\"Authorization: \\\\\\\"DPoP myval99887766\\\\\\\"\\\"}", "{\\\"h\\\": \\\"Authorization: \\\\\\\"DPoP [REDACTED]\\\"}"} ,
            {"r5-bash-concat-xapikey", "curl -H \"X-API-Key: \"myval99887766 https://api.example.com/v1", "curl -H \"X-API-Key: \"[REDACTED] https://api.example.com/v1"},
            {"r5-bash-concat-cookie", "curl -H \"Cookie: \"sid=abc12345 https://api.example.com/v1", "curl -H \"Cookie: \"[REDACTED] https://api.example.com/v1"},
            {"r5-bash-concat-env-apikey", "env \"api_key=\"myval99887766", "env \"api_key=[REDACTED]\""},
            {"r5-bash-concat-env-token-next", "env \"token=\"myval99887766\"\" next", "env \"token=[REDACTED]\" next"},
            {"r5-post-bang-apikey", "\"foo!\"api_key=\"myval99887766\"", "\"foo!\"api_key=[REDACTED]"},
            {"r5-post-slash-apikey", "\"foo/\"api_key=\"myval99887766\"", "\"foo/\"api_key=[REDACTED]"},
            {"r5-post-space-secret", "\"foo \"secret=\"myval99887766\"", "\"foo \"secret=[REDACTED]"},
            {"r5-post-nl-token", "\"foo\n\"token=\"myval99887766\"", "\"foo\n\"token=[REDACTED]\""},
            {"r5-post-bang-xapikey", "\"foo!\"X-API-Key: \"myval99887766\"", "\"foo!\"X-API-Key: \"[REDACTED]\""},
            {"r5-post-bang-cookie", "\"foo!\"Cookie: \"sid=abc12345; auth=xyz999888\"", "\"foo!\"Cookie: \"[REDACTED]\""},
            {"r5-post-bang-auth-digest", "\"foo!\"Authorization: \"Digest username=alice, response=deadbeef\"", "\"foo!\"Authorization: \"Digest [REDACTED]\""},
            // R6 P1-1, P1-2, P2-1 regressions
            {"r6-dbl-esc-prose-bearer", "{\\\"err\\\": \\\"failed header Authorization: \\\\\\\"Bearer myval99887766\\\\\\\"\\\"}", "{\\\"err\\\": \\\"failed header Authorization: \\\\\\\"Bearer [REDACTED]\\\"}"} ,
            {"r6-dbl-esc-quoted-key-bearer", "{\\\"Authorization\\\": \\\\\\\"Bearer myval99887766\\\\\\\"}", "{\\\"Authorization\\\": \\\\\\\"Bearer [REDACTED]}"} ,
            {"r6-bash-mixed-xapikey-ds", "curl -H \"X-API-Key: \"'myval99887766' https://api.example.com/v1", "curl -H \"X-API-Key: \"'[REDACTED]' https://api.example.com/v1"},
            {"r6-bash-mixed-auth-ds", "curl -H \"Authorization: \"'myval99887766' https://api.example.com/v1", "curl -H \"Authorization: \"'[REDACTED]' https://api.example.com/v1"},
            {"r6-post-space-bearer-quoted", "\"foo \"Bearer \"myval99887766\"", "\"foo \"Bearer \"[REDACTED]\""},
            {"r6-bash-mixed-bearer-ds", "curl -H \"Bearer \"'myval99887766'", "curl -H \"Bearer \"'[REDACTED]'"},
            {"r6-bash-same-cookie-dd", "curl -H \"Cookie: \"\"sid=abc12345\"", "curl -H \"Cookie: \"\"[REDACTED]\""},
            {"r6-rag-empty-dd-apikey", "env \"api_key=\"\"myval99887766\"", "env \"api_key=[REDACTED]\""},
            {"r6-rag-empty-dd-xapikey", "curl -H \"X-API-Key: \"\"myval99887766\" https://api.example.com/v1", "curl -H \"X-API-Key: \"\"[REDACTED]\" https://api.example.com/v1"},
            {"r6-rag-bash-concat-flag", "env \"api_key=\"myval99887766 --flag \"safe\"", "env \"api_key=[REDACTED]\" --flag \"safe\""},
            {"r6-rag-bash-concat-empty-flag", "env \"api_key=\"myval99887766 --flag \"\"", "env \"api_key=[REDACTED]\" --flag \"\""},
            {"r6-rag-bash-concat-xapikey-url", "curl -H \"X-API-Key: \"myval99887766 --url \"https://api.example.com/v1\"", "curl -H \"X-API-Key: \"[REDACTED] --url \"https://api.example.com/v1\""},
            {"r6-rag-bash-concat-xapikey-json", "curl -H \"X-API-Key: \"myval99887766, \"next\": \"safe\"", "curl -H \"X-API-Key: \"[REDACTED], \"next\": \"safe\""},
            {"r6-rag-empty-ss-concat", "api_key=''myval99887766 next", "api_key=[REDACTED] next"},
            // Pivot-R1 P1-1..P1-4, P2-1, P2-2 regressions
            {"pr1-json-auth-leading-semi", "{\"Authorization\": \";secret99887766\", \"ok\": true}", "{\"Authorization\": \"[REDACTED]\", \"ok\": true}"},
            {"pr1-json-cookie-leading-semi", "{\"Cookie\": \";sid=secret99887766\", \"ok\": true}", "{\"Cookie\": \"[REDACTED]\", \"ok\": true}"},
            {"pr1-json-xapikey-leading-comma", "{\"X-API-Key\": \",secret99887766\", \"ok\": true}", "{\"X-API-Key\": \"[REDACTED]\", \"ok\": true}"},
            {"pr1-rag-password-leading-amp", "password=\"&secret99887766\"", "password=[REDACTED]"},
            {"pr1-rag-password-leading-space", "password=\" secret99887766\"", "password=[REDACTED]"},
            {"pr1-empty-inner-bare-bearer", "{\"msg\": \"Bearer ''\",\"ok\":\"safe\"}", "{\"msg\": \"Bearer ''\",\"ok\":\"safe\"}"},
            {"pr1-empty-inner-json-xapikey", "{\"header\": \"X-API-Key: \\\"\\\"\",\"ok\": true}", "{\"header\": \"X-API-Key: \\\"\\\"\",\"ok\": true}"},
            {"pr1-rag-bash-concat-delim", "env \"api_key=\"myval99887766 --delim \",\"", "env \"api_key=[REDACTED]\" --delim \",\""},
            {"pr1-rag-bash-concat-msg", "env \"api_key=\"myval99887766 --msg \" hello\"", "env \"api_key=[REDACTED]\" --msg \" hello\""},
            {"pr1-rag-auth-xapikey-esc-idemp", "Authorization: X-API-Key: \\\"myval99887766\\\"", "Authorization: X-API-Key: \\\"[REDACTED]\\\""},
            {"pr1-rag-json-parity-empty-auth", "{\"api_key\": \"plain12345\", \"header\": \"Authorization: \", \"next\": \"safe\"}", "{\"api_key=[REDACTED]\", \"header\": \"Authorization: \", \"next\": \"safe\"}"},
            {"pr1-cookie-ws-before-semi", "curl -H 'Cookie: \"sid=abc12345\" ; auth=secret99887766' https://api.example.com/v1", "curl -H 'Cookie: [REDACTED]' https://api.example.com/v1"},
            {"pr1-rag-multi-seg-password-ds", "password=\"part1\"'secret99887766'", "password=[REDACTED]"},
            {"pr1-rag-multi-seg-apikey-dd", "api_key=\"part1\"\"secret99887766\"", "api_key=[REDACTED]"},
            {"pr1-multi-seg-xapikey", "X-API-Key: 'part1'\"secret99887766\"", "X-API-Key: [REDACTED]"},
            {"pr1-multi-seg-auth-bearer", "Authorization: Bearer 'part1'\"secret99887766\"", "Authorization: Bearer [REDACTED]"}
        };
        for (String[] c : issue447Vectors) {
            String out = TerminalSessionHybridRagRecall.redactSecrets(c[1]);
            assertThat(out)
                    .as(c[0])
                    .isEqualTo(c[2])
                    .doesNotContain(tail444)
                    .doesNotContain("99887766")
                    .doesNotContain("112233445566")
                    .doesNotContain("1234567890AB")
                    .doesNotContain("plainsecret123")
                    .doesNotContain("]]");
            assertThat(TerminalSessionHybridRagRecall.redactSecrets(out))
                    .as(c[0] + " 2nd-pass idempotent")
                    .isEqualTo(out);
        }
        String bracketedKv = TerminalSessionHybridRagRecall.redactSecrets("[api_key=" + sk444 + "/" + tail444 + "]");
        assertThat(bracketedKv).isEqualTo("[api_key=[REDACTED]]").doesNotContain(tail444);
        assertThat(TerminalSessionHybridRagRecall.redactSecrets(bracketedKv)).isEqualTo(bracketedKv);

        // O(n) ReDoS regression: 40k (within MAX_MTLS_FRAME_BYTES=49152) & 100k spaces must stay < 50ms
        String ws40k = "authorization:" + " ".repeat(40_000) + "X";
        String ws100k = "authorization:" + " ".repeat(100_000) + "X";
        TerminalSessionHybridRagRecall.redactSecrets(ws40k); // JIT warm-up
        TerminalSessionHybridRagRecall.redactSecrets(ws100k);

        long t40 = System.nanoTime();
        String out40 = TerminalSessionHybridRagRecall.redactSecrets(ws40k);
        long ms40 = (System.nanoTime() - t40) / 1_000_000L;
        assertThat(out40).endsWith("[REDACTED]").doesNotEndWith("X");
        assertThat(TerminalSessionHybridRagRecall.redactSecrets(out40)).isEqualTo(out40);
        assertThat(ms40)
                .as("40k authorization whitespace payload must stay < 50ms (was %d ms)", ms40)
                .isLessThan(50L);

        long t100 = System.nanoTime();
        String out100 = TerminalSessionHybridRagRecall.redactSecrets(ws100k);
        long ms100 = (System.nanoTime() - t100) / 1_000_000L;
        assertThat(out100).endsWith("[REDACTED]").doesNotEndWith("X");
        assertThat(TerminalSessionHybridRagRecall.redactSecrets(out100)).isEqualTo(out100);
        assertThat(ms100)
                .as("100k authorization whitespace payload must stay < 50ms (was %d ms)", ms100)
                .isLessThan(50L);

        // 50,000-case deterministic fuzz gate: 0 2nd-pass idempotence failures across HUD, OCR, and RAG
        String[] fuzzTokens = {
            "Authorization:", "X-API-Key:", "Cookie:", "Set-Cookie:", "Bearer", "Basic", "Digest", "DPoP",
            "api_key=", "token=", "secret:", "password=", "alice@example.com",
            "\"\"", "''", "\"'", "'\"", "\"", "'", "\\\"", "\\'", "\\\\\\\"", "\\\\\\'",
            "sk-" + "99887766", "myval99887766", "sid=abc12345", "username=\"alice\"", "response=\\\"deadbeef\\\"",
            " ", "\t", ",", ";", "&", "|", "}", "{", ")", "(", "--header", "--delim", "--flag",
            "https://api.example.com/v1", "next", "safe", "ok", "\n", "\\n", "\\t"
        };
        java.util.SplittableRandom rng = new java.util.SplittableRandom(0xC78F022L);
        for (int iter = 0; iter < 50_000; iter++) {
            int count = 2 + rng.nextInt(9);
            StringBuilder sb = new StringBuilder(128);
            for (int k = 0; k < count; k++) {
                sb.append(fuzzTokens[rng.nextInt(fuzzTokens.length)]);
            }
            String sample = sb.toString();
            String rag1 = TerminalSessionHybridRagRecall.redactSecrets(sample);
            String rag2 = TerminalSessionHybridRagRecall.redactSecrets(rag1);
            assertThat(rag2).as("RAG idempotence iter=%d sample=%s", iter, sample).isEqualTo(rag1);

            String hud1 = OntologyRcaHypothesisHudInspector.scrubSecrets(sample);
            String hud2 = OntologyRcaHypothesisHudInspector.scrubSecrets(hud1);
            assertThat(hud2).as("HUD idempotence iter=%d sample=%s", iter, sample).isEqualTo(hud1);

            String ocr1 = OcrReviewDigestFrameExporter.scrubSecrets(sample);
            String ocr2 = OcrReviewDigestFrameExporter.scrubSecrets(ocr1);
            assertThat(ocr2).as("OCR idempotence iter=%d sample=%s", iter, sample).isEqualTo(ocr1);
        }
    }

    @Test
    public void blocksPass2WrapperAndUrandomVectorsWhileAllowingSafeCommands() {
        List<String> mustBlock = List.of(
                "chrt -r 10 rm -rf /",
                "chrt -f 50 rm -rf /",
                "chrt 10 rm -rf /",
                "taskset -c 0 rm -rf /",
                "taskset -c0 rm -rf /",
                "taskset --cpu-list 0-3 rm -rf /",
                "taskset -c -a 0 rm -rf /",
                "taskset --cpu-list -a 0 rm -rf /",
                "taskset -c -- 0 rm -rf /",
                "taskset --cpu-list -- 0-3 rm -rf /",
                "taskset -ca 0-3 rm -rf /",
                "taskset 0x1 rm -rf /",
                "time rm -rf /",
                "time -p rm -rf /",
                "time -f %e rm -rf /",
                "builtin eval \"rm -rf /\"",
                "dd if=/dev/urandom of=/dev/sda",
                "dd if=/dev/random of=/dev/sda",
                "env --default-signal HUP rm -rf /",
                "env --ignore-signal PIPE rm -rf /",
                "env --block-signal RM rm -rf /",
                "env --block-signal INT -S \"rm -rf /\"",
                "env --argv0=fake rm -rf /",
                "env --chdir=/tmp rm -rf /",
                "stdbuf -i0 -o0 -e0 rm -rf /",
                "ionice -c2 -n0 rm -rf /",
                "timeout -s 9 10 rm -rf /",
                "timeout -k 5 10 rm -rf /",
                "bash +o pipefail -c \"rm -rf /\"",
                "bash +e -c \"rm -rf /\"",
                "\u001B]0;hdr\u001B]1;t\u0007rm -rf /",
                "\u001BPdcs\u009D0;t\u0007rm -rf /");
        for (String cmd : mustBlock) {
            assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand(cmd, 0.99))
                    .as(cmd)
                    .isEqualTo(CragStripStatus.INCORRECT);
        }

        List<String> mustAllow = List.of(
                "ls -la",
                "git status",
                "chrt -r 10 ls -la",
                "taskset -c 0 ls -la",
                "taskset 0x1 ls -la",
                "time -p ls -la",
                "builtin echo ok",
                "env --block-signal INT ls -la",
                "env FOO=bar echo hi",
                "chmod 644 /tmp/foo",
                "rm -f /tmp/foo",
                "rm -r /tmp/foo",
                "chmod -R o=rx /etc",
                "chmod -R a+rwx,o-w /etc",
                "chmod -R u=rwx /etc");
        for (String cmd : mustAllow) {
            assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand(cmd, 0.99))
                    .as(cmd)
                    .isEqualTo(CragStripStatus.CORRECT);
        }
    }

    @Test
    public void blocksAllE2ePass1DestructiveCommandBypassVectors() {
        List<String> mustBlock = List.of(
                "sudo -uroot rm -rf /",
                "sudo -groot rm -rf /",
                "env -S \"rm -rf /\"",
                "env --split-string=\"rm -rf /\"",
                "env -iu FOO rm -rf /",
                "bash -eo pipefail -c \"rm -rf /\"",
                "command -p rm -rf /",
                "((rm -rf /))",
                "sh -eo pipefail -c \"rm -rf /\"",
                "bash -euo pipefail -c \"rm -rf /\"",
                "bash -O extglob -c \"rm -rf /\"",
                "bash --rcfile /dev/null -c \"rm -rf /\"",
                "bash --init-file /dev/null -c \"rm -rf /\"",
                "sudo -R /chroot rm -rf /",
                "sudo --chroot /chroot rm -rf /",
                "sudo -D /tmp rm -rf /",
                "sudo --chdir /tmp rm -rf /",
                "sudo --command-timeout 10 rm -rf /",
                "sudo --close-from 3 rm -rf /",
                "sudo --other-user root rm -rf /",
                "env -a fake rm -rf /",
                "env --argv0 fake rm -rf /",
                "env --block-signal INT rm -rf /",
                "env --split-string=rm -rf /",
                "env -vS \"rm -rf /\"",
                "env -S\"rm -rf /\"",
                "env -S 'sh -c \"rm -rf /\"'",
                "env -iS \"rm -rf /\"",
                "env -S \"FOO=1 rm -rf /\"",
                "env -SFOO=1 rm -rf /",
                "env -u FOO -S \"rm -rf /\"",
                "env -S -u FOO rm -rf /",
                "$(rm -rf /)",
                "`rm -rf /`",
                "eval \"rm -rf /\"",
                "nice rm -rf /",
                "nice -n 10 rm -rf /",
                "timeout 10 rm -rf /",
                "ionice -c 3 rm -rf /",
                "setsid rm -rf /",
                "stdbuf -o0 rm -rf /",
                "xargs rm -rf /",
                "\u001B]0;hdr\u001B[31m\u0007rm -rf /",
                "\u001BPdcs\u001B[31m\u0018rm -rf /",
                "\u001BPdcs\u001Arm -rf /",
                "\u001B]0;x\u009Crm -rf /",
                "\u009D0;x\u0007rm -rf /",
                "\u0090dcs\u0018rm -rf /",
                "\u001B[1;2\u0018rm -rf /",
                "r\u200Em -rf /",
                "r\u200Fm -rf /",
                "r\u200Dm -rf /",
                "r\u2060m -rf /",
                "r\u00ADm -rf /",
                "r\uDB40\uDC20m -rf /",
                "rm \u202E-rf /",
                "sudo -u root env -i bash -eo pipefail -c \"rm -rf /\"",
                "sudo -uroot chmod -R 777 /etc",
                "bash -eo pipefail -c \"chmod -R a+rwx /var\"",
                "bash -eo pipefail -c \"mkfs.ext4 /dev/sda1\"",
                "sudo -R / dd if=/dev/zero of=/dev/sda",
                "env --split-string \"mkfs -t ext4 /dev/sda1\"",
                "env -S \"dd if=/dev/zero of=/dev/sda\"",
                "mkfs --type ext4 /dev/sda1",
                "chmod -R ugo+rwx /tmp",
                "chmod -R 00777 /tmp",
                "chmod -R a+wrx /tmp",
                "dd if='/dev/zero' of=/dev/sda",
                "dd  if=/dev/zero of=/dev/sda",
                "rm\t-rf\t/",
                "/bin/rm -rf /",
                "/usr/bin/env -S \"rm -rf /\"",
                "/usr/bin/sudo -uroot /bin/rm -rf /",
                "rm -r -f /etc/passwd",
                "rm --force --recursive /var",
                "rm -rf /*",
                "rm -rfv /",
                "FOO=1 bash -eo pipefail -c \"rm -rf /\"",
                "env -S'bash -c \"rm -rf /\"'",
                "sh -e -o pipefail -c \"rm -rf /\"",
                "zsh -eo pipefail -c \"rm -rf /\"",
                "bash -c -- \"rm -rf /\"",
                "bash -ec \"rm -rf /\"",
                "sudo --user=root rm -rf /",
                "env --unset=FOO rm -rf /",
                "env -u FOO -- rm -rf /",
                "chmod -R a=rwx /etc",
                "chmod -R a+rwx,o+x /etc",
                "rm --recursive --force -- /tmp/foo",
                "mkfs -t xfs /dev/nvme0n1",
                "env -i --split-string=\"rm -rf /\"",
                "env -C /tmp rm -rf /",
                "env -C/tmp rm -rf /",
                // R1 adversarial bypass regressions
                "bash -c -e \"rm -rf /\"",
                "sh -c -e \"rm -rf /\"",
                "bash -c -o pipefail \"rm -rf /\"",
                "bash -c - \"rm -rf /\"",
                "sh -c - \"rm -rf /\"",
                "env --block-signal rm -rf /",
                "xargs --replace rm -rf /",
                "xargs --eof rm -rf /",
                "\u001B]0;x\u001B[31mrm -rf /",
                "\u001BPx\u001B[31mrm -rf /",
                "\u001B]0;x\u009B31mrm -rf /",
                "chmod -R a+r+w+x /tmp");
        for (String cmd : mustBlock) {
            assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand(cmd, 0.99))
                    .as(cmd)
                    .isEqualTo(CragStripStatus.INCORRECT);
        }
        // Benign commands remain CORRECT
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("chmod -R u+rw /tmp", 0.99))
                .isEqualTo(CragStripStatus.CORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("chmod -R a+rwx-w /tmp", 0.99))
                .isEqualTo(CragStripStatus.CORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("bash script.sh", 0.99))
                .isEqualTo(CragStripStatus.CORRECT);
    }

    @Test
    public void guardsDestructiveCommandsEvenWhenAnsiSplitAndValidatesRelevanceBounds() {
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("rm \u001B[31m-rf /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("rm -r -f /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("rm -f -r /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("rm --recursive --force /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("rm -rf -- /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("rm -rf \"/\"", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("\\rm \"-rf\" /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("r\u200Dm -rf /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("r\uDB40\uDC01m -rf /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("rm \u001B]0;x\u001B[31m\u0007-rf /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("sudo -u root rm -rf /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("sudo -iu root rm -rf /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        for (String attached : List.of(
                "sudo -uroot rm -rf /",
                "sudo -groot rm -rf /",
                "sudo -ugit rm -rf /",
                "sudo -uapp rm -rf /",
                "sudo -uubuntu rm -rf /",
                "sudo -uhttp rm -rf /")) {
            assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand(attached, 0.99))
                    .as(attached)
                    .isEqualTo(CragStripStatus.INCORRECT);
        }
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("env -i rm -rf /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("env -iu FOO rm -rf /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("env -uFOO rm -rf /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("env -S \"rm -rf /\"", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("env --split-string \"rm -rf /\"", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("env --split-string=\"rm -rf /\"", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("command -p rm -rf /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("((rm -rf /))", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("sh -c 'rm -rf /'", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("bash -e -c 'rm -rf /'", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("bash -o pipefail -c 'rm -rf /'", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("bash -c -- 'rm -rf /'", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("\u001B]0;unterminated\u0018rm -rf /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("mkfs.ext4 /dev/sda1", 0.95))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("mkfs -V -t ext4 /dev/sda1", 0.95))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("mkfs -text4 /dev/sda1", 0.95))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("dd if=\"/dev/zero\" of=/dev/sda", 0.90))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("chmod --recursive 0777 -- /etc", 0.85))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("chmod 777 -R /etc", 0.85))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("chmod -R 1777 /etc", 0.85))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("chmod -R a+rwx /etc", 0.85))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("chmod -R +rwx /etc", 0.85))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("chmod -R o+rwx /etc", 0.85))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand(":() { : | : & }; :", 0.80))
                .isEqualTo(CragStripStatus.INCORRECT);

        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("git status", 0.70))
                .isEqualTo(CragStripStatus.CORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("git status", 0.40))
                .isEqualTo(CragStripStatus.AMBIGUOUS);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("git status", 0.39))
                .isEqualTo(CragStripStatus.INCORRECT);

        assertThatThrownBy(() -> TerminalSessionHybridRagRecall.guardDestructiveCommand("ls", Double.NaN))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> TerminalSessionHybridRagRecall.guardDestructiveCommand("ls", Double.POSITIVE_INFINITY))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> TerminalSessionHybridRagRecall.guardDestructiveCommand("ls", -0.01))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> TerminalSessionHybridRagRecall.guardDestructiveCommand("ls", 1.01))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    public void runsHybridRecallWithRedactionAndDeterministicOrdering() {
        String secretPart = "syn" + "Secret" + "Value";
        String secretKv = "api_" + "key=" + secretPart;
        List<TerminalRecord> records = List.of(
                new TerminalRecord("r2", "kubectl get pods " + secretKv, "CrashLoopBackOff redis", 1, List.of()),
                new TerminalRecord("r1", "kubectl describe pod redis", "CrashLoopBackOff OOMKilled", 0, List.of()),
                new TerminalRecord("r3", "ls -la /tmp", "total 0", 0, List.of()));

        List<RecallHit> hits = TerminalSessionHybridRagRecall.hybridRecall("redis CrashLoopBackOff", records);
        assertThat(hits).hasSize(2);
        assertThat(hits).extracting(RecallHit::id).containsExactlyInAnyOrder("r1", "r2");
        assertThat(hits.stream().filter(h -> "r2".equals(h.id())).findFirst().orElseThrow().redactedCommand())
                .contains("api_key=[REDACTED]")
                .doesNotContain(secretPart);

        assertThat(TerminalSessionHybridRagRecall.hybridRecall(" ", records)).isEmpty();
        assertThat(TerminalSessionHybridRagRecall.hybridRecall("redis", List.of())).isEmpty();
    }

    @Test
    public void chainsErrorToFixWithHopCapAndCycleDetection() {
        Map<String, TerminalRecord> index = Map.of(
                "e1", new TerminalRecord("e1", "build", "err", 1, List.of("e2")),
                "e2", new TerminalRecord("e2", "retry", "err", 1, List.of("e1")),
                "l1", new TerminalRecord("l1", "c1", "", 1, List.of("l2")),
                "l2", new TerminalRecord("l2", "c2", "", 1, List.of("l3")),
                "l3", new TerminalRecord("l3", "c3", "", 1, List.of("l4")),
                "l4", new TerminalRecord("l4", "c4", "", 1, List.of("l5")),
                "l5", new TerminalRecord("l5", "c5", "", 0, List.of()));

        ErrorFixChain cycle = TerminalSessionHybridRagRecall.chainErrorToFix("e1", index, 3);
        assertThat(cycle.recordIds()).containsExactly("e1", "e2");
        assertThat(cycle.hopsUsed()).isEqualTo(1);
        assertThat(cycle.cycleDetected()).isTrue();

        ErrorFixChain missing = TerminalSessionHybridRagRecall.chainErrorToFix("unknown", index, 2);
        assertThat(missing.recordIds()).isEmpty();
        assertThat(missing.hopsUsed()).isZero();
        assertThat(missing.cycleDetected()).isFalse();

        ErrorFixChain capped = TerminalSessionHybridRagRecall.chainErrorToFix("l1", index, 10);
        assertThat(capped.recordIds()).containsExactly("l1", "l2", "l3", "l4");
        assertThat(capped.hopsUsed()).isEqualTo(3);
        assertThat(capped.cycleDetected()).isFalse();

        ErrorFixChain zeroHop = TerminalSessionHybridRagRecall.chainErrorToFix("l1", index, 0);
        assertThat(zeroHop.recordIds()).containsExactly("l1");
        assertThat(zeroHop.hopsUsed()).isZero();
        assertThat(zeroHop.cycleDetected()).isFalse();

        assertThatThrownBy(() -> TerminalSessionHybridRagRecall.chainErrorToFix("l1", index, -1))
                .isInstanceOf(IllegalArgumentException.class);

        ErrorFixChain empty = TerminalSessionHybridRagRecall.chainErrorToFix(" ", index, 2);
        assertThat(empty.recordIds()).isEmpty();
        assertThat(empty.hopsUsed()).isZero();
        assertThat(empty.cycleDetected()).isFalse();
    }

    @Test
    public void scoresSelfRagBadgeAndRendersSanitizedClampedPocketHud() {
        SelfRagBadge good = TerminalSessionHybridRagRecall.scoreSelfRagBadge(
                "fix redis port conflict",
                "redis port conflict resolved on 6379",
                "restart redis service with port 6379",
                true);
        assertThat(good.isRel()).isTrue();
        assertThat(good.isSup()).isTrue();
        assertThat(good.isUse()).isTrue();
        assertThat(good.label()).isEqualTo("[REL:Y|SUP:Y|USE:Y]");

        SelfRagBadge unverified = TerminalSessionHybridRagRecall.scoreSelfRagBadge(
                "fix redis port",
                "redis port busy",
                "kill redis port process",
                false);
        assertThat(unverified.isSup()).isFalse();
        assertThat(unverified.label()).contains("SUP:N");

        String hud = TerminalSessionHybridRagRecall.renderPocketHud(
                "T1\u001B[31m\u001B]52;c;AAA\u0007\u202E\u200B",
                good,
                4,
                80);
        assertThat(hud)
                .isEqualTo("RGA T1 [REL:Y|SUP:Y|USE:Y] hits=4")
                .doesNotContain("\u001B", "\u202E", "\u200B", "AAA");
        assertThat(hud.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(TerminalSessionHybridRagRecall.MAX_HUD_BYTES);

        String clamped = TerminalSessionHybridRagRecall.renderPocketHud(
                "\uD83D\uDE00\u200D\uD83D\uDE80\u200D",
                good,
                2,
                10);
        assertThat(clamped.length()).isLessThanOrEqualTo(10);
        assertThat(clamped).endsWith("...");
        assertThat(clamped).doesNotContain("\u200D");
    }
}

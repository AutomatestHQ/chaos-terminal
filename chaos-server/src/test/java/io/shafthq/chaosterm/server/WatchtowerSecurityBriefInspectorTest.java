package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/** TestNG verification suite for {@link WatchtowerSecurityBriefInspector} ([CVE-CT-E1]). */
public final class WatchtowerSecurityBriefInspectorTest {

    @Test
    public void enforcesReadOnlyOpAllowlistAndNeverTriggersExecution() {
        var frame = WatchtowerSecurityBriefInspector.buildInspectionFrame(
                "sec.watch_brief", "NEW_KEV", "CVE-2026-0001 summary", true);
        Assertions.assertThat(frame.op()).isEqualTo("sec.watch_brief");
        Assertions.assertThat(frame.toolExecutionTriggered()).as("%s", "must never trigger tool execution").isFalse();
        Assertions.assertThat(WatchtowerSecurityBriefInspector.isAllowedOp("sec.triage_summary")).isTrue();
        Assertions.assertThat(WatchtowerSecurityBriefInspector.isAllowedOp("sec.manifest_verify")).isTrue();
        Assertions.assertThat(WatchtowerSecurityBriefInspector.isAllowedOp(null)).isFalse();

        IllegalArgumentException badOp = Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> WatchtowerSecurityBriefInspector.buildInspectionFrame("sec.exec", "Act", "rm -rf /", true)).actual();
        Assertions.assertThat(badOp.getMessage().contains("OP_NOT_ALLOWED_READ_ONLY")).isTrue();
    }

    @Test
    public void mapsCaliberV2SeverityTokensWithoutSapphire() {
        var act = WatchtowerSecurityBriefInspector.resolveStatusBadge("Act", true);
        var newKev = WatchtowerSecurityBriefInspector.resolveStatusBadge("NEW_KEV", false);
        var attend = WatchtowerSecurityBriefInspector.resolveStatusBadge("Attend", true);
        var trackStar = WatchtowerSecurityBriefInspector.resolveStatusBadge("Track*", true);
        var resolved = WatchtowerSecurityBriefInspector.resolveStatusBadge("RESOLVED", false);

        Assertions.assertThat(act.colorHex()).isEqualTo("#C4162A");
        Assertions.assertThat(newKev.colorHex()).isEqualTo("#C4162A");
        Assertions.assertThat(attend.colorHex()).isEqualTo("#D97706");
        Assertions.assertThat(trackStar.colorHex()).isEqualTo("#64748B");
        Assertions.assertThat(resolved.colorHex()).isEqualTo("#059669");
        Assertions.assertThat(act.backgroundHex().equalsIgnoreCase("#005596")).isFalse();
        Assertions.assertThat(newKev.backgroundHex().equalsIgnoreCase("#005596")).isFalse();
    }

    @Test
    public void redactsBearerBasicJwtPemQuotedAndUnderscoreBoundedKeys() {
        String fakeAnt = "sk-" + "ant-" + "ABCDEFGHIJ1234";
        String fakeProj = "sk-" + "proj1234567890abcdef";
        String fakeGhp = "ghp_" + "1234567890abcdef1234";
        String fakePat = "github_" + "pat_1234567890abcdef";
        String fakeAkia = "AKIA" + "0123456789ABCDEF";
        String fakeAsia = "ASIA" + "0123456789ABCDEF";
        String fakeJwt = "eyJ" + "a".repeat(12) + "." + "b".repeat(12) + "." + "c".repeat(12);
        String fakePem = "-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG\n-----END PRIVATE KEY-----";
        String raw = "Authorization: Bearer \"mySuperSecretToken1234=\" "
                + "Authorization: Basic dXNlcjpwYXNz "
                + "{\"x-api-key\":\"syntheticHdrVal123\"} "
                + "API_KEY_" + fakeAnt + " " + fakeProj + " "
                + "GH_TOKEN_" + fakeGhp + "_suffix " + fakePat + "_x "
                + "AWS_" + fakeAkia + "_x " + fakeAsia + "X "
                + "JWT_" + fakeJwt + " "
                + fakePem + " "
                + "\u0130".repeat(20) + "x-api-key:  twoSpaceSec";
        var frame = WatchtowerSecurityBriefInspector.buildInspectionFrame(
                "sec.triage_summary", "EPSS_SPIKE", raw, true);

        for (String secret : new String[]{
            "mySuperSecretToken1234=", "dXNlcjpwYXNz", "syntheticHdrVal123",
            fakeAnt, fakeProj, fakeGhp, "_suffix", fakePat, fakeAkia, fakeAsia,
            fakeJwt, "MIIEvQIBADANBgkqhkiG", "twoSpaceSec"
        }) {
            Assertions.assertThat(frame.payloadUtf8().contains(secret)).as("%s", "secret leaked: " + secret).isFalse();
        }
        Assertions.assertThat(frame.payloadUtf8().contains("[REDACTED")).isTrue();
    }

    @Test
    public void truncatesUtf8SafelyWithEnvelopeReserveAndHandlesNull() {
        Assertions.assertThat(WatchtowerSecurityBriefInspector.truncateUtf8Safe(null, 64).length).isEqualTo(0);
        String emoji = "\uD83D\uDEE1"; // 4 bytes in UTF-8
        String big = emoji.repeat(13_000); // 52,000 UTF-8 bytes > 49,152 B
        var frame = WatchtowerSecurityBriefInspector.buildInspectionFrame(
                "sec.manifest_verify", "Track*", big, false);
        Assertions.assertThat(frame.truncated()).isTrue();
        Assertions.assertThat(frame.byteLength() <= WatchtowerSecurityBriefInspector.MAX_PAYLOAD_BYTES).as("%s", "must reserve envelope headroom inside 48 KiB wire cap").isTrue();
        Assertions.assertThat(frame.byteLength() + WatchtowerSecurityBriefInspector.ENVELOPE_RESERVE_BYTES
                        <= WatchtowerSecurityBriefInspector.MAX_FRAME_BYTES).isTrue();
        Assertions.assertThat(frame.byteLength() % 4).as("%s", "must not split 4-byte UTF-8 sequence").isEqualTo(0);
        Assertions.assertThat(frame.payloadUtf8().getBytes(StandardCharsets.UTF_8).length).isEqualTo(frame.byteLength());

        for (String worst : new String[]{"\"".repeat(48_640), "\u0000".repeat(48_640), "CVE\n".repeat(12_160)}) {
            var wf = WatchtowerSecurityBriefInspector.buildInspectionFrame(
                    "sec.watch_brief", "Act", worst, true);
            Assertions.assertThat(wf.truncated()).as("%s", "JSON-escaped payload > 48,640 B must truncate").isTrue();
            Assertions.assertThat(WatchtowerSecurityBriefInspector.jsonEscapedUtf8Length(wf.payloadUtf8())
                            <= WatchtowerSecurityBriefInspector.MAX_PAYLOAD_BYTES).as("%s", "JSON-escaped length must fit within MAX_PAYLOAD_BYTES").isTrue();
        }
    }
}

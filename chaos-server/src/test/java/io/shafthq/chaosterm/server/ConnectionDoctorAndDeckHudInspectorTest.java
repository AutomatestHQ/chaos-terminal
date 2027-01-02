package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.server.ConnectionDoctorAndDeckHudInspector.DeckActionDecision;
import io.shafthq.chaosterm.server.ConnectionDoctorAndDeckHudInspector.DoctorReport;
import io.shafthq.chaosterm.server.ConnectionDoctorAndDeckHudInspector.MeshProbeSnapshot;
import io.shafthq.chaosterm.server.ConnectionDoctorAndDeckHudInspector.ThemeMode;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/** TestNG verification suite for {@link ConnectionDoctorAndDeckHudInspector} ([NKL-CT-E1]). */
public final class ConnectionDoctorAndDeckHudInspectorTest {

    @Test
    public void inspectMeshHealthyDarkAndLightPalettesStayReadOnly() {
        MeshProbeSnapshot snap = new MeshProbeSnapshot(
                true, true, true, true, false, 0, true, false,
                Set.of("mesh.ping", "deck.grid", "clip.sync"));

        DoctorReport dark = ConnectionDoctorAndDeckHudInspector.inspectMesh(
                ConnectionDoctorAndDeckHudInspector.OP_CONNECTION_DOCTOR, snap, ThemeMode.DARK);
        Assertions.assertThat(dark.healthy()).isTrue();
        Assertions.assertThat(dark.toolExecutionTriggered()).isFalse();
        Assertions.assertThat(dark.themePalette().get("bg")).isEqualTo("#0F172A");
        Assertions.assertThat(dark.themePalette().get("surface")).isEqualTo("#162033");
        Assertions.assertThat(dark.themePalette().get("muted")).isEqualTo("#526378");
        Assertions.assertThat(dark.themePalette().get("accent")).isEqualTo("#C4162A");

        DoctorReport light = ConnectionDoctorAndDeckHudInspector.inspectMesh(
                ConnectionDoctorAndDeckHudInspector.OP_CAPABILITY_SUMMARY, snap, ThemeMode.LIGHT);
        Assertions.assertThat(light.healthy()).isTrue();
        Assertions.assertThat(light.toolExecutionTriggered()).isFalse();
        Assertions.assertThat(light.themePalette().get("bg")).isEqualTo("#F2F7FC");
        Assertions.assertThat(light.themePalette().get("surface")).isEqualTo("#FFFFFF");
        Assertions.assertThat(light.themePalette().get("border")).isEqualTo("#CBD5E1");
        Assertions.assertThat(light.themePalette().get("ink")).isEqualTo("#181D27");
        Assertions.assertThat(light.statusKeys().get("capability_count")).isEqualTo("3");
        Assertions.assertThat(light.statusKeys().get("protocol")).isEqualTo("mTLS-1.3-no-ansi-no-sigwinch");

        String bannedSapphire = "#0055" + "96";
        for (String v : dark.themePalette().values()) {
            Assertions.assertThat(v.toUpperCase(Locale.ROOT)).isNotEqualTo(bannedSapphire);
        }
        for (String v : light.themePalette().values()) {
            Assertions.assertThat(v.toUpperCase(Locale.ROOT)).isNotEqualTo(bannedSapphire);
        }
    }

    @Test
    public void inspectMeshFlagsUdp7718AddrInUse10048DozeAndUid2000Leak() {
        MeshProbeSnapshot degraded = new MeshProbeSnapshot(
                false, false, false, false, true, 10048, false, true, Set.of());

        DoctorReport report = ConnectionDoctorAndDeckHudInspector.inspectMesh(
                ConnectionDoctorAndDeckHudInspector.OP_LIST_TILES, degraded, ThemeMode.DARK);
        Assertions.assertThat(report.healthy()).isFalse();
        Assertions.assertThat(report.toolExecutionTriggered()).isFalse();
        Assertions.assertThat(report.findings().contains("MTLS_1_3_HANDSHAKE_UNVERIFIED")).isTrue();
        Assertions.assertThat(report.findings().contains("UDP_7718_DISCOVERY_BLOCKED")).isTrue();
        Assertions.assertThat(report.findings().contains("ADDR_IN_USE_10048_ISSUE_1715")).isTrue();
        Assertions.assertThat(report.findings().contains("ANDROID_DOZE_KEEPALIVE_AT_RISK_ISSUE_1729")).isTrue();
        Assertions.assertThat(report.findings().contains("UID_2000_HELPER_LEAK_ISSUE_1675")).isTrue();
        Assertions.assertThat(report.findings().contains("NO_ACTIVE_MESH_TRANSPORT")).isTrue();
        Assertions.assertThat(report.statusKeys().get("last_bind_error")).isEqualTo("10048");
        Assertions.assertThat(report.statusKeys().get("doze_whitelist")).isEqualTo("AT_RISK");
        Assertions.assertThat(report.statusKeys().get("uid_2000_leak")).isEqualTo("LEAKED");
    }

    @Test
    public void inspectMeshSingleTransportHealthyAndRejectsBadOpOrExecutionFlag() {
        MeshProbeSnapshot usbOnly = new MeshProbeSnapshot(
                true, false, true, false, false, 0, true, false, Set.of("mesh.ping"));
        MeshProbeSnapshot tsOnly = new MeshProbeSnapshot(
                true, true, false, false, false, 0, true, false, Set.of());
        MeshProbeSnapshot lanOnly = new MeshProbeSnapshot(
                true, false, false, true, false, 0, true, false, Set.of());
        MeshProbeSnapshot posixBindErr = new MeshProbeSnapshot(
                true, true, false, false, false, 98, true, false, Set.of());
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.inspectMesh(
                ConnectionDoctorAndDeckHudInspector.OP_CONNECTION_DOCTOR, usbOnly, ThemeMode.LIGHT).healthy()).isTrue();
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.inspectMesh(
                ConnectionDoctorAndDeckHudInspector.OP_CONNECTION_DOCTOR, tsOnly, ThemeMode.DARK).healthy()).isTrue();
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.inspectMesh(
                ConnectionDoctorAndDeckHudInspector.OP_CONNECTION_DOCTOR, lanOnly, ThemeMode.DARK).healthy()).isTrue();
        DoctorReport bindReport = ConnectionDoctorAndDeckHudInspector.inspectMesh(
                ConnectionDoctorAndDeckHudInspector.OP_CONNECTION_DOCTOR, posixBindErr, ThemeMode.DARK);
        Assertions.assertThat(bindReport.healthy()).isFalse();
        Assertions.assertThat(bindReport.findings().contains("BIND_ERROR_98")).isTrue();
        Assertions.assertThat(bindReport.statusKeys().get("last_bind_error")).isEqualTo("98");

        IllegalArgumentException badOp = Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ConnectionDoctorAndDeckHudInspector.inspectMesh("shell.exec\u001B[31m", usbOnly, ThemeMode.DARK)).actual();
        Assertions.assertThat(badOp.getMessage().contains("\u001B")).isFalse();

        IllegalStateException execRejected = Assertions.assertThatExceptionOfType(IllegalStateException.class).isThrownBy(() -> new DoctorReport(
                        ConnectionDoctorAndDeckHudInspector.OP_CONNECTION_DOCTOR,
                        true,
                        true,
                        Map.of(),
                        List.of(),
                        List.of(),
                        Map.of())).actual();
        Assertions.assertThat(execRejected.getMessage().contains("never trigger tool execution")).isTrue();
        Assertions.assertThat(Assertions.assertThatExceptionOfType(UnsupportedOperationException.class).isThrownBy(() -> bindReport.findings().add("x")).actual()).isNotNull();
        Assertions.assertThat(Assertions.assertThatExceptionOfType(UnsupportedOperationException.class).isThrownBy(() -> bindReport.statusKeys().put("k", "v")).actual()).isNotNull();
        Assertions.assertThat(Assertions.assertThatExceptionOfType(NullPointerException.class).isThrownBy(() -> new MeshProbeSnapshot(true, true, true, true, false, 0, true, false, null)).actual()
                .getMessage()).isEqualTo("activeCapabilities");
    }

    @Test
    public void validateDeckTileActionEnforcesAllowlistAndRejectsControlsAndShellMeta() {
        Set<String> allowed = Set.of("tile.status", "tile.mute", "tile.screenshot");

        DeckActionDecision ok = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "  TILE.STATUS  ", "panel-1", allowed);
        Assertions.assertThat(ok.allowed()).isTrue();
        Assertions.assertThat(ok.tileId()).isEqualTo("tile.status");
        Assertions.assertThat(ok.reason()).isEqualTo("ALLOWED");

        DeckActionDecision unknown = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "tile.reboot", null, allowed);
        Assertions.assertThat(unknown.allowed()).isFalse();
        Assertions.assertThat(unknown.reason()).isEqualTo("TILE_NOT_ALLOWLISTED");

        DeckActionDecision empty = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "   ", null, allowed);
        Assertions.assertThat(empty.allowed()).isFalse();
        Assertions.assertThat(empty.reason()).isEqualTo("TILE_ID_EMPTY");

        DeckActionDecision newlineOnly = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "\n", null, allowed);
        Assertions.assertThat(newlineOnly.allowed()).isFalse();
        Assertions.assertThat(newlineOnly.reason()).isEqualTo("SHELL_METACHAR_REJECTED");

        DeckActionDecision idShellMeta = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "tile.status;whoami", null, allowed);
        Assertions.assertThat(idShellMeta.allowed()).isFalse();
        Assertions.assertThat(idShellMeta.reason()).isEqualTo("SHELL_METACHAR_REJECTED");
        Assertions.assertThat(idShellMeta.tileId().contains(";")).isFalse();

        DeckActionDecision kelvinAlias = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "tile.o\u212A", null, Set.of("tile.ok"));
        Assertions.assertThat(kelvinAlias.allowed()).isFalse();
        Assertions.assertThat(kelvinAlias.reason()).isEqualTo("TILE_ID_INVALID_CHARS");

        DeckActionDecision longId = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                " ".repeat(130) + "tile.status", null, allowed);
        Assertions.assertThat(longId.allowed()).isFalse();
        Assertions.assertThat(longId.reason()).isEqualTo("TILE_ID_INVALID_CHARS");

        DeckActionDecision len49 = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "a".repeat(49), null, allowed);
        Assertions.assertThat(len49.allowed()).isFalse();
        Assertions.assertThat(len49.reason()).isEqualTo("TILE_ID_INVALID_CHARS");

        DeckActionDecision trailingNewline = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "tile.status\n", null, allowed);
        Assertions.assertThat(trailingNewline.allowed()).isFalse();
        Assertions.assertThat(trailingNewline.reason()).isEqualTo("SHELL_METACHAR_REJECTED");

        DeckActionDecision trailingNul = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "tile.status\0", null, allowed);
        Assertions.assertThat(trailingNul.allowed()).isFalse();
        Assertions.assertThat(trailingNul.reason()).isEqualTo("TILE_ID_INVALID_CHARS");

        DeckActionDecision trailingEsc = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "tile.status\u001B", null, allowed);
        Assertions.assertThat(trailingEsc.allowed()).isFalse();
        Assertions.assertThat(trailingEsc.reason()).isEqualTo("TILE_ID_INVALID_CHARS");

        DeckActionDecision bidiTile = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "\u202Etile.status", null, allowed);
        Assertions.assertThat(bidiTile.allowed()).isFalse();
        Assertions.assertThat(bidiTile.reason()).isEqualTo("TILE_ID_INVALID_CHARS");

        DeckActionDecision injected = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "tile.status", "x; rm -rf /", allowed);
        Assertions.assertThat(injected.allowed()).isFalse();
        Assertions.assertThat(injected.reason()).isEqualTo("ARG_SHELL_METACHAR_REJECTED");

        DeckActionDecision argSubshell = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "tile.status", "$(id)", allowed);
        Assertions.assertThat(argSubshell.allowed()).isFalse();
        Assertions.assertThat(argSubshell.reason()).isEqualTo("ARG_SHELL_METACHAR_REJECTED");

        for (String badMetaArg : new String[]{"a'b", "a\"b", "%PATH%", "a^b", "a!b", "a*b", "a?b", "~root", "#c"}) {
            DeckActionDecision bad = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                    "tile.status", badMetaArg, allowed);
            Assertions.assertThat(bad.allowed()).isFalse();
            Assertions.assertThat(bad.reason()).isEqualTo("ARG_SHELL_METACHAR_REJECTED");
        }
        for (String badArg : new String[]{"--exec=id", "../etc/passwd", "a\u00A0b", "ok\u001B[31m", "bad\uD800", "{x}"}) {
            DeckActionDecision bad = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                    "tile.status", badArg, allowed);
            Assertions.assertThat(bad.allowed()).isFalse();
            Assertions.assertThat(bad.reason()).isEqualTo("ARG_INVALID_CHARS");
        }

        DeckActionDecision argMaxOk = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "tile.status", "a".repeat(ConnectionDoctorAndDeckHudInspector.MAX_TILE_ARG_CHARS), allowed);
        Assertions.assertThat(argMaxOk.allowed()).isTrue();

        DeckActionDecision argLong = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "tile.status", "a".repeat(ConnectionDoctorAndDeckHudInspector.MAX_TILE_ARG_CHARS + 1), allowed);
        Assertions.assertThat(argLong.allowed()).isFalse();
        Assertions.assertThat(argLong.reason()).isEqualTo("ARG_TOO_LONG");
    }

    @Test
    public void redactSensitiveTextHandlesExtraIsSensitiveAnsiJwtBearerAndOtp() {
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText("password123", true)).isEqualTo("[REDACTED_SENSITIVE_CLIPBOARD]");
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText("", true)).isEqualTo("[REDACTED_SENSITIVE_CLIPBOARD]");

        String fakeJwt = "eyJ" + "a".repeat(12) + "." + "b".repeat(12) + "." + "c".repeat(12);
        String fakeBearer = "abcDEF123_tok.xy";
        String fakeKey = "sk-" + "proj-" + "1234567890abcdef";
        String fakePem = "-----BEGIN " + "PRIVATE KEY-----\nMIIEfake\n-----END PRIVATE KEY-----";
        String raw = "\u001B[31mAuthorization: Bearer " + fakeBearer + "\u001B[0m "
                + "\u001B]0;title\u0007\u001B(B\u001BPpayload\u001B\\\u009B31mjwt " + fakeJwt + " key " + fakeKey
                + " " + fakePem + " x-api-key: hdrSec123"
                + " OTP 904321 pin=4829 zw=904\u200B321 ar=\u0661\u0662\u0663\u0664\u0665\u0666"
                + " ADDR_IN_USE_10048_ISSUE_1715 UDP_7718 short=123 long=123456789";
        String redacted = ConnectionDoctorAndDeckHudInspector.redactSensitiveText(raw, false);
        Assertions.assertThat(redacted.contains("\u001B")).isFalse();
        Assertions.assertThat(redacted.contains("\u009B")).isFalse();
        Assertions.assertThat(redacted.contains("payload")).isFalse();
        Assertions.assertThat(redacted.contains("(B")).isFalse();
        Assertions.assertThat(redacted.contains(fakeBearer)).isFalse();
        Assertions.assertThat(redacted.contains(fakeJwt)).isFalse();
        Assertions.assertThat(redacted.contains(fakeKey)).isFalse();
        Assertions.assertThat(redacted.contains("MIIEfake")).isFalse();
        Assertions.assertThat(redacted.contains("hdrSec123")).isFalse();
        Assertions.assertThat(redacted.contains("904321")).isFalse();
        Assertions.assertThat(redacted.contains("4829")).isFalse();
        Assertions.assertThat(redacted.contains("904\u200B321")).isFalse();
        Assertions.assertThat(redacted.contains("\u0661\u0662\u0663\u0664\u0665\u0666")).isFalse();
        Assertions.assertThat(redacted.contains("Bearer [REDACTED_TOKEN]")).isTrue();
        Assertions.assertThat(redacted.contains("[REDACTED_JWT]")).isTrue();
        Assertions.assertThat(redacted.contains("[REDACTED_OTP]")).isTrue();
        Assertions.assertThat(redacted.contains("ADDR_IN_USE_10048_ISSUE_1715")).isTrue();
        Assertions.assertThat(redacted.contains("UDP_7718")).isTrue();
        Assertions.assertThat(redacted.contains("short=123")).isTrue();
        Assertions.assertThat(redacted.contains("long=123456789")).isTrue();

        String unterminatedOsc = "hello\u001B]0;unterm\nOTP 123456";
        String oscOut = ConnectionDoctorAndDeckHudInspector.redactSensitiveText(unterminatedOsc, false);
        Assertions.assertThat(oscOut.contains("\u001B")).isFalse();
        Assertions.assertThat(oscOut.contains("123456")).isFalse();
        Assertions.assertThat(oscOut.contains("[REDACTED_OTP]")).isTrue();

        String fsOut = ConnectionDoctorAndDeckHudInspector.redactSensitiveText("\u001Bc123456", false);
        Assertions.assertThat(fsOut).isEqualTo("[REDACTED_OTP]");
        String fpOut = ConnectionDoctorAndDeckHudInspector.redactSensitiveText("\u001B712345678", false);
        Assertions.assertThat(fpOut).isEqualTo("[REDACTED_OTP]");
        String zwTrailing = ConnectionDoctorAndDeckHudInspector.redactSensitiveText("OTP 904321\u200Bexpires", false);
        Assertions.assertThat(zwTrailing).isEqualTo("OTP [REDACTED_OTP]expires");
        String zwjOtp = ConnectionDoctorAndDeckHudInspector.redactSensitiveText("OTP 904\u200D321", false);
        Assertions.assertThat(zwjOtp).isEqualTo("OTP [REDACTED_OTP]");
        String bidiOtp = ConnectionDoctorAndDeckHudInspector.redactSensitiveText("OTP 904\u200E321", false);
        Assertions.assertThat(bidiOtp).isEqualTo("OTP [REDACTED_OTP]");

        // #441: VT500 CAN/SUB abort, ESC/C1 re-entry, DCS/APC, and Cf/Tag invisible stripping
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText(
                "\u001B]0;hdr\u0018OTP 123456", false)).isEqualTo("OTP [REDACTED_OTP]");
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText(
                "\u001BPdcs\u001AOTP 654321", false)).isEqualTo("OTP [REDACTED_OTP]");
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText(
                "\u001B]0;hdr\u001B[31mOTP 777888", false)).isEqualTo("OTP [REDACTED_OTP]");
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText(
                "A\u200EB\u200FC\uDB40\uDC20D\u200BE", false)).isEqualTo("ABCDE");

        // R1 regressions: Cf/Tag must never split secrets, and all Cf/Tag OTP boundaries must redact cleanly
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText(
                "sk-" + "123\u200Babc4567890abcdef", false)).isEqualTo("[REDACTED_TOKEN]");
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText(
                "Bearer " + "abc1\u200Bdef23456789", false)).isEqualTo("Bearer [REDACTED_TOKEN]");
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText(
                "Authorization: Bearer " + "tok1\u200Bsecret99999", false)).isEqualTo("Authorization: Bearer [REDACTED_TOKEN]");
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText(
                "eyJ" + "aaaaaaaa1\u200Baa.bbbbbbbbbbbb.cccccccccccc", false)).isEqualTo("[REDACTED_JWT]");
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText(
                "x-api-key: " + "key1\u200Bsecret999", false)).isEqualTo("x-api-key: [REDACTED_TOKEN]");
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText(
                "sk-" + "123456\u200Babc OTP 904321\u200Bexpires", false)).isEqualTo("[REDACTED_TOKEN] OTP [REDACTED_OTP]expires");
        for (String cf : new String[]{"\u200B\u200B", "\u200E", "\u200C", "\u200D", "\uFEFF", "\uDB40\uDC20"}) {
            Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText(
                    "OTP 904321" + cf + "expires", false)).as("cf=" + cf).isEqualTo("OTP [REDACTED_OTP]expires");
        }
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText(
                "OTP 904\uDB40\uDC20321", false)).isEqualTo("OTP [REDACTED_OTP]");

        // R2 regressions: real-tag tracked spans (zero C0 sentinels, zero indexOf O(n^2)/PEM desync, supplementary digits)
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText(
                "\uFEFF{\"Authorization\": \"Bearer " + "sk-" + "1234567890/secret_tail\"}", false))
                .isEqualTo("{\"Authorization\": \"Bearer [REDACTED_TOKEN]\"}")
                .doesNotContain("secret_tail");
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText(
                "Authorization: Bearer \"" + "sk-" + "1234567890\u200B/secret_part_2\"", false))
                .isEqualTo("Authorization: Bearer \"[REDACTED_TOKEN]\"")
                .doesNotContain("secret_part_2");
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText(
                "x-api-key: \"" + "sk-" + "1234567890\u200B+rest_of_key\"", false))
                .isEqualTo("x-api-key: \"[REDACTED_TOKEN]\"")
                .doesNotContain("rest_of_key");
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText(
                "Authorization: Bearer \"eyJ" + "aaaaaaaaaaa.bbbbbbbbbbb.ccccccccccc\u200B/extra_secret\"", false))
                .isEqualTo("Authorization: Bearer \"[REDACTED_TOKEN]\"")
                .doesNotContain("extra_secret");
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText(
                "Authorization: Basic \"" + "sk-" + "1234567890\u200B:topsecret\"", false))
                .isEqualTo("Authorization: Basic \"[REDACTED_TOKEN]\"")
                .doesNotContain("topsecret");

        String pemWithOtpText = "-----BEGIN " + "PRIVATE KEY-----\nOTP 904321expires\n-----END PRIVATE KEY-----";
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText(
                pemWithOtpText + "\nOTP 904321\u200Bexpires\n" + "sk-" + "1234567890", false))
                .isEqualTo("[REDACTED_TOKEN]\nOTP [REDACTED_OTP]expires\n[REDACTED_TOKEN]");
        String pemWithIdText = "-----BEGIN " + "PRIVATE KEY-----\nID 904321\u200Bversion\n-----END PRIVATE KEY-----";
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText(
                pemWithIdText + "\nID 904321version\n" + "sk-" + "1234567890", false))
                .isEqualTo("[REDACTED_TOKEN]\nID 904321version\n[REDACTED_TOKEN]");
        String suppOtp = "\uD835\uDFCE\uD835\uDFCF\uD835\uDFD0\uD835\uDFD1\uD835\uDFD2\uD835\uDFD3";
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText(
                "sk-" + "1234567890\u200B OTP " + suppOtp, false))
                .isEqualTo("[REDACTED_TOKEN] OTP [REDACTED_OTP]");

        String hostilePem = "-----BEGIN " + "PRIVATE KEY-----\n"
                + "a".repeat(66_000)
                + "\n-----END PRIVATE KEY-----\n"
                + "a".repeat(33_000) + "1\u200B " + "sk-" + "1234567890";
        long t0 = System.nanoTime();
        String hostileOut = ConnectionDoctorAndDeckHudInspector.redactSensitiveText(hostilePem, false);
        long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
        Assertions.assertThat(hostileOut)
                .startsWith("[REDACTED_TOKEN]\n")
                .endsWith("1 [REDACTED_TOKEN]")
                .doesNotContain("1234567890");
        Assertions.assertThat(elapsedMs).as("100k PEM+Cf payload must stay strictly O(n) (<250ms)").isLessThan(250L);

        // #444 regressions: unquoted & quoted Authorization/Bearer/Basic/x-api-key tails across all delimiters
        String sk444 = "sk-" + "99887766";
        String jwt444 = "eyJ" + "aaaaaaaaaaa.bbbbbbbbbbb.ccccccccccc";
        String tail444 = "tail_secret";
        String[][] probe444 = {
            {"unquoted-auth-bearer-sk-slash", "Authorization: Bearer " + sk444 + "/" + tail444, "Authorization: Bearer [REDACTED_TOKEN]"},
            {"quoted-auth-bearer-sk-slash", "{\"Authorization\": \"Bearer " + sk444 + "/" + tail444 + "\"}", "{\"Authorization\": \"Bearer [REDACTED_TOKEN]\"}"},
            {"unquoted-auth-bearer-plain-slash", "Authorization: Bearer abcdef12345/" + tail444, "Authorization: Bearer [REDACTED_TOKEN]"},
            {"quoted-auth-bearer-plain-slash", "{\"Authorization\": \"Bearer abcdef12345/" + tail444 + "\"}", "{\"Authorization\": \"Bearer [REDACTED_TOKEN]\"}"},
            {"unquoted-auth-bearer-sk-plus", "Authorization: Bearer " + sk444 + "+" + tail444, "Authorization: Bearer [REDACTED_TOKEN]"},
            {"unquoted-auth-bearer-sk-dot", "Authorization: Bearer " + sk444 + "." + tail444, "Authorization: Bearer [REDACTED_TOKEN]"},
            {"unquoted-bare-bearer-sk-slash", "Bearer " + sk444 + "/" + tail444, "Bearer [REDACTED_TOKEN]"},
            {"unquoted-auth-bearer-sk-colon", "Authorization: Bearer " + sk444 + ":" + tail444, "Authorization: Bearer [REDACTED_TOKEN]"},
            {"unquoted-auth-bearer-sk-zwsp-slash", "Authorization: Bearer " + sk444 + "\u200B/" + tail444, "Authorization: Bearer [REDACTED_TOKEN]"},
            {"dcs-can-unquoted-auth-bearer-sk-slash", "\u001BPd\u0018Authorization: Bearer " + sk444 + "/" + tail444, "Authorization: Bearer [REDACTED_TOKEN]"},
            {"unquoted-x-api-key-sk-slash", "x-api-key: " + sk444 + "/" + tail444, "x-api-key: [REDACTED_TOKEN]"},
            {"unquoted-auth-bearer-jwt-slash", "Authorization: Bearer " + jwt444 + "/" + tail444, "Authorization: Bearer [REDACTED_TOKEN]"},
            {"unquoted-auth-basic-sk-colon", "Authorization: Basic " + sk444 + ":" + tail444, "Authorization: Basic [REDACTED_TOKEN]"},
            {"unquoted-auth-bearer-sk-eq", "Authorization: Bearer " + sk444 + "=" + tail444, "Authorization: Bearer [REDACTED_TOKEN]"},
            {"quoted-auth-bearer-sk-escaped-json", "{\\\"Authorization\\\": \\\"Bearer " + sk444 + "/" + tail444 + "\\\"}", "{\\\"Authorization\\\": \\\"Bearer [REDACTED_TOKEN]\\\"}"}
        };
        for (String[] c : probe444) {
            String out = ConnectionDoctorAndDeckHudInspector.redactSensitiveText(c[1], false);
            Assertions.assertThat(out)
                    .as(c[0])
                    .isEqualTo(c[2])
                    .doesNotContain(tail444)
                    .doesNotContain("99887766");
            Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText(out, false))
                    .as(c[0] + " idempotent")
                    .isEqualTo(out);
        }
        // Combined auth header tail + ZWSP OTP boundary verifies exact int[] source-index mapping
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText(
                "Authorization: Bearer " + sk444 + "\u200B/" + tail444 + " OTP 904321\u200Bexpires", false))
                .isEqualTo("Authorization: Bearer [REDACTED_TOKEN] OTP [REDACTED_OTP]expires");
        // R1 regression: raw prefixed-key Authorization header must not swallow following OTP token
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText(
                "Authorization: " + sk444 + " OTP 904321\u200Bexpires", false))
                .isEqualTo("Authorization: [REDACTED_TOKEN] OTP [REDACTED_OTP]expires");
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.redactSensitiveText(
                "Authorization: " + sk444 + "/" + tail444 + " ok", false))
                .isEqualTo("Authorization: [REDACTED_TOKEN] ok");
        // Verify downstream LinearSecretScrubber HUD callers also redact unquoted tails
        Assertions.assertThat(SkillCatalogAndSentinelHudInspector.sanitizeHudPayload(
                "\u001BPd\u0018Authorization: Bearer " + sk444 + "/" + tail444))
                .isEqualTo("Authorization: Bearer [REDACTED]");
        Assertions.assertThat(WatchtowerSecurityBriefInspector.redactSecrets(
                "Authorization: Bearer " + sk444 + "/" + tail444))
                .isEqualTo("Authorization: Bearer [REDACTED]");
        Assertions.assertThat(ForgeUndoDiffAndSwarmInspector.scrubSecrets(
                "Authorization: Bearer " + sk444 + "/" + tail444))
                .isEqualTo("Authorization: Bearer [REDACTED_TOKEN]");
    }

    @Test
    public void truncateUtf8SafePreservesMultibyteBoundariesAnd48KiBLimit() {
        String rocket = "\uD83D\uDE80"; // 4 UTF-8 bytes
        String big = rocket.repeat(13_000); // 52,000 bytes
        String truncated = ConnectionDoctorAndDeckHudInspector.truncateToFrameLimit(big);
        byte[] outBytes = truncated.getBytes(StandardCharsets.UTF_8);
        Assertions.assertThat(outBytes.length <= ConnectionDoctorAndDeckHudInspector.MAX_FRAME_BYTES).isTrue();
        Assertions.assertThat(outBytes.length % 4).isEqualTo(0);
        Assertions.assertThat(truncated.contains("\uFFFD")).isFalse();

        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.truncateUtf8Safe(rocket, 3)).isEqualTo("");
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.truncateUtf8Safe(rocket, 4)).isEqualTo(rocket);
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.truncateUtf8Safe("\u00E9", 1)).isEqualTo("");
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.truncateUtf8Safe("\u00E9", 2)).isEqualTo("\u00E9");
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.truncateUtf8Safe("\u20AC", 2)).isEqualTo("");
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.truncateUtf8Safe("\u20AC", 3)).isEqualTo("\u20AC");
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.truncateUtf8Safe("\uD800", 10)).isEqualTo("\uFFFD");
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.truncateUtf8Safe("\uD800", 2)).isEqualTo("");
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.truncateUtf8Safe("", 10)).isEqualTo("");
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.truncateUtf8Safe("hi", 10)).isEqualTo("hi");
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.truncateJsonEscapedUtf8Safe("\"".repeat(10), 5)).isEqualTo("\"\"");
        Assertions.assertThat(ConnectionDoctorAndDeckHudInspector.truncateJsonEscapedUtf8Safe("\u001B".repeat(5), 11)).isEqualTo("\u001B");
        IllegalArgumentException badMax = Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ConnectionDoctorAndDeckHudInspector.truncateUtf8Safe("hi", 0)).actual();
        Assertions.assertThat(badMax.getMessage().contains("maxBytes must be positive")).isTrue();
        IllegalArgumentException badJsonMax = Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ConnectionDoctorAndDeckHudInspector.truncateJsonEscapedUtf8Safe("hi", 0)).actual();
        Assertions.assertThat(badJsonMax.getMessage().contains("maxEscapedBytes must be positive")).isTrue();
    }
}

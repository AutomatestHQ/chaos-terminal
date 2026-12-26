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
import org.testng.Assert;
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
        Assert.assertTrue(dark.healthy());
        Assert.assertFalse(dark.toolExecutionTriggered());
        Assert.assertEquals(dark.themePalette().get("bg"), "#0F172A");
        Assert.assertEquals(dark.themePalette().get("surface"), "#162033");
        Assert.assertEquals(dark.themePalette().get("muted"), "#526378");
        Assert.assertEquals(dark.themePalette().get("accent"), "#C4162A");

        DoctorReport light = ConnectionDoctorAndDeckHudInspector.inspectMesh(
                ConnectionDoctorAndDeckHudInspector.OP_CAPABILITY_SUMMARY, snap, ThemeMode.LIGHT);
        Assert.assertTrue(light.healthy());
        Assert.assertFalse(light.toolExecutionTriggered());
        Assert.assertEquals(light.themePalette().get("bg"), "#F2F7FC");
        Assert.assertEquals(light.themePalette().get("surface"), "#FFFFFF");
        Assert.assertEquals(light.themePalette().get("border"), "#CBD5E1");
        Assert.assertEquals(light.themePalette().get("ink"), "#181D27");
        Assert.assertEquals(light.statusKeys().get("capability_count"), "3");
        Assert.assertEquals(light.statusKeys().get("protocol"), "mTLS-1.3-no-ansi-no-sigwinch");

        String bannedSapphire = "#0055" + "96";
        for (String v : dark.themePalette().values()) {
            Assert.assertNotEquals(v.toUpperCase(Locale.ROOT), bannedSapphire);
        }
        for (String v : light.themePalette().values()) {
            Assert.assertNotEquals(v.toUpperCase(Locale.ROOT), bannedSapphire);
        }
    }

    @Test
    public void inspectMeshFlagsUdp7718AddrInUse10048DozeAndUid2000Leak() {
        MeshProbeSnapshot degraded = new MeshProbeSnapshot(
                false, false, false, false, true, 10048, false, true, Set.of());

        DoctorReport report = ConnectionDoctorAndDeckHudInspector.inspectMesh(
                ConnectionDoctorAndDeckHudInspector.OP_LIST_TILES, degraded, ThemeMode.DARK);
        Assert.assertFalse(report.healthy());
        Assert.assertFalse(report.toolExecutionTriggered());
        Assert.assertTrue(report.findings().contains("MTLS_1_3_HANDSHAKE_UNVERIFIED"));
        Assert.assertTrue(report.findings().contains("UDP_7718_DISCOVERY_BLOCKED"));
        Assert.assertTrue(report.findings().contains("ADDR_IN_USE_10048_ISSUE_1715"));
        Assert.assertTrue(report.findings().contains("ANDROID_DOZE_KEEPALIVE_AT_RISK_ISSUE_1729"));
        Assert.assertTrue(report.findings().contains("UID_2000_HELPER_LEAK_ISSUE_1675"));
        Assert.assertTrue(report.findings().contains("NO_ACTIVE_MESH_TRANSPORT"));
        Assert.assertEquals(report.statusKeys().get("last_bind_error"), "10048");
        Assert.assertEquals(report.statusKeys().get("doze_whitelist"), "AT_RISK");
        Assert.assertEquals(report.statusKeys().get("uid_2000_leak"), "LEAKED");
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
        Assert.assertTrue(ConnectionDoctorAndDeckHudInspector.inspectMesh(
                ConnectionDoctorAndDeckHudInspector.OP_CONNECTION_DOCTOR, usbOnly, ThemeMode.LIGHT).healthy());
        Assert.assertTrue(ConnectionDoctorAndDeckHudInspector.inspectMesh(
                ConnectionDoctorAndDeckHudInspector.OP_CONNECTION_DOCTOR, tsOnly, ThemeMode.DARK).healthy());
        Assert.assertTrue(ConnectionDoctorAndDeckHudInspector.inspectMesh(
                ConnectionDoctorAndDeckHudInspector.OP_CONNECTION_DOCTOR, lanOnly, ThemeMode.DARK).healthy());
        DoctorReport bindReport = ConnectionDoctorAndDeckHudInspector.inspectMesh(
                ConnectionDoctorAndDeckHudInspector.OP_CONNECTION_DOCTOR, posixBindErr, ThemeMode.DARK);
        Assert.assertFalse(bindReport.healthy());
        Assert.assertTrue(bindReport.findings().contains("BIND_ERROR_98"));
        Assert.assertEquals(bindReport.statusKeys().get("last_bind_error"), "98");

        IllegalArgumentException badOp = Assert.expectThrows(
                IllegalArgumentException.class,
                () -> ConnectionDoctorAndDeckHudInspector.inspectMesh("shell.exec\u001B[31m", usbOnly, ThemeMode.DARK));
        Assert.assertFalse(badOp.getMessage().contains("\u001B"));

        IllegalStateException execRejected = Assert.expectThrows(
                IllegalStateException.class,
                () -> new DoctorReport(
                        ConnectionDoctorAndDeckHudInspector.OP_CONNECTION_DOCTOR,
                        true,
                        true,
                        Map.of(),
                        List.of(),
                        List.of(),
                        Map.of()));
        Assert.assertTrue(execRejected.getMessage().contains("never trigger tool execution"));
        Assert.assertNotNull(Assert.expectThrows(UnsupportedOperationException.class,
                () -> bindReport.findings().add("x")));
        Assert.assertNotNull(Assert.expectThrows(UnsupportedOperationException.class,
                () -> bindReport.statusKeys().put("k", "v")));
        Assert.assertEquals(Assert.expectThrows(NullPointerException.class,
                () -> new MeshProbeSnapshot(true, true, true, true, false, 0, true, false, null))
                .getMessage(), "activeCapabilities");
    }

    @Test
    public void validateDeckTileActionEnforcesAllowlistAndRejectsControlsAndShellMeta() {
        Set<String> allowed = Set.of("tile.status", "tile.mute", "tile.screenshot");

        DeckActionDecision ok = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "  TILE.STATUS  ", "panel-1", allowed);
        Assert.assertTrue(ok.allowed());
        Assert.assertEquals(ok.tileId(), "tile.status");
        Assert.assertEquals(ok.reason(), "ALLOWED");

        DeckActionDecision unknown = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "tile.reboot", null, allowed);
        Assert.assertFalse(unknown.allowed());
        Assert.assertEquals(unknown.reason(), "TILE_NOT_ALLOWLISTED");

        DeckActionDecision empty = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "   ", null, allowed);
        Assert.assertFalse(empty.allowed());
        Assert.assertEquals(empty.reason(), "TILE_ID_EMPTY");

        DeckActionDecision newlineOnly = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "\n", null, allowed);
        Assert.assertFalse(newlineOnly.allowed());
        Assert.assertEquals(newlineOnly.reason(), "SHELL_METACHAR_REJECTED");

        DeckActionDecision idShellMeta = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "tile.status;whoami", null, allowed);
        Assert.assertFalse(idShellMeta.allowed());
        Assert.assertEquals(idShellMeta.reason(), "SHELL_METACHAR_REJECTED");
        Assert.assertFalse(idShellMeta.tileId().contains(";"));

        DeckActionDecision kelvinAlias = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "tile.o\u212A", null, Set.of("tile.ok"));
        Assert.assertFalse(kelvinAlias.allowed());
        Assert.assertEquals(kelvinAlias.reason(), "TILE_ID_INVALID_CHARS");

        DeckActionDecision longId = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                " ".repeat(130) + "tile.status", null, allowed);
        Assert.assertFalse(longId.allowed());
        Assert.assertEquals(longId.reason(), "TILE_ID_INVALID_CHARS");

        DeckActionDecision len49 = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "a".repeat(49), null, allowed);
        Assert.assertFalse(len49.allowed());
        Assert.assertEquals(len49.reason(), "TILE_ID_INVALID_CHARS");

        DeckActionDecision trailingNewline = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "tile.status\n", null, allowed);
        Assert.assertFalse(trailingNewline.allowed());
        Assert.assertEquals(trailingNewline.reason(), "SHELL_METACHAR_REJECTED");

        DeckActionDecision trailingNul = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "tile.status\0", null, allowed);
        Assert.assertFalse(trailingNul.allowed());
        Assert.assertEquals(trailingNul.reason(), "TILE_ID_INVALID_CHARS");

        DeckActionDecision trailingEsc = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "tile.status\u001B", null, allowed);
        Assert.assertFalse(trailingEsc.allowed());
        Assert.assertEquals(trailingEsc.reason(), "TILE_ID_INVALID_CHARS");

        DeckActionDecision bidiTile = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "\u202Etile.status", null, allowed);
        Assert.assertFalse(bidiTile.allowed());
        Assert.assertEquals(bidiTile.reason(), "TILE_ID_INVALID_CHARS");

        DeckActionDecision injected = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "tile.status", "x; rm -rf /", allowed);
        Assert.assertFalse(injected.allowed());
        Assert.assertEquals(injected.reason(), "ARG_SHELL_METACHAR_REJECTED");

        DeckActionDecision argSubshell = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "tile.status", "$(id)", allowed);
        Assert.assertFalse(argSubshell.allowed());
        Assert.assertEquals(argSubshell.reason(), "ARG_SHELL_METACHAR_REJECTED");

        for (String badMetaArg : new String[]{"a'b", "a\"b", "%PATH%", "a^b", "a!b", "a*b", "a?b", "~root", "#c"}) {
            DeckActionDecision bad = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                    "tile.status", badMetaArg, allowed);
            Assert.assertFalse(bad.allowed());
            Assert.assertEquals(bad.reason(), "ARG_SHELL_METACHAR_REJECTED");
        }
        for (String badArg : new String[]{"--exec=id", "../etc/passwd", "a\u00A0b", "ok\u001B[31m", "bad\uD800", "{x}"}) {
            DeckActionDecision bad = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                    "tile.status", badArg, allowed);
            Assert.assertFalse(bad.allowed());
            Assert.assertEquals(bad.reason(), "ARG_INVALID_CHARS");
        }

        DeckActionDecision argMaxOk = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "tile.status", "a".repeat(ConnectionDoctorAndDeckHudInspector.MAX_TILE_ARG_CHARS), allowed);
        Assert.assertTrue(argMaxOk.allowed());

        DeckActionDecision argLong = ConnectionDoctorAndDeckHudInspector.validateDeckTileAction(
                "tile.status", "a".repeat(ConnectionDoctorAndDeckHudInspector.MAX_TILE_ARG_CHARS + 1), allowed);
        Assert.assertFalse(argLong.allowed());
        Assert.assertEquals(argLong.reason(), "ARG_TOO_LONG");
    }

    @Test
    public void redactSensitiveTextHandlesExtraIsSensitiveAnsiJwtBearerAndOtp() {
        Assert.assertEquals(
                ConnectionDoctorAndDeckHudInspector.redactSensitiveText("password123", true),
                "[REDACTED_SENSITIVE_CLIPBOARD]");
        Assert.assertEquals(
                ConnectionDoctorAndDeckHudInspector.redactSensitiveText("", true),
                "[REDACTED_SENSITIVE_CLIPBOARD]");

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
        Assert.assertFalse(redacted.contains("\u001B"));
        Assert.assertFalse(redacted.contains("\u009B"));
        Assert.assertFalse(redacted.contains("payload"));
        Assert.assertFalse(redacted.contains("(B"));
        Assert.assertFalse(redacted.contains(fakeBearer));
        Assert.assertFalse(redacted.contains(fakeJwt));
        Assert.assertFalse(redacted.contains(fakeKey));
        Assert.assertFalse(redacted.contains("MIIEfake"));
        Assert.assertFalse(redacted.contains("hdrSec123"));
        Assert.assertFalse(redacted.contains("904321"));
        Assert.assertFalse(redacted.contains("4829"));
        Assert.assertFalse(redacted.contains("904\u200B321"));
        Assert.assertFalse(redacted.contains("\u0661\u0662\u0663\u0664\u0665\u0666"));
        Assert.assertTrue(redacted.contains("Bearer [REDACTED_TOKEN]"));
        Assert.assertTrue(redacted.contains("[REDACTED_JWT]"));
        Assert.assertTrue(redacted.contains("[REDACTED_OTP]"));
        Assert.assertTrue(redacted.contains("ADDR_IN_USE_10048_ISSUE_1715"));
        Assert.assertTrue(redacted.contains("UDP_7718"));
        Assert.assertTrue(redacted.contains("short=123"));
        Assert.assertTrue(redacted.contains("long=123456789"));

        String unterminatedOsc = "hello\u001B]0;unterm\nOTP 123456";
        String oscOut = ConnectionDoctorAndDeckHudInspector.redactSensitiveText(unterminatedOsc, false);
        Assert.assertFalse(oscOut.contains("\u001B"));
        Assert.assertFalse(oscOut.contains("123456"));
        Assert.assertTrue(oscOut.contains("[REDACTED_OTP]"));

        String fsOut = ConnectionDoctorAndDeckHudInspector.redactSensitiveText("\u001Bc123456", false);
        Assert.assertEquals(fsOut, "[REDACTED_OTP]");
        String fpOut = ConnectionDoctorAndDeckHudInspector.redactSensitiveText("\u001B712345678", false);
        Assert.assertEquals(fpOut, "[REDACTED_OTP]");
        String zwTrailing = ConnectionDoctorAndDeckHudInspector.redactSensitiveText("OTP 904321\u200Bexpires", false);
        Assert.assertEquals(zwTrailing, "OTP [REDACTED_OTP]\u200Bexpires");
        String zwjOtp = ConnectionDoctorAndDeckHudInspector.redactSensitiveText("OTP 904\u200D321", false);
        Assert.assertEquals(zwjOtp, "OTP [REDACTED_OTP]");
        String bidiOtp = ConnectionDoctorAndDeckHudInspector.redactSensitiveText("OTP 904\u200E321", false);
        Assert.assertEquals(bidiOtp, "OTP [REDACTED_OTP]");
    }

    @Test
    public void truncateUtf8SafePreservesMultibyteBoundariesAnd48KiBLimit() {
        String rocket = "\uD83D\uDE80"; // 4 UTF-8 bytes
        String big = rocket.repeat(13_000); // 52,000 bytes
        String truncated = ConnectionDoctorAndDeckHudInspector.truncateToFrameLimit(big);
        byte[] outBytes = truncated.getBytes(StandardCharsets.UTF_8);
        Assert.assertTrue(outBytes.length <= ConnectionDoctorAndDeckHudInspector.MAX_FRAME_BYTES);
        Assert.assertEquals(outBytes.length % 4, 0);
        Assert.assertFalse(truncated.contains("\uFFFD"));

        Assert.assertEquals(ConnectionDoctorAndDeckHudInspector.truncateUtf8Safe(rocket, 3), "");
        Assert.assertEquals(ConnectionDoctorAndDeckHudInspector.truncateUtf8Safe(rocket, 4), rocket);
        Assert.assertEquals(ConnectionDoctorAndDeckHudInspector.truncateUtf8Safe("\u00E9", 1), "");
        Assert.assertEquals(ConnectionDoctorAndDeckHudInspector.truncateUtf8Safe("\u00E9", 2), "\u00E9");
        Assert.assertEquals(ConnectionDoctorAndDeckHudInspector.truncateUtf8Safe("\u20AC", 2), "");
        Assert.assertEquals(ConnectionDoctorAndDeckHudInspector.truncateUtf8Safe("\u20AC", 3), "\u20AC");
        Assert.assertEquals(ConnectionDoctorAndDeckHudInspector.truncateUtf8Safe("\uD800", 10), "\uFFFD");
        Assert.assertEquals(ConnectionDoctorAndDeckHudInspector.truncateUtf8Safe("\uD800", 2), "");
        Assert.assertEquals(ConnectionDoctorAndDeckHudInspector.truncateUtf8Safe("", 10), "");
        Assert.assertEquals(ConnectionDoctorAndDeckHudInspector.truncateUtf8Safe("hi", 10), "hi");
        Assert.assertEquals(
                ConnectionDoctorAndDeckHudInspector.truncateJsonEscapedUtf8Safe("\"".repeat(10), 5),
                "\"\"");
        Assert.assertEquals(
                ConnectionDoctorAndDeckHudInspector.truncateJsonEscapedUtf8Safe("\u001B".repeat(5), 11),
                "\u001B");
        IllegalArgumentException badMax = Assert.expectThrows(
                IllegalArgumentException.class,
                () -> ConnectionDoctorAndDeckHudInspector.truncateUtf8Safe("hi", 0));
        Assert.assertTrue(badMax.getMessage().contains("maxBytes must be positive"));
        IllegalArgumentException badJsonMax = Assert.expectThrows(
                IllegalArgumentException.class,
                () -> ConnectionDoctorAndDeckHudInspector.truncateJsonEscapedUtf8Safe("hi", 0));
        Assert.assertTrue(badJsonMax.getMessage().contains("maxEscapedBytes must be positive"));
    }
}

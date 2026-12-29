/* SPDX-License-Identifier: MIT */
package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import io.shafthq.chaosterm.server.PbrLookdevTelemetryFrame.Status;
import io.shafthq.chaosterm.server.PbrLookdevTelemetryFrame.TelemetryPayload;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import org.testng.annotations.Test;

public class PbrLookdevTelemetryFrameTest {

    private static final String FORBIDDEN_SAPPHIRE = "#" + "0055" + "96";
    private static final String FORBIDDEN_WASH = "#" + "F2F7" + "FC";

    @Test
    public void mapsCaliberV21ForegroundBadgesAndZeroSigwinch() {
        assertThat(Status.PASS.badgeHex(true)).isEqualTo("#22C55E");
        assertThat(Status.PASS.badgeHex(false)).isEqualTo("#15803D");
        assertThat(Status.PASS.badgeHex()).isEqualTo("#15803D");
        assertThat(Status.FALLBACK_AGX_ADVISORY.badgeHex(true)).isEqualTo("#F59E0B");
        assertThat(Status.FALLBACK_AGX_ADVISORY.badgeHex(false)).isEqualTo("#B45309");
        assertThat(Status.DEFECT_QUARANTINED.badgeHex(true)).isEqualTo("#F87171");
        assertThat(Status.DEFECT_QUARANTINED.badgeHex(false)).isEqualTo("#C4162A");

        TelemetryPayload payload = PbrLookdevTelemetryFrame.buildPayload(
                "sess-lookdev-01",
                "workstation-01",
                "scene-coastal-water",
                12,
                Status.PASS,
                "All 12 PBR primitives verified",
                4.25d,
                true
        );
        byte[] wire = PbrLookdevTelemetryFrame.serializeWireFrame(payload);
        String json = new String(wire, StandardCharsets.UTF_8);

        assertThat(payload.sigwinchCount()).isZero();
        assertThat(payload.truncated()).isFalse();
        assertThat(json)
                .contains("\"type\":\"PBR_LOOKDEV_AUDIT\"")
                .contains("\"version\":\"v4.3.5\"")
                .contains("\"versionCode\":31")
                .contains("\"badge\":\"#22C55E\"")
                .contains("\"shaderP99Ms\":4.25")
                .contains("\"sigwinch\":0")
                .contains("\"host\":\"workstation-01\"")
                .contains("\"sessionId\":\"sess-lookdev-01\"");
        assertThat(json.toUpperCase(Locale.ROOT)).doesNotContain(FORBIDDEN_SAPPHIRE, FORBIDDEN_WASH);
        assertThat(wire.length).isLessThanOrEqualTo(PbrLookdevTelemetryFrame.MAX_WIRE_FRAME_BYTES);

        assertThatIllegalArgumentException().isThrownBy(() -> new TelemetryPayload(
                "s", "h", "scene", 1, Status.PASS, "ok", FORBIDDEN_SAPPHIRE, 0, false, 1.0d));
        assertThatIllegalArgumentException().isThrownBy(() -> new TelemetryPayload(
                "s", "h", "scene", 1, Status.PASS, "ok", "#15803D", 1, false, 1.0d));
    }

    @Test
    public void stripsAnsiCsiOsc52DcsBidiLineSepAndReplacesLoneSurrogates() {
        String dirty = "\u001B[38:2::255:0:0mOK\u001B[0m "
                + "\u001B[31\u001B]52;c;c2VjcmV0LXRva2Vu\u0007"
                + "\u001B]52;c;YW5vdGhlcg==\u001B\\"
                + "\u009D52;c;c3QtOGJpdA==\u009C"
                + "\u001BPdcs-secret\u001B\\"
                + "\u001B_apc-secret\u001B\\"
                + "\u009B>1u"
                + "done\u202E\u2066\u200E\u200F\u061C\u2028\u2029\u0000\u007F\u0085"
                + "\r\n\t\"q\"\\\uD800x\uDC00\uD83D\uDD25";
        TelemetryPayload payload = PbrLookdevTelemetryFrame.buildPayload(
                "sess-lookdev-01",
                "workstation-01",
                "scene-shader-qa",
                10,
                Status.FALLBACK_AGX_ADVISORY,
                dirty
        );
        byte[] wire = PbrLookdevTelemetryFrame.serializeWireFrame(payload);
        String json = new String(wire, StandardCharsets.UTF_8);

        assertThat(payload.summary())
                .startsWith("OK")
                .contains("done")
                .contains("\uFFFDx\uFFFD\uD83D\uDD25")
                .doesNotContain(
                        "\u001B", "\u009B", "\u009D", "\u0007", "\u009C",
                        "c2VjcmV0LXRva2Vu", "YW5vdGhlcg==", "c3QtOGJpdA==",
                        "dcs-secret", "apc-secret",
                        "\u202E", "\u2066", "\u200E", "\u200F", "\u061C",
                        "\u2028", "\u2029", "\u0000", "\u007F", "\u0085",
                        "\r", "\n", "\t", "\uD800", "\uDC00");
        assertThat(payload.badgeHex()).isEqualTo("#B45309");
        assertThat(json)
                .doesNotContain("\u2028", "\u2029", "\uD800", "\uDC00")
                .contains("\\\"q\\\"\\\\\uFFFDx\uFFFD\uD83D\uDD25");
        assertThat(PbrLookdevTelemetryFrame.stripAnsiAndOsc52("\u001B]52;c;UNTERMINATED")).isEmpty();
        assertThat(PbrLookdevTelemetryFrame.stripAnsiAndOsc52(null)).isEmpty();
    }

    @Test
    public void linearTimeOnUnterminatedEscapeFloods() {
        String oscFlood = "\u001B]".repeat(4000);
        String csiFlood = "\u001B[".repeat(4000);
        long startNs = System.nanoTime();
        String oscClean = PbrLookdevTelemetryFrame.stripAnsiAndOsc52(oscFlood);
        String csiClean = PbrLookdevTelemetryFrame.stripAnsiAndOsc52(csiFlood);
        long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;

        assertThat(oscClean).isEmpty();
        assertThat(csiClean).isEmpty();
        assertThat(elapsedMs).isLessThan(150L);
    }

    @Test
    public void enforcesMaxWireBytesWithCodepointSafeAndEscapeSafeTruncation() {
        StringBuilder oversizedEmoji = new StringBuilder();
        for (int i = 0; i < 800; i++) {
            oversizedEmoji.append("\uD83D\uDD25PBR-");
        }
        TelemetryPayload payload = PbrLookdevTelemetryFrame.buildPayload(
                "sess-lookdev-01",
                "workstation-01",
                "scene-oversized",
                12,
                Status.DEFECT_QUARANTINED,
                oversizedEmoji.toString()
        );
        byte[] wire = PbrLookdevTelemetryFrame.serializeWireFrame(payload);

        assertThat(payload.truncated()).isTrue();
        assertThat(payload.badgeHex()).isEqualTo("#C4162A");
        assertThat(wire.length).isLessThanOrEqualTo(PbrLookdevTelemetryFrame.MAX_WIRE_FRAME_BYTES);
        assertThat(payload.summary()).isNotEmpty();
        assertThat(Character.isHighSurrogate(payload.summary().charAt(payload.summary().length() - 1))).isFalse();

        TelemetryPayload quoteFlood = PbrLookdevTelemetryFrame.buildPayload(
                "sess-lookdev-01",
                "workstation-01",
                "scene-quotes",
                12,
                Status.DEFECT_QUARANTINED,
                "\"\\".repeat(3000)
        );
        byte[] quoteWire = PbrLookdevTelemetryFrame.serializeWireFrame(quoteFlood);
        assertThat(quoteFlood.truncated()).isTrue();
        assertThat(quoteWire.length).isLessThanOrEqualTo(PbrLookdevTelemetryFrame.MAX_WIRE_FRAME_BYTES);

        TelemetryPayload oversizedRaw = new TelemetryPayload(
                "s", "h", "scene", 1, Status.PASS, "A".repeat(4200), "#15803D", 0, false, 1.0d);
        assertThatIllegalArgumentException()
                .isThrownBy(() -> PbrLookdevTelemetryFrame.serializeWireFrame(oversizedRaw));

        assertThat(PbrLookdevTelemetryFrame.truncateUtf8CodepointSafe(null, 10)).isEmpty();
        assertThat(PbrLookdevTelemetryFrame.truncateUtf8CodepointSafe("abc", 0)).isEmpty();
        assertThat(PbrLookdevTelemetryFrame.truncateUtf8CodepointSafe("A\uD800B", 4)).isEqualTo("A\uFFFD");
    }

    @Test
    public void clampsPrimitivesDefaultsBlankIdsAndNormalizesNegativeZero() {
        TelemetryPayload highClamp = PbrLookdevTelemetryFrame.buildPayload(
                "   ",
                "\u001B[31m\u001B[0m",
                "scene-clamp",
                99,
                Status.PASS,
                "Primitive count bounded",
                -0.0d,
                false
        );
        byte[] highWire = PbrLookdevTelemetryFrame.serializeWireFrame(highClamp);
        assertThat(highClamp.sessionId()).isEqualTo("sess-lookdev-01");
        assertThat(highClamp.hostAlias()).isEqualTo("workstation-01");
        assertThat(highClamp.activePrimitives()).isEqualTo(12);
        assertThat(highClamp.sigwinchCount()).isZero();
        assertThat(Double.doubleToRawLongBits(highClamp.shaderP99Ms()))
                .isEqualTo(Double.doubleToRawLongBits(0.0d));
        assertThat(new String(highWire, StandardCharsets.UTF_8)).contains("\"shaderP99Ms\":0.00");

        TelemetryPayload lowClamp = PbrLookdevTelemetryFrame.buildPayload(
                null,
                "",
                null,
                -5,
                Status.FALLBACK_AGX_ADVISORY,
                "Negative clamped",
                Double.NaN,
                true
        );
        assertThat(lowClamp.sessionId()).isEqualTo("sess-lookdev-01");
        assertThat(lowClamp.hostAlias()).isEqualTo("workstation-01");
        assertThat(lowClamp.sceneId()).isEmpty();
        assertThat(lowClamp.activePrimitives()).isZero();
        assertThat(lowClamp.shaderP99Ms()).isEqualTo(-1.0d);

        TelemetryPayload infPayload = PbrLookdevTelemetryFrame.buildPayload(
                "s", "h", "scene", 3, Status.PASS, "ok", Double.POSITIVE_INFINITY, false);
        assertThat(infPayload.shaderP99Ms()).isEqualTo(-1.0d);

        TelemetryPayload longIds = PbrLookdevTelemetryFrame.buildPayload(
                "S".repeat(300), "H".repeat(300), "C".repeat(300), 12, Status.PASS, "ok", 1.5d, false);
        assertThat(longIds.truncated()).isTrue();
        assertThat(PbrLookdevTelemetryFrame.serializeWireFrame(longIds).length)
                .isLessThanOrEqualTo(PbrLookdevTelemetryFrame.MAX_WIRE_FRAME_BYTES);
    }
}

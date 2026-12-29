/* SPDX-License-Identifier: MIT */
package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import io.shafthq.chaosterm.core.StrictJson;
import io.shafthq.chaosterm.server.PbrLookdevTelemetryFrame.Status;
import io.shafthq.chaosterm.server.PbrLookdevTelemetryFrame.TelemetryPayload;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Map;
import org.testng.annotations.Test;

public class PbrLookdevTelemetryFrameTest {

    private static final String FORBIDDEN_SAPPHIRE = "#" + "0055" + "96";
    private static final String FORBIDDEN_WASH = "#" + "F2F7" + "FC";

    private static Map<String, Object> parseFrame(byte[] wire) {
        String json = new String(wire, StandardCharsets.UTF_8);
        return StrictJson.parseObjectRejectingDuplicateKeys(
                json, PbrLookdevTelemetryFrame.MAX_WIRE_FRAME_BYTES, 4);
    }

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
        Map<String, Object> parsed = parseFrame(wire);
        assertThat(parsed)
                .hasSize(13)
                .containsEntry("type", "PBR_LOOKDEV_AUDIT")
                .containsEntry("version", "4.3.5")
                .containsEntry("versionCode", 31L)
                .containsEntry("sessionId", "sess-lookdev-01")
                .containsEntry("host", "workstation-01")
                .containsEntry("sceneId", "scene-coastal-water")
                .containsEntry("primitives", 12L)
                .containsEntry("status", "PASS")
                .containsEntry("badge", "#22C55E")
                .containsEntry("shaderP99Ms", 4.25d)
                .containsEntry("sigwinch", 0L)
                .containsEntry("truncated", Boolean.FALSE)
                .containsEntry("summary", "All 12 PBR primitives verified");
        assertThat(json.toUpperCase(Locale.ROOT)).doesNotContain(FORBIDDEN_SAPPHIRE, FORBIDDEN_WASH);
        assertThat(wire.length).isLessThanOrEqualTo(PbrLookdevTelemetryFrame.MAX_WIRE_FRAME_BYTES);

        assertThatIllegalArgumentException().isThrownBy(() -> new TelemetryPayload(
                "s", "h", "scene", 1, Status.PASS, "ok", FORBIDDEN_SAPPHIRE, 0, false, 1.0d));
        assertThatIllegalArgumentException().isThrownBy(() -> new TelemetryPayload(
                "s", "h", "scene", 1, Status.PASS, "ok", "#15803D", 1, false, 1.0d));
        assertThatIllegalArgumentException().isThrownBy(() -> new TelemetryPayload(
                "s", "h", "scene", 1, Status.PASS, "ok", "#C4162A", 0, false, 1.0d));
        assertThatIllegalArgumentException().isThrownBy(() -> new TelemetryPayload(
                "s", "h", "scene", 1, Status.PASS, "ok", "#F87171", 0, false, 1.0d));
        assertThatIllegalArgumentException().isThrownBy(() -> new TelemetryPayload(
                "s", "h", "scene", 1, Status.PASS, "ok", "#B45309", 0, false, 1.0d));
        assertThatIllegalArgumentException().isThrownBy(() -> new TelemetryPayload(
                "s", "h", "scene", 1, Status.FALLBACK_AGX_ADVISORY, "ok", "#15803D", 0, false, 1.0d));
        assertThatIllegalArgumentException().isThrownBy(() -> new TelemetryPayload(
                "s", "h", "scene", 1, Status.FALLBACK_AGX_ADVISORY, "ok", "#F87171", 0, false, 1.0d));
        assertThatIllegalArgumentException().isThrownBy(() -> new TelemetryPayload(
                "s", "h", "scene", 1, Status.DEFECT_QUARANTINED, "ok", "#22C55E", 0, false, 1.0d));
        assertThatIllegalArgumentException().isThrownBy(() -> new TelemetryPayload(
                "s", "h", "scene", 1, Status.DEFECT_QUARANTINED, "ok", "#F59E0B", 0, false, 1.0d));

        TelemetryPayload normalizedBadge = new TelemetryPayload(
                "s", "h", "scene", 1, Status.PASS, "ok", "  #22c55e  ", 0, false, 1.0d);
        assertThat(normalizedBadge.badgeHex()).isEqualTo("#22C55E");
    }

    @Test
    public void stripsAnsiCsiOsc52DcsPmSosBidiLineSepAndReplacesLoneSurrogates() {
        String dirty = "\u001B[38:2::255:0:0mOK\u001B[0m "
                + "\u001B[31\u001B]52;c;c2VjcmV0LXRva2Vu\u0007"
                + "\u001B]52;c;YW5vdGhlcg==\u001B\\"
                + "\u009D52;c;c3QtOGJpdA==\u009C"
                + "\u001BPdcs-secret\u001B\\"
                + "\u001B_apc-secret\u001B\\"
                + "\u001B^pm-secret\u001B\\"
                + "\u001BXsos-secret\u001B\\"
                + "\u009Epm-c1\u009C"
                + "\u0098sos-c1\u009C"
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
        Map<String, Object> parsed = parseFrame(wire);

        assertThat(payload.summary())
                .startsWith("OK")
                .contains("done")
                .contains("\"q\"\\\uFFFDx\uFFFD\uD83D\uDD25")
                .doesNotContain(
                        "\u001B", "\u009B", "\u009D", "\u009E", "\u0098", "\u0007", "\u009C",
                        "c2VjcmV0LXRva2Vu", "YW5vdGhlcg==", "c3QtOGJpdA==",
                        "dcs-secret", "apc-secret", "pm-secret", "sos-secret", "pm-c1", "sos-c1",
                        "\u202E", "\u2066", "\u200E", "\u200F", "\u061C",
                        "\u2028", "\u2029", "\u0000", "\u007F", "\u0085",
                        "\r", "\n", "\t", "\uD800", "\uDC00");
        assertThat(parsed)
                .containsEntry("badge", "#B45309")
                .containsEntry("summary", payload.summary());
        assertThat(json)
                .doesNotContain("\u2028", "\u2029", "\uD800", "\uDC00");
        assertThat(PbrLookdevTelemetryFrame.stripAnsiAndOsc52("\u001B]52;c;UNTERMINATED")).isEmpty();
        assertThat(PbrLookdevTelemetryFrame.stripAnsiAndOsc52(null)).isEmpty();
    }

    @Test
    public void sanitizesDirectTelemetryPayloadConstructorInputs() {
        TelemetryPayload direct = new TelemetryPayload(
                "\u001B[31msess\u202E",
                "\u001B]52;c;ZGF0YQ==\u0007host\u2066",
                "\u001B^pm\u001B\\scene\u200E",
                5,
                Status.PASS,
                "\u001BXsos\u001B\\ok\u202E\uD800",
                "#15803D",
                0,
                false,
                -5.0d
        );
        byte[] wire = PbrLookdevTelemetryFrame.serializeWireFrame(direct);
        Map<String, Object> parsed = parseFrame(wire);

        assertThat(direct.sessionId()).isEqualTo("sess");
        assertThat(direct.hostAlias()).isEqualTo("host");
        assertThat(direct.sceneId()).isEqualTo("scene");
        assertThat(direct.summary()).isEqualTo("ok\uFFFD");
        assertThat(direct.shaderP99Ms()).isEqualTo(-1.0d);
        assertThat(parsed)
                .containsEntry("sessionId", "sess")
                .containsEntry("host", "host")
                .containsEntry("sceneId", "scene")
                .containsEntry("summary", "ok\uFFFD")
                .containsEntry("shaderP99Ms", -1.0d)
                .containsEntry("badge", "#15803D");
    }

    @Test
    public void stripsUnterminatedEscapeFloodsCleanly() {
        assertThat(PbrLookdevTelemetryFrame.stripAnsiAndOsc52("\u001B]".repeat(4000))).isEmpty();
        assertThat(PbrLookdevTelemetryFrame.stripAnsiAndOsc52("\u001B[".repeat(4000))).isEmpty();
        assertThat(PbrLookdevTelemetryFrame.stripAnsiAndOsc52("\u001BP".repeat(4000))).isEmpty();
        assertThat(PbrLookdevTelemetryFrame.stripAnsiAndOsc52("\u001B_".repeat(4000))).isEmpty();
        assertThat(PbrLookdevTelemetryFrame.stripAnsiAndOsc52("\u001B^".repeat(4000))).isEmpty();
        assertThat(PbrLookdevTelemetryFrame.stripAnsiAndOsc52("\u001BX".repeat(4000))).isEmpty();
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
        assertThat(parseFrame(wire)).containsEntry("truncated", Boolean.TRUE);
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
        assertThat(parseFrame(quoteWire)).containsEntry("summary", quoteFlood.summary());

        TelemetryPayload basePayload = PbrLookdevTelemetryFrame.buildPayload(
                "sess-lookdev-01", "workstation-01", "scene-exact", 12, Status.PASS, "", 1.0d, false);
        int baseBytes = PbrLookdevTelemetryFrame.serializeWireFrame(basePayload).length;
        int pad = PbrLookdevTelemetryFrame.MAX_WIRE_FRAME_BYTES - baseBytes;

        TelemetryPayload exact4096 = PbrLookdevTelemetryFrame.buildPayload(
                "sess-lookdev-01", "workstation-01", "scene-exact", 12, Status.PASS, "A".repeat(pad), 1.0d, false);
        byte[] exactWire = PbrLookdevTelemetryFrame.serializeWireFrame(exact4096);
        assertThat(exact4096.truncated()).isFalse();
        assertThat(exactWire.length).isEqualTo(PbrLookdevTelemetryFrame.MAX_WIRE_FRAME_BYTES);
        assertThat(parseFrame(exactWire))
                .containsEntry("truncated", Boolean.FALSE)
                .containsEntry("summary", "A".repeat(pad));

        TelemetryPayload over4097 = PbrLookdevTelemetryFrame.buildPayload(
                "sess-lookdev-01", "workstation-01", "scene-exact", 12, Status.PASS, "A".repeat(pad + 1), 1.0d, false);
        byte[] over1Wire = PbrLookdevTelemetryFrame.serializeWireFrame(over4097);
        assertThat(over4097.truncated()).isTrue();
        assertThat(over1Wire.length).isEqualTo(PbrLookdevTelemetryFrame.MAX_WIRE_FRAME_BYTES);
        assertThat(parseFrame(over1Wire)).containsEntry("truncated", Boolean.TRUE);

        TelemetryPayload over4098 = PbrLookdevTelemetryFrame.buildPayload(
                "sess-lookdev-01", "workstation-01", "scene-exact", 12, Status.PASS, "A".repeat(pad + 2), 1.0d, false);
        byte[] over2Wire = PbrLookdevTelemetryFrame.serializeWireFrame(over4098);
        assertThat(over4098.truncated()).isTrue();
        assertThat(over2Wire.length).isEqualTo(PbrLookdevTelemetryFrame.MAX_WIRE_FRAME_BYTES);
        assertThat(over4098.summary()).isEqualTo("A".repeat(pad + 1));

        TelemetryPayload emojiCut = PbrLookdevTelemetryFrame.buildPayload(
                "sess-lookdev-01",
                "workstation-01",
                "scene-exact",
                12,
                Status.PASS,
                "A".repeat(pad - 2) + "\uD83D\uDD25",
                1.0d,
                false
        );
        byte[] emojiCutWire = PbrLookdevTelemetryFrame.serializeWireFrame(emojiCut);
        assertThat(emojiCut.truncated()).isTrue();
        assertThat(emojiCutWire.length).isLessThanOrEqualTo(PbrLookdevTelemetryFrame.MAX_WIRE_FRAME_BYTES);
        assertThat(emojiCut.summary()).isEqualTo("A".repeat(pad - 2));
        assertThat(parseFrame(emojiCutWire)).containsEntry("summary", "A".repeat(pad - 2));

        TelemetryPayload oversizedRaw = new TelemetryPayload(
                "s", "h", "scene", 1, Status.PASS, "A".repeat(4200), "#15803D", 0, false, 1.0d);
        assertThatIllegalArgumentException()
                .isThrownBy(() -> PbrLookdevTelemetryFrame.serializeWireFrame(oversizedRaw));

        assertThat(PbrLookdevTelemetryFrame.truncateUtf8CodepointSafe(null, 10)).isEmpty();
        assertThat(PbrLookdevTelemetryFrame.truncateUtf8CodepointSafe("abc", 0)).isEmpty();
        assertThat(PbrLookdevTelemetryFrame.truncateUtf8CodepointSafe("A\uD83D\uDD25", 4)).isEqualTo("A");
        assertThat(PbrLookdevTelemetryFrame.truncateUtf8CodepointSafe("A\uD83D\uDD25", 5)).isEqualTo("A\uD83D\uDD25");
        assertThat(PbrLookdevTelemetryFrame.truncateUtf8CodepointSafe("A\uD800", 3)).isEqualTo("A");
        assertThat(PbrLookdevTelemetryFrame.truncateUtf8CodepointSafe("A\uD800", 4)).isEqualTo("A\uFFFD");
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

        TelemetryPayload negInfPayload = PbrLookdevTelemetryFrame.buildPayload(
                "s", "h", "scene", 3, Status.PASS, "ok", Double.NEGATIVE_INFINITY, false);
        assertThat(negInfPayload.shaderP99Ms()).isEqualTo(-1.0d);

        TelemetryPayload negFinitePayload = PbrLookdevTelemetryFrame.buildPayload(
                "s", "h", "scene", 3, Status.PASS, "ok", -0.01d, false);
        assertThat(negFinitePayload.shaderP99Ms()).isEqualTo(-1.0d);
        assertThat(parseFrame(PbrLookdevTelemetryFrame.serializeWireFrame(negFinitePayload)))
                .containsEntry("shaderP99Ms", -1.0d);

        TelemetryPayload hugePayload = PbrLookdevTelemetryFrame.buildPayload(
                "s", "h", "scene", 3, Status.PASS, "ok", Double.MAX_VALUE, false);
        assertThat(hugePayload.shaderP99Ms()).isEqualTo(999_999.99d);
        assertThat(parseFrame(PbrLookdevTelemetryFrame.serializeWireFrame(hugePayload)))
                .containsEntry("shaderP99Ms", 999_999.99d);

        TelemetryPayload longIds = PbrLookdevTelemetryFrame.buildPayload(
                "S".repeat(300), "H".repeat(300), "C".repeat(300), 12, Status.PASS, "ok", 1.5d, false);
        assertThat(longIds.truncated()).isTrue();
        assertThat(PbrLookdevTelemetryFrame.serializeWireFrame(longIds).length)
                .isLessThanOrEqualTo(PbrLookdevTelemetryFrame.MAX_WIRE_FRAME_BYTES);
    }
}

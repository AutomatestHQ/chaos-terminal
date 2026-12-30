package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class FilePasteWireProtocolTest {
  @Test
  public void wsEnvelopeRoundTripsFilePasteChunkFrameUnderOneMibCap() {
    byte[] raw = new byte[FilePasteWireProtocol.DEFAULT_CHUNK_BYTES];
    for (int i = 0; i < raw.length; i++) raw[i] = (byte) (i & 0xFF);
    String ctrl = FilePasteWireProtocol.encodeChunk("tx_01", 3, raw.length);
    String wire = WsEnvelopeCodec.encode(WsEnvelope.filePaste("r1", "s1", ctrl, Base64.getEncoder().encodeToString(raw)));
    Assertions.assertThat(wire.getBytes(StandardCharsets.UTF_8).length < 1024 * 1024).isTrue();
    WsEnvelope dec = WsEnvelopeCodec.decode(wire);
    Assertions.assertThat(dec.type()).isEqualTo(WsEnvelope.TYPE_FILE_PASTE);
    Assertions.assertThat(dec.decodeDataBytes()).isEqualTo(raw);
    Map<String, Object> m = FilePasteWireProtocol.decodeControl(dec.data());
    Assertions.assertThat(FilePasteWireProtocol.num(m, "chunkSeq", -1)).isEqualTo(3);
  }

  @Test
  public void sanitizeBasenameAndShellFormattingProtectAgainstTraversalAndBreakout() {
    Assertions.assertThat(FilePasteWireProtocol.sanitizeBasename("../../etc/Screenshot (1).png", "image/png", 0, "t")).isEqualTo("Screenshot (1).png");
    Assertions.assertThat(FilePasteWireProtocol.sanitizeBasename("\u001B[201~breakout.png", "image/png", 0, "t")).isEqualTo("[201~breakout.png");
    Assertions.assertThat(FilePasteWireProtocol.sanitizeBasename("صورة 2026.webp", "image/webp", 0, "t")).isEqualTo("صورة 2026.webp");
    Assertions.assertThat(FilePasteWireProtocol.sanitizeBasename("CON.png", "image/png", 0, "t")).isEqualTo("file-CON.png");
    Assertions.assertThat(FilePasteWireProtocol.sanitizeBasename("", "image/png", 0, "20261223")).isEqualTo("paste-20261223-1.png");
    String clean = "/var/tmp/chaosterm-paste-1000/s1/b1/shot.png";
    String tricky = "/var/tmp/chaosterm-paste-1000/s1/b1/My 'Shot' $(id).png";
    Assertions.assertThat(FilePasteWireProtocol.formatBatchInjectionPayload(Arrays.asList(clean, tricky), true, false)).isEqualTo("\u001B[200~" + clean + " '/var/tmp/chaosterm-paste-1000/s1/b1/My '\\''Shot'\\'' $(id).png' \u001B[201~");
  }

  @Test
  public void windowsQuotingAndIllegalFilenameCharsPreventInjectionAndInvalidPath() {
    Assertions.assertThat(FilePasteWireProtocol.sanitizeBasename("Screenshot 14:30:00 <test>?.png", "image/png", 0, "t")).isEqualTo("Screenshot 14_30_00 _test__.png");
    Assertions.assertThat(FilePasteWireProtocol.sanitizeBasename("CON .png", "image/png", 0, "t")).isEqualTo("file-CON .png");
    Assertions.assertThat(FilePasteWireProtocol.formatTerminalPathToken("C:\\Users\\dev\\shot$(calc) '1'.png", true)).isEqualTo("'C:\\Users\\dev\\shot$(calc) ''1''.png'");
    String longStem = "a".repeat(230) + "....";
    String sanitized = FilePasteWireProtocol.sanitizeBasename(longStem, "application/octet-stream", 0, "t");
    Assertions.assertThat(sanitized.getBytes(StandardCharsets.UTF_8).length <= FilePasteWireProtocol.MAX_BASENAME_UTF8_BYTES).isTrue();
    Assertions.assertThat(sanitized.endsWith(".")).isFalse();
    Assertions.assertThat(sanitized.endsWith(" ")).isFalse();
  }

  @Test
  public void defaultChunkIs64KiBAndProgressAckSupportsOptionalChunkSeq() {
    Assertions.assertThat(FilePasteWireProtocol.DEFAULT_CHUNK_BYTES).isEqualTo(64 * 1024);
    Assertions.assertThat(FilePasteWireProtocol.MAX_CHUNK_BYTES).isEqualTo(512 * 1024);
    Assertions.assertThat(FilePasteWireProtocol.PHASE_PROGRESS).isEqualTo("PROGRESS");

    String legacyAck = FilePasteWireProtocol.encodeAck(
        "tx_9", "b9", FilePasteWireProtocol.PHASE_READY, "", "", 0L, "", false, false);
    Assertions.assertThat(legacyAck).doesNotContain("chunkSeq");
    Map<String, Object> decLegacy = FilePasteWireProtocol.decodeControl(legacyAck);
    Assertions.assertThat(FilePasteWireProtocol.str(decLegacy, "phase"))
        .isEqualTo(FilePasteWireProtocol.PHASE_READY);
    Assertions.assertThat(FilePasteWireProtocol.num(decLegacy, "chunkSeq", -1)).isEqualTo(-1);

    String progressAck = FilePasteWireProtocol.encodeAck(
        "tx_9", "b9", FilePasteWireProtocol.PHASE_PROGRESS, "", "", 196_608L, "", false, true, 2);
    WsEnvelope env = WsEnvelopeCodec.decode(
        WsEnvelopeCodec.encode(WsEnvelope.filePaste("rk2", "s1", progressAck, null)));
    Map<String, Object> decProg = FilePasteWireProtocol.decodeControl(env.data());
    Assertions.assertThat(FilePasteWireProtocol.str(decProg, "phase"))
        .isEqualTo(FilePasteWireProtocol.PHASE_PROGRESS);
    Assertions.assertThat(FilePasteWireProtocol.lnum(decProg, "totalBytes", -1L)).isEqualTo(196_608L);
    Assertions.assertThat(FilePasteWireProtocol.num(decProg, "chunkSeq", -1)).isEqualTo(2);
    Assertions.assertThat(FilePasteWireProtocol.bool(decProg, "fellBackFromCwd")).isTrue();

    String nullSeqAck = FilePasteWireProtocol.encodeAck(
        "tx_9", "b9", FilePasteWireProtocol.PHASE_COMMITTED, "/tmp/x", "/tmp/x", 10L, "a".repeat(64), true, false, null);
    Assertions.assertThat(nullSeqAck).doesNotContain("chunkSeq");

    Assertions.assertThatIllegalArgumentException().isThrownBy(() ->
        FilePasteWireProtocol.encodeAck(
            "tx_9", "b9", FilePasteWireProtocol.PHASE_PROGRESS, "", "", 64L, "", false, false, -1));
  }
}

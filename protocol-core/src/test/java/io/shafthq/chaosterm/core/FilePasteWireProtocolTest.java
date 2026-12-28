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
}

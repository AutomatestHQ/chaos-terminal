package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class FilePasteWireProtocolTest {
  @Test
  public void wsEnvelopeRoundTripsFilePasteChunkFrameUnderOneMibCap() {
    byte[] raw = new byte[FilePasteWireProtocol.DEFAULT_CHUNK_BYTES];
    for (int i = 0; i < raw.length; i++) raw[i] = (byte) (i & 0xFF);
    String ctrl = FilePasteWireProtocol.encodeChunk("tx_01", 3, raw.length);
    String wire = WsEnvelopeCodec.encode(WsEnvelope.filePaste("r1", "s1", ctrl, Base64.getEncoder().encodeToString(raw)));
    Assert.assertTrue(wire.getBytes(StandardCharsets.UTF_8).length < 1024 * 1024);
    WsEnvelope dec = WsEnvelopeCodec.decode(wire);
    Assert.assertEquals(dec.type(), WsEnvelope.TYPE_FILE_PASTE);
    Assert.assertEquals(dec.decodeDataBytes(), raw);
    Map<String, Object> m = FilePasteWireProtocol.decodeControl(dec.data());
    Assert.assertEquals(FilePasteWireProtocol.num(m, "chunkSeq", -1), 3);
  }

  @Test
  public void sanitizeBasenameAndShellFormattingProtectAgainstTraversalAndBreakout() {
    Assert.assertEquals(FilePasteWireProtocol.sanitizeBasename("../../etc/Screenshot (1).png", "image/png", 0, "t"), "Screenshot (1).png");
    Assert.assertEquals(FilePasteWireProtocol.sanitizeBasename("\u001B[201~breakout.png", "image/png", 0, "t"), "[201~breakout.png");
    Assert.assertEquals(FilePasteWireProtocol.sanitizeBasename("صورة 2026.webp", "image/webp", 0, "t"), "صورة 2026.webp");
    Assert.assertEquals(FilePasteWireProtocol.sanitizeBasename("CON.png", "image/png", 0, "t"), "file-CON.png");
    Assert.assertEquals(FilePasteWireProtocol.sanitizeBasename("", "image/png", 0, "20261223"), "paste-20261223-1.png");
    String clean = "/var/tmp/chaosterm-paste-1000/s1/b1/shot.png";
    String tricky = "/var/tmp/chaosterm-paste-1000/s1/b1/My 'Shot' $(id).png";
    Assert.assertEquals(FilePasteWireProtocol.formatBatchInjectionPayload(Arrays.asList(clean, tricky), true, false),
        "\u001B[200~" + clean + " '/var/tmp/chaosterm-paste-1000/s1/b1/My '\\''Shot'\\'' $(id).png' \u001B[201~");
  }

  @Test
  public void windowsQuotingAndIllegalFilenameCharsPreventInjectionAndInvalidPath() {
    Assert.assertEquals(
        FilePasteWireProtocol.sanitizeBasename("Screenshot 14:30:00 <test>?.png", "image/png", 0, "t"),
        "Screenshot 14_30_00 _test__.png");
    Assert.assertEquals(
        FilePasteWireProtocol.sanitizeBasename("CON .png", "image/png", 0, "t"),
        "file-CON .png");
    Assert.assertEquals(
        FilePasteWireProtocol.formatTerminalPathToken("C:\\Users\\dev\\shot$(calc) '1'.png", true),
        "'C:\\Users\\dev\\shot$(calc) ''1''.png'");
    String longStem = "a".repeat(230) + "....";
    String sanitized = FilePasteWireProtocol.sanitizeBasename(longStem, "application/octet-stream", 0, "t");
    Assert.assertTrue(sanitized.getBytes(StandardCharsets.UTF_8).length <= FilePasteWireProtocol.MAX_BASENAME_UTF8_BYTES);
    Assert.assertFalse(sanitized.endsWith("."));
    Assert.assertFalse(sanitized.endsWith(" "));
  }
}

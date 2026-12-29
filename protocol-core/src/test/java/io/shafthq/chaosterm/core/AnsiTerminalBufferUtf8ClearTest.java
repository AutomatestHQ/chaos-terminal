package io.shafthq.chaosterm.core;

import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class AnsiTerminalBufferUtf8ClearTest {

    @Test
    public void clearPendingUtf8BytesClearsPartialLeadBytesAndAvoidsReplacementChar() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 24, 100);
        Assertions.assertThat(buf.clearPendingUtf8Bytes()).isFalse();

        // First two bytes of UTF-8 Euro sign (U+20AC: 0xE2 0x82 0xAC)
        buf.feedBytes(new byte[]{(byte) 0xE2, (byte) 0x82});
        Assertions.assertThat(buf.clearPendingUtf8Bytes()).isTrue();
        Assertions.assertThat(buf.clearPendingUtf8Bytes()).isFalse();

        buf.feedBytes(new byte[]{'a'});
        String line = buf.snapshotLines().get(0).plainText();
        Assertions.assertThat(line).isEqualTo("a");
        Assertions.assertThat(line).doesNotContain("\uFFFD");
    }
}

// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import org.testng.annotations.Test;

public final class McpInterruptCheckpointAndBreakerHudFrameTest {

    @Test
    public void rendersNormalNarrowAndSanitizedHudStrips() {
        String normal = McpInterruptCheckpointAndBreakerHudFrame.renderHudStrip(
                80, "thr-1", "step-2", "int-3", "SYNC", "CLOSED", 4);
        assertThat(normal.length()).isLessThanOrEqualTo(80);
        assertThat(normal)
                .isEqualTo("AMX[thr-1|step-2|int=int-3|dur=SYNC|cb=CLOSED|pool=4]");

        String narrow = McpInterruptCheckpointAndBreakerHudFrame.renderHudStrip(
                28, "thread-long", "step-99", "interrupt-7", "ASYNC", "HALF_OPEN", 12);
        assertThat(narrow).hasSize(28).endsWith("...");

        String dirty = McpInterruptCheckpointAndBreakerHudFrame.renderHudStrip(
                120,
                "t\u001B[31m\u001B]52;c;AAAA\u001B[31m\u0007\u001BP+q\u0007544e\u001B\\\u0090x\u0007y\u009C\u202E\u2028\u2029\u200B\u200C\uDB40\uDC01\u2728\u2705\u26A01",
                "a\nb\rc",
                "   ",
                null,
                "\u2726\u2727\u2B50\u274COPEN",
                0);
        assertThat(dirty)
                .isEqualTo("AMX[t1|a b c|int=-|dur=-|cb=OPEN|pool=0]")
                .doesNotContain("\u001B", "AAAA", "544e", "\u202E", "\u2028", "\u2029", "\u200B", "\u2728", "\u2705", "\u26A0");

        String zwjBound = McpInterruptCheckpointAndBreakerHudFrame.renderHudStrip(
                20, "123456789012\uD83D\uDE00\u200D", "s", "i", "d", "CLOSED", 1);
        assertThat(zwjBound).endsWith("...");
        String prefix = zwjBound.substring(0, zwjBound.length() - 3);
        assertThat(prefix.endsWith("\u200D")).isFalse();
        assertThat(Character.isHighSurrogate(prefix.charAt(prefix.length() - 1))).isFalse();

        assertThatThrownBy(() -> McpInterruptCheckpointAndBreakerHudFrame.renderHudStrip(
                80, "t", "s", "i", "d", "CLOSED", -1))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    public void exposesCaliberPaletteConstantsWithoutLegacyBlue() {
        assertThat(McpInterruptCheckpointAndBreakerHudFrame.CALIBER_BG_DARK).isEqualTo("#0F172A");
        assertThat(McpInterruptCheckpointAndBreakerHudFrame.CALIBER_VOXEL_DARK).isEqualTo("#3C8527");
        assertThat(McpInterruptCheckpointAndBreakerHudFrame.CALIBER_VOXEL_LIGHT).isEqualTo("#4ADE32");
        assertThat(McpInterruptCheckpointAndBreakerHudFrame.CALIBER_ALERT_RED).isEqualTo("#C4162A");
        assertThat(McpInterruptCheckpointAndBreakerHudFrame.CALIBER_SIGNAL_CYAN).isEqualTo("#61D4FF");

        String legacyHex = String.format(Locale.ROOT, "#%06x", (0x005 << 12) | 0x596);
        assertThat((McpInterruptCheckpointAndBreakerHudFrame.CALIBER_BG_DARK
                + McpInterruptCheckpointAndBreakerHudFrame.CALIBER_VOXEL_DARK
                + McpInterruptCheckpointAndBreakerHudFrame.CALIBER_VOXEL_LIGHT
                + McpInterruptCheckpointAndBreakerHudFrame.CALIBER_ALERT_RED
                + McpInterruptCheckpointAndBreakerHudFrame.CALIBER_SIGNAL_CYAN).toLowerCase(Locale.ROOT))
                .doesNotContain(legacyHex);
    }

    @Test
    public void truncatesAsciiAndMultibytePayloadsAtCodePointBoundary() {
        assertThat(McpInterruptCheckpointAndBreakerHudFrame.truncatePayload(null)).isEmpty();
        assertThat(McpInterruptCheckpointAndBreakerHudFrame.truncatePayload("ok")).isEqualTo("ok");

        String ascii = McpInterruptCheckpointAndBreakerHudFrame.truncatePayload("x".repeat(300_000));
        assertThat(ascii.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(McpInterruptCheckpointAndBreakerHudFrame.MAX_PRETTY_PRINT_BYTES);
        assertThat(ascii).endsWith("...[TRUNCATED_256KIB]");

        String cjk = McpInterruptCheckpointAndBreakerHudFrame.truncatePayload("\u4E2D".repeat(100_000));
        assertThat(cjk.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(McpInterruptCheckpointAndBreakerHudFrame.MAX_PRETTY_PRINT_BYTES);
        assertThat(cjk).endsWith("...[TRUNCATED_256KIB]").doesNotContain("\uFFFD");
    }

    @Test
    public void managesProcessGroupsAndSessionAuthCache() {
        McpInterruptCheckpointAndBreakerHudFrame frame = new McpInterruptCheckpointAndBreakerHudFrame();
        assertThatThrownBy(() -> frame.registerProcessGroup(0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> frame.registerProcessGroup(-5))
                .isInstanceOf(IllegalArgumentException.class);

        frame.registerProcessGroup(101);
        frame.registerProcessGroup(202);
        frame.registerProcessGroup(202);
        assertThat(frame.activeProcessGroupCount()).isEqualTo(2);
        assertThat(frame.reapAllProcessGroups()).isEqualTo(2);
        assertThat(frame.activeProcessGroupCount()).isZero();
        assertThat(frame.reapAllProcessGroups()).isZero();

        assertThatThrownBy(() -> frame.cacheSessionAuth(" ", "hash"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> frame.cacheSessionAuth("s1", ""))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(frame.isSessionAuthorized("s1")).isFalse();
        assertThat(frame.isSessionAuthorized(null)).isFalse();

        frame.cacheSessionAuth("s1", "sha256:abc");
        assertThat(frame.isSessionAuthorized("s1")).isTrue();
        frame.revokeSession("s1");
        assertThat(frame.isSessionAuthorized("s1")).isFalse();
        frame.revokeSession(null);
    }
}

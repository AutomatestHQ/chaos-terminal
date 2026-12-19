package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.ClockSkewValidator.NonceReplayCache;
import io.shafthq.chaosterm.core.ClockSkewValidator.NonceReplayCache.Verdict;
import io.shafthq.chaosterm.core.ModifierStateMachine.Chord;
import io.shafthq.chaosterm.core.ModifierStateMachine.Modifier;
import io.shafthq.chaosterm.core.ModifierStateMachine.State;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Direct focused boundary unit tests for {@link ClockSkewValidator}, {@link MacNormalizer},
 * {@link ModifierStateMachine}, and {@link TerminalAgentPatterns}.
 */
public final class CoreBoundaryUnitsTest {

    @Test
    public void clockSkewValidator_asymmetricBoundsOverflowAndNonceCacheEdges() {
        // Negative bounds fail closed
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> ClockSkewValidator.isWithinWindow(1_000L, 1_000L, -1L, 0L));
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> ClockSkewValidator.isWithinWindow(1_000L, 1_000L, 0L, -1L));

        // Asymmetric inclusive boundaries
        Assert.assertTrue(ClockSkewValidator.isWithinWindow(1_000L, 900L, 100L, 50L));
        Assert.assertFalse(ClockSkewValidator.isWithinWindow(1_000L, 899L, 100L, 50L));
        Assert.assertTrue(ClockSkewValidator.isWithinWindow(1_000L, 1_050L, 100L, 50L));
        Assert.assertFalse(ClockSkewValidator.isWithinWindow(1_000L, 1_051L, 100L, 50L));

        // Clamping at Long.MIN_VALUE and Long.MAX_VALUE without signed wraparound
        Assert.assertTrue(ClockSkewValidator.isWithinWindow(Long.MIN_VALUE, Long.MIN_VALUE, 10_000L, 0L));
        Assert.assertFalse(ClockSkewValidator.isWithinWindow(Long.MIN_VALUE, Long.MIN_VALUE + 1L, 10_000L, 0L));
        Assert.assertTrue(ClockSkewValidator.isWithinWindow(Long.MAX_VALUE, Long.MAX_VALUE, 0L, 10_000L));
        Assert.assertFalse(ClockSkewValidator.isWithinWindow(Long.MAX_VALUE, Long.MAX_VALUE - 1L, 0L, 10_000L));

        // NonceReplayCache constructor bounds
        Assert.expectThrows(IllegalArgumentException.class, () -> new NonceReplayCache(0, 1_000L));
        Assert.expectThrows(IllegalArgumentException.class, () -> new NonceReplayCache(-5, 1_000L));
        Assert.expectThrows(IllegalArgumentException.class, () -> new NonceReplayCache(4, 0L));
        Assert.expectThrows(IllegalArgumentException.class, () -> new NonceReplayCache(4, -10L));

        // Validation, minHexChars floor, exact expiry boundary, Long.MAX_VALUE clamp, and clear()
        NonceReplayCache cache = new NonceReplayCache(2, 5_000L);
        Assert.assertEquals(cache.recordIfFresh(null, 1_000L, 1), Verdict.INVALID_NONCE);
        Assert.assertEquals(cache.recordIfFresh("   ", 1_000L, 1), Verdict.INVALID_NONCE);
        Assert.assertEquals(cache.recordIfFresh("a".repeat(513), 1_000L, 1), Verdict.INVALID_NONCE);
        Assert.assertEquals(cache.recordIfFresh("0g", 1_000L, 1), Verdict.INVALID_NONCE);

        Assert.assertEquals(cache.recordIfFresh("  AB  ", 1_000L, 0), Verdict.ACCEPTED);
        Assert.assertEquals(cache.recordIfFresh("ab", 5_999L, 2), Verdict.REPLAYED);
        // Exact expiry (expiry == nowMs) allows reuse
        Assert.assertEquals(cache.recordIfFresh("ab", 6_000L, 2), Verdict.ACCEPTED);

        // Overflow clamp on expiry computation near Long.MAX_VALUE
        Assert.assertEquals(cache.recordIfFresh("cd", Long.MAX_VALUE - 10L, 2), Verdict.ACCEPTED);
        Assert.assertEquals(cache.size(), 2);
        // CACHE_FULL when maxTrackedNonces live entries have not expired
        Assert.assertEquals(cache.recordIfFresh("ef", 6_500L, 2), Verdict.CACHE_FULL);
        // Next lookup at full capacity lazily prunes expired "ab" before checking "cd"
        Assert.assertEquals(cache.recordIfFresh("cd", Long.MAX_VALUE - 1L, 2), Verdict.REPLAYED);
        Assert.assertEquals(cache.size(), 1);

        cache.clear();
        Assert.assertEquals(cache.size(), 0);
        Assert.assertEquals(cache.recordIfFresh("cd", Long.MAX_VALUE - 1L, 2), Verdict.ACCEPTED);
    }

    @Test
    public void macNormalizer_bareBsdBytesAndReservedHelperBoundaries() {
        // normalize(String) accepts standard uniform colon/hyphen and bare 12-hex, rejects mixed separators
        Assert.assertEquals(MacNormalizer.normalize("A4B1C2D3E4F5"), "a4:b1:c2:d3:e4:f5");
        Assert.assertEquals(MacNormalizer.normalize("  A4-B1-C2-D3-E4-F5 "), "a4:b1:c2:d3:e4:f5");
        for (String bad : List.of("", "a4:b1-c2:d3-e4:f5", "a4b1c2d3e4", "a4b1c2d3e4f500", "g4b1c2d3e4f5", "000000000000", "ffffffffffff", "020000000000")) {
            Assert.expectThrows(IllegalArgumentException.class, () -> MacNormalizer.normalize(bad));
        }
        Assert.expectThrows(IllegalArgumentException.class, () -> MacNormalizer.normalize(null));

        // normalizeBsdOrStandard(String)
        Assert.assertEquals(MacNormalizer.normalizeBsdOrStandard("24:fc:e5:4:5:6"), "24:fc:e5:04:05:06");
        Assert.assertEquals(MacNormalizer.normalizeBsdOrStandard("24-FC-E5-A-B-c"), "24:fc:e5:0a:0b:0c");
        Assert.assertEquals(MacNormalizer.normalizeBsdOrStandard("24:fc:e5:04:05:06"), "24:fc:e5:04:05:06");
        for (String bad : List.of("", "   ", "24fce5040506", "24:fc-e5:4:5:6", "24:fc:e5:4:5", "24:fc:e5:4:5:6:7", "24:fc:e5:123:5:6", "24:fc:e5::5:6", "24:fc:e5:z:5:6", "0:0:0:0:0:0", "ff:ff:ff:ff:ff:ff", "2:0:0:0:0:0")) {
            Assert.expectThrows(IllegalArgumentException.class, () -> MacNormalizer.normalizeBsdOrStandard(bad));
        }
        Assert.expectThrows(IllegalArgumentException.class, () -> MacNormalizer.normalizeBsdOrStandard(null));

        // normalizeBytes(byte[])
        Assert.assertEquals(
                MacNormalizer.normalizeBytes(new byte[]{(byte) 0xA4, 0x0B, (byte) 0xC2, 0x00, 0x11, (byte) 0xFF}),
                "a4:0b:c2:00:11:ff");
        Assert.expectThrows(IllegalArgumentException.class, () -> MacNormalizer.normalizeBytes(null));
        Assert.expectThrows(IllegalArgumentException.class, () -> MacNormalizer.normalizeBytes(new byte[5]));
        Assert.expectThrows(IllegalArgumentException.class, () -> MacNormalizer.normalizeBytes(new byte[7]));
        Assert.expectThrows(IllegalArgumentException.class, () -> MacNormalizer.normalizeBytes(new byte[6]));
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> MacNormalizer.normalizeBytes(new byte[]{-1, -1, -1, -1, -1, -1}));
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> MacNormalizer.normalizeBytes(new byte[]{0x02, 0, 0, 0, 0, 0}));

        // isZeroOrBroadcast(String)
        Assert.assertTrue(MacNormalizer.isZeroOrBroadcast(null));
        Assert.assertTrue(MacNormalizer.isZeroOrBroadcast("00-00-00-00-00-00"));
        Assert.assertTrue(MacNormalizer.isZeroOrBroadcast("  FF:FF:FF:FF:FF:FF "));
        Assert.assertTrue(MacNormalizer.isZeroOrBroadcast("02-00-00-00-00-00"));
        Assert.assertFalse(MacNormalizer.isZeroOrBroadcast("a4:b1:c2:d3:e4:f5"));
    }

    @Test
    public void modifierStateMachine_nullGuardsClockJumpListenerSuppressionAndChordParams() {
        Assert.assertEquals(ModifierStateMachine.DOUBLE_TAP_LOCK_WINDOW_MS, 320L);
        Assert.assertEquals(ModifierStateMachine.LONG_PRESS_LOCK_THRESHOLD_MS, 350L);

        // Null clock falls back cleanly to monotonic system clock
        ModifierStateMachine fallback = new ModifierStateMachine(null);
        Assert.assertEquals(fallback.onTap(Modifier.CTRL), State.LATCHED);
        fallback.clearAll();
        Assert.assertFalse(fallback.hasAnyActive());

        AtomicLong clock = new AtomicLong(5_000L);
        ModifierStateMachine sm = new ModifierStateMachine(clock::get);
        AtomicInteger notifications = new AtomicInteger(0);
        sm.setListener((c, a, s) -> notifications.incrementAndGet());

        // Null modifier arguments fail fast
        Assert.expectThrows(NullPointerException.class, () -> sm.stateOf(null));
        Assert.expectThrows(NullPointerException.class, () -> sm.onTap(null));
        Assert.expectThrows(NullPointerException.class, () -> sm.onLongPress(null));

        // No-op clears must not fire listener
        sm.clearLatchedOnly();
        sm.clearAll();
        Assert.assertEquals(notifications.get(), 0);

        // Backward clock jump (elapsed < 0) unlatches to OFF instead of erroneously locking
        Assert.assertEquals(sm.onTap(Modifier.CTRL), State.LATCHED);
        clock.set(4_999L);
        Assert.assertEquals(sm.onTap(Modifier.CTRL), State.OFF);
        Assert.assertEquals(notifications.get(), 2);

        // Clearing listener stops further callbacks
        sm.setListener(null);
        Assert.assertEquals(sm.onTap(Modifier.ALT), State.LATCHED);
        Assert.assertEquals(notifications.get(), 2);

        // Exact 320ms inclusive double-tap lock boundary vs 321ms unlock boundary
        sm.clearAll();
        clock.set(10_000L);
        Assert.assertEquals(sm.onTap(Modifier.CTRL), State.LATCHED);
        clock.set(10_320L);
        Assert.assertEquals(sm.onTap(Modifier.CTRL), State.LOCKED);
        Assert.assertEquals(sm.onTap(Modifier.CTRL), State.OFF);

        clock.set(11_000L);
        Assert.assertEquals(sm.onTap(Modifier.SHIFT), State.LATCHED);
        clock.set(11_321L);
        Assert.assertEquals(sm.onTap(Modifier.SHIFT), State.OFF);

        // onLongPress locks immediately and survives consumeForKeyDispatch while latched ALT clears
        Assert.assertEquals(sm.onLongPress(Modifier.CTRL), State.LOCKED);
        Assert.assertEquals(sm.onTap(Modifier.ALT), State.LATCHED);
        Chord dispatched = sm.consumeForKeyDispatch();
        Assert.assertEquals(dispatched, new Chord(true, true, false));
        Assert.assertEquals(sm.stateOf(Modifier.CTRL), State.LOCKED);
        Assert.assertEquals(sm.stateOf(Modifier.ALT), State.OFF);

        // Exhaustive Chord helper flags & xterm modifier parameter (1..8)
        for (int mask = 0; mask < 8; mask++) {
            boolean shift = (mask & 1) != 0;
            boolean alt = (mask & 2) != 0;
            boolean ctrl = (mask & 4) != 0;
            Chord ch = new Chord(ctrl, alt, shift);
            Assert.assertEquals(ch.anyActive(), mask != 0);
            Assert.assertEquals(ch.ctrlOrAltActive(), ctrl || alt);
            Assert.assertEquals(ch.xtermModParam(), 1 + mask);
        }
    }

    @Test
    public void terminalAgentPatterns_stripAnsiAndContractionGuard() {
        String raw = "\u001B[31mHello\u001B[0m \u001B]0;title\u0007World\u001BP1$r\u001B\\!\u009B1m";
        Assert.assertEquals(TerminalAgentPatterns.stripAnsiSequences(raw), "Hello World!");
        Assert.assertEquals(TerminalAgentPatterns.stripAnsiSequences(null), "");
        Assert.assertEquals(TerminalAgentPatterns.stripAnsiSequences(""), "");
        // Plain text fast path returns identical value
        String plain = "don't stop 'quoted'";
        Assert.assertSame(TerminalAgentPatterns.stripAnsiSequences(plain), plain);
        // RETRO-CARBON-03: Contraction preserved while standalone single-quoted span stripped
        String cleaned =
                TerminalAgentPatterns.INLINE_CODE_OR_DOUBLE_QUOTED_SPAN.matcher(plain).replaceAll("");
        Assert.assertEquals(cleaned, "don't stop ");
    }
}

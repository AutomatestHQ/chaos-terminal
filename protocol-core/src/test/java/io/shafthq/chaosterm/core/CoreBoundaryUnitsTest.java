package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.ClockSkewValidator.NonceReplayCache;
import io.shafthq.chaosterm.core.ClockSkewValidator.NonceReplayCache.Verdict;
import io.shafthq.chaosterm.core.ModifierStateMachine.Chord;
import io.shafthq.chaosterm.core.ModifierStateMachine.Modifier;
import io.shafthq.chaosterm.core.ModifierStateMachine.State;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Direct focused boundary unit tests for {@link ClockSkewValidator}, {@link MacNormalizer},
 * {@link ModifierStateMachine}, and {@link TerminalAgentPatterns}.
 */
public final class CoreBoundaryUnitsTest {

    @Test
    public void clockSkewValidator_asymmetricBoundsOverflowAndNonceCacheEdges() {
        // Negative bounds fail closed
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ClockSkewValidator.isWithinWindow(1_000L, 1_000L, -1L, 0L)).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> ClockSkewValidator.isWithinWindow(1_000L, 1_000L, 0L, -1L)).actual();

        // Asymmetric inclusive boundaries
        Assertions.assertThat(ClockSkewValidator.isWithinWindow(1_000L, 900L, 100L, 50L)).isTrue();
        Assertions.assertThat(ClockSkewValidator.isWithinWindow(1_000L, 899L, 100L, 50L)).isFalse();
        Assertions.assertThat(ClockSkewValidator.isWithinWindow(1_000L, 1_050L, 100L, 50L)).isTrue();
        Assertions.assertThat(ClockSkewValidator.isWithinWindow(1_000L, 1_051L, 100L, 50L)).isFalse();

        // Clamping at Long.MIN_VALUE and Long.MAX_VALUE without signed wraparound
        Assertions.assertThat(ClockSkewValidator.isWithinWindow(Long.MIN_VALUE, Long.MIN_VALUE, 10_000L, 0L)).isTrue();
        Assertions.assertThat(ClockSkewValidator.isWithinWindow(Long.MIN_VALUE, Long.MIN_VALUE + 1L, 10_000L, 0L)).isFalse();
        Assertions.assertThat(ClockSkewValidator.isWithinWindow(Long.MAX_VALUE, Long.MAX_VALUE, 0L, 10_000L)).isTrue();
        Assertions.assertThat(ClockSkewValidator.isWithinWindow(Long.MAX_VALUE, Long.MAX_VALUE - 1L, 0L, 10_000L)).isFalse();

        // NonceReplayCache constructor bounds
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new NonceReplayCache(0, 1_000L)).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new NonceReplayCache(-5, 1_000L)).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new NonceReplayCache(4, 0L)).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new NonceReplayCache(4, -10L)).actual();

        // Validation, minHexChars floor, exact expiry boundary, Long.MAX_VALUE clamp, and clear()
        NonceReplayCache cache = new NonceReplayCache(2, 5_000L);
        Assertions.assertThat(cache.recordIfFresh(null, 1_000L, 1)).isEqualTo(Verdict.INVALID_NONCE);
        Assertions.assertThat(cache.recordIfFresh("   ", 1_000L, 1)).isEqualTo(Verdict.INVALID_NONCE);
        Assertions.assertThat(cache.recordIfFresh("a".repeat(513), 1_000L, 1)).isEqualTo(Verdict.INVALID_NONCE);
        Assertions.assertThat(cache.recordIfFresh("0g", 1_000L, 1)).isEqualTo(Verdict.INVALID_NONCE);

        Assertions.assertThat(cache.recordIfFresh("  AB  ", 1_000L, 0)).isEqualTo(Verdict.ACCEPTED);
        Assertions.assertThat(cache.recordIfFresh("ab", 5_999L, 2)).isEqualTo(Verdict.REPLAYED);
        // Exact expiry (expiry == nowMs) allows reuse
        Assertions.assertThat(cache.recordIfFresh("ab", 6_000L, 2)).isEqualTo(Verdict.ACCEPTED);

        // Overflow clamp on expiry computation near Long.MAX_VALUE
        Assertions.assertThat(cache.recordIfFresh("cd", Long.MAX_VALUE - 10L, 2)).isEqualTo(Verdict.ACCEPTED);
        Assertions.assertThat(cache.size()).isEqualTo(2);
        // CACHE_FULL when maxTrackedNonces live entries have not expired
        Assertions.assertThat(cache.recordIfFresh("ef", 6_500L, 2)).isEqualTo(Verdict.CACHE_FULL);
        // Next lookup at full capacity lazily prunes expired "ab" before checking "cd"
        Assertions.assertThat(cache.recordIfFresh("cd", Long.MAX_VALUE - 1L, 2)).isEqualTo(Verdict.REPLAYED);
        Assertions.assertThat(cache.size()).isEqualTo(1);

        cache.clear();
        Assertions.assertThat(cache.size()).isEqualTo(0);
        Assertions.assertThat(cache.recordIfFresh("cd", Long.MAX_VALUE - 1L, 2)).isEqualTo(Verdict.ACCEPTED);
    }

    @Test
    public void macNormalizer_bareBsdBytesAndReservedHelperBoundaries() {
        // normalize(String) accepts standard uniform colon/hyphen and bare 12-hex, rejects mixed separators
        Assertions.assertThat(MacNormalizer.normalize("A4B1C2D3E4F5")).isEqualTo("a4:b1:c2:d3:e4:f5");
        Assertions.assertThat(MacNormalizer.normalize("  A4-B1-C2-D3-E4-F5 ")).isEqualTo("a4:b1:c2:d3:e4:f5");
        for (String bad : List.of("", "a4:b1-c2:d3-e4:f5", "a4b1c2d3e4", "a4b1c2d3e4f500", "g4b1c2d3e4f5", "000000000000", "ffffffffffff", "020000000000")) {
            Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacNormalizer.normalize(bad)).actual();
        }
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacNormalizer.normalize(null)).actual();

        // normalizeBsdOrStandard(String)
        Assertions.assertThat(MacNormalizer.normalizeBsdOrStandard("24:fc:e5:4:5:6")).isEqualTo("24:fc:e5:04:05:06");
        Assertions.assertThat(MacNormalizer.normalizeBsdOrStandard("24-FC-E5-A-B-c")).isEqualTo("24:fc:e5:0a:0b:0c");
        Assertions.assertThat(MacNormalizer.normalizeBsdOrStandard("24:fc:e5:04:05:06")).isEqualTo("24:fc:e5:04:05:06");
        for (String bad : List.of("", "   ", "24fce5040506", "24:fc-e5:4:5:6", "24:fc:e5:4:5", "24:fc:e5:4:5:6:7", "24:fc:e5:123:5:6", "24:fc:e5::5:6", "24:fc:e5:z:5:6", "0:0:0:0:0:0", "ff:ff:ff:ff:ff:ff", "2:0:0:0:0:0")) {
            Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacNormalizer.normalizeBsdOrStandard(bad)).actual();
        }
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacNormalizer.normalizeBsdOrStandard(null)).actual();

        // normalizeBytes(byte[])
        Assertions.assertThat(MacNormalizer.normalizeBytes(new byte[]{(byte) 0xA4, 0x0B, (byte) 0xC2, 0x00, 0x11, (byte) 0xFF})).isEqualTo("a4:0b:c2:00:11:ff");
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacNormalizer.normalizeBytes(null)).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacNormalizer.normalizeBytes(new byte[5])).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacNormalizer.normalizeBytes(new byte[7])).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacNormalizer.normalizeBytes(new byte[6])).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacNormalizer.normalizeBytes(new byte[]{-1, -1, -1, -1, -1, -1})).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacNormalizer.normalizeBytes(new byte[]{0x02, 0, 0, 0, 0, 0})).actual();

        // isZeroOrBroadcast(String)
        Assertions.assertThat(MacNormalizer.isZeroOrBroadcast(null)).isTrue();
        Assertions.assertThat(MacNormalizer.isZeroOrBroadcast("00-00-00-00-00-00")).isTrue();
        Assertions.assertThat(MacNormalizer.isZeroOrBroadcast("  FF:FF:FF:FF:FF:FF ")).isTrue();
        Assertions.assertThat(MacNormalizer.isZeroOrBroadcast("02-00-00-00-00-00")).isTrue();
        Assertions.assertThat(MacNormalizer.isZeroOrBroadcast("a4:b1:c2:d3:e4:f5")).isFalse();
    }

    @Test
    public void modifierStateMachine_nullGuardsClockJumpListenerSuppressionAndChordParams() {
        Assertions.assertThat(ModifierStateMachine.DOUBLE_TAP_LOCK_WINDOW_MS).isEqualTo(320L);
        Assertions.assertThat(ModifierStateMachine.LONG_PRESS_LOCK_THRESHOLD_MS).isEqualTo(350L);

        // Null clock falls back cleanly to monotonic system clock
        ModifierStateMachine fallback = new ModifierStateMachine(null);
        Assertions.assertThat(fallback.onTap(Modifier.CTRL)).isEqualTo(State.LATCHED);
        fallback.clearAll();
        Assertions.assertThat(fallback.hasAnyActive()).isFalse();

        AtomicLong clock = new AtomicLong(5_000L);
        ModifierStateMachine sm = new ModifierStateMachine(clock::get);
        AtomicInteger notifications = new AtomicInteger(0);
        sm.setListener((c, a, s) -> notifications.incrementAndGet());

        // Null modifier arguments fail fast
        Assertions.assertThatExceptionOfType(NullPointerException.class).isThrownBy(() -> sm.stateOf(null)).actual();
        Assertions.assertThatExceptionOfType(NullPointerException.class).isThrownBy(() -> sm.onTap(null)).actual();
        Assertions.assertThatExceptionOfType(NullPointerException.class).isThrownBy(() -> sm.onLongPress(null)).actual();

        // No-op clears must not fire listener
        sm.clearLatchedOnly();
        sm.clearAll();
        Assertions.assertThat(notifications.get()).isEqualTo(0);

        // Backward clock jump (elapsed < 0) unlatches to OFF instead of erroneously locking
        Assertions.assertThat(sm.onTap(Modifier.CTRL)).isEqualTo(State.LATCHED);
        clock.set(4_999L);
        Assertions.assertThat(sm.onTap(Modifier.CTRL)).isEqualTo(State.OFF);
        Assertions.assertThat(notifications.get()).isEqualTo(2);

        // Clearing listener stops further callbacks
        sm.setListener(null);
        Assertions.assertThat(sm.onTap(Modifier.ALT)).isEqualTo(State.LATCHED);
        Assertions.assertThat(notifications.get()).isEqualTo(2);

        // Exact 320ms inclusive double-tap lock boundary vs 321ms unlock boundary
        sm.clearAll();
        clock.set(10_000L);
        Assertions.assertThat(sm.onTap(Modifier.CTRL)).isEqualTo(State.LATCHED);
        clock.set(10_320L);
        Assertions.assertThat(sm.onTap(Modifier.CTRL)).isEqualTo(State.LOCKED);
        Assertions.assertThat(sm.onTap(Modifier.CTRL)).isEqualTo(State.OFF);

        clock.set(11_000L);
        Assertions.assertThat(sm.onTap(Modifier.SHIFT)).isEqualTo(State.LATCHED);
        clock.set(11_321L);
        Assertions.assertThat(sm.onTap(Modifier.SHIFT)).isEqualTo(State.OFF);

        // onLongPress locks immediately and survives consumeForKeyDispatch while latched ALT clears
        Assertions.assertThat(sm.onLongPress(Modifier.CTRL)).isEqualTo(State.LOCKED);
        Assertions.assertThat(sm.onTap(Modifier.ALT)).isEqualTo(State.LATCHED);
        Chord dispatched = sm.consumeForKeyDispatch();
        Assertions.assertThat(dispatched).isEqualTo(new Chord(true, true, false));
        Assertions.assertThat(sm.stateOf(Modifier.CTRL)).isEqualTo(State.LOCKED);
        Assertions.assertThat(sm.stateOf(Modifier.ALT)).isEqualTo(State.OFF);

        // Exhaustive Chord helper flags & xterm modifier parameter (1..8)
        for (int mask = 0; mask < 8; mask++) {
            boolean shift = (mask & 1) != 0;
            boolean alt = (mask & 2) != 0;
            boolean ctrl = (mask & 4) != 0;
            Chord ch = new Chord(ctrl, alt, shift);
            Assertions.assertThat(ch.anyActive()).isEqualTo(mask != 0);
            Assertions.assertThat(ch.ctrlOrAltActive()).isEqualTo(ctrl || alt);
            Assertions.assertThat(ch.xtermModParam()).isEqualTo(1 + mask);
        }
    }

    @Test
    public void terminalAgentPatterns_stripAnsiAndContractionGuard() {
        String raw = "\u001B[31mHello\u001B[0m \u001B]0;title\u0007World\u001BP1$r\u001B\\!\u009B1m";
        Assertions.assertThat(TerminalAgentPatterns.stripAnsiSequences(raw)).isEqualTo("Hello World!");
        Assertions.assertThat(TerminalAgentPatterns.stripAnsiSequences(null)).isEqualTo("");
        Assertions.assertThat(TerminalAgentPatterns.stripAnsiSequences("")).isEqualTo("");
        // Plain text fast path returns identical value
        String plain = "don't stop 'quoted'";
        Assertions.assertThat(TerminalAgentPatterns.stripAnsiSequences(plain)).isSameAs(plain);
        // RETRO-CARBON-03: Contraction preserved while standalone single-quoted span stripped
        String cleaned =
                TerminalAgentPatterns.INLINE_CODE_OR_DOUBLE_QUOTED_SPAN.matcher(plain).replaceAll("");
        Assertions.assertThat(cleaned).isEqualTo("don't stop ");
    }
}

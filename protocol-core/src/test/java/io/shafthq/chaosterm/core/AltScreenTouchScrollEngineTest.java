package io.shafthq.chaosterm.core;

import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class AltScreenTouchScrollEngineTest {

    @Test
    public void subSlopMovesAreNotCommittedAndFastSwipesEmitMultiTickBatches() {
        AltScreenTouchScrollEngine engine = new AltScreenTouchScrollEngine();
        engine.beginGesture(500f, -1, -1, 58, 36);
        Assertions.assertThat(engine.latchedCol1Based()).isEqualTo(29);
        Assertions.assertThat(engine.latchedRow1Based()).isEqualTo(18);

        AltScreenTouchScrollEngine.StepBatch subSlop = engine.onTouchMove(512f, 24f, 30f);
        Assertions.assertThat(subSlop.committed()).isFalse();
        Assertions.assertThat(subSlop.ticks()).isEqualTo(0);

        // Crossing slop (+24px) plus +95px excess at 30px/row -> 1 + 3 = 4 wheel-up ticks in 1 frame
        AltScreenTouchScrollEngine.StepBatch burst = engine.onTouchMove(619f, 24f, 30f);
        Assertions.assertThat(burst.committed()).isTrue();
        Assertions.assertThat(burst.scrollUp()).isTrue();
        Assertions.assertThat(burst.ticks()).isEqualTo(4);

        // Reverse drag (-65px) -> 2 wheel-down ticks preserving latched coordinates
        AltScreenTouchScrollEngine.StepBatch rev = engine.onTouchMove(554f, 24f, 30f);
        Assertions.assertThat(rev.committed()).isTrue();
        Assertions.assertThat(rev.scrollUp()).isFalse();
        Assertions.assertThat(rev.ticks()).isEqualTo(2);
        Assertions.assertThat(engine.latchedCol1Based()).isEqualTo(29);
        Assertions.assertThat(engine.latchedRow1Based()).isEqualTo(18);
    }

    @Test
    public void kineticFlingDeltasAccumulateSubStepPixelsCleanly() {
        AltScreenTouchScrollEngine engine = new AltScreenTouchScrollEngine();
        engine.beginGesture(400f, 12, 8, 58, 36);

        Assertions.assertThat(engine.onFlingDelta(14f, 28f).ticks()).isEqualTo(0);
        AltScreenTouchScrollEngine.StepBatch second = engine.onFlingDelta(16f, 28f);
        Assertions.assertThat(second.committed()).isTrue();
        Assertions.assertThat(second.scrollUp()).isTrue();
        Assertions.assertThat(second.ticks()).isEqualTo(1);

        // Per-frame cap guards TUI input buffer against synthetic 10,000px spike
        AltScreenTouchScrollEngine.StepBatch capped = engine.onFlingDelta(-5000f, 28f);
        Assertions.assertThat(capped.scrollUp()).isFalse();
        Assertions.assertThat(capped.ticks()).isEqualTo(AltScreenTouchScrollEngine.MAX_TICKS_PER_FRAME);
    }

    @Test
    public void alternateScrollFallbackAndBidirectionalGeometrySyncPredicate() {
        Assertions.assertThat(AltScreenTouchScrollEngine.encodeAlternateScrollFallback(true, false)).isEqualTo("\u001B[A");
        Assertions.assertThat(AltScreenTouchScrollEngine.encodeAlternateScrollFallback(true, true)).isEqualTo("\u001BOA");
        Assertions.assertThat(AltScreenTouchScrollEngine.encodeAlternateScrollFallback(false, false)).isEqualTo("\u001B[B");
        Assertions.assertThat(AltScreenTouchScrollEngine.encodeAlternateScrollFallback(false, true)).isEqualTo("\u001BOB");

        // Narrower (47x36 vs 58x36), shorter (58x30 vs 58x36), and wider (120x36 vs 58x36) all offer Sync PTY
        Assertions.assertThat(AltScreenTouchScrollEngine.shouldOfferPtyGeometrySync(47, 36, 58, 36)).isTrue();
        Assertions.assertThat(AltScreenTouchScrollEngine.shouldOfferPtyGeometrySync(58, 30, 58, 36)).isTrue();
        Assertions.assertThat(AltScreenTouchScrollEngine.shouldOfferPtyGeometrySync(120, 36, 58, 36)).isTrue();
        Assertions.assertThat(AltScreenTouchScrollEngine.shouldOfferPtyGeometrySync(58, 36, 58, 36)).isFalse();

        Assertions.assertThat(AltScreenTouchScrollEngine.containsSingleCellBoxOrBlockGlyph(
                        "\u2500\u2500\u2500 Grok 4.7 (xhigh) \u2500\u2500\u2518")).isTrue();
        Assertions.assertThat(AltScreenTouchScrollEngine.containsSingleCellBoxOrBlockGlyph("\u283F Responding...")).isTrue();
        Assertions.assertThat(AltScreenTouchScrollEngine.containsSingleCellBoxOrBlockGlyph(
                        "delete-code: WZVVZY (one use, 30 min)")).isFalse();

        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(58, 36, 100);
        Assertions.assertThat(buf.alternateScrollEnabled()).isFalse();
        buf.feedBytes("\u001B[?1007h".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        Assertions.assertThat(buf.alternateScrollEnabled()).isTrue();
        buf.feedBytes("\u001B[?1007l".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        Assertions.assertThat(buf.alternateScrollEnabled()).isFalse();
        buf.feedBytes("\u001B[?1007h\u001B[!p".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        Assertions.assertThat(buf.alternateScrollEnabled()).isFalse();
    }
}

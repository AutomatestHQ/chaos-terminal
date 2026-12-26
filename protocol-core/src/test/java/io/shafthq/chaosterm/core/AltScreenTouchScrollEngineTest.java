package io.shafthq.chaosterm.core;

import org.testng.Assert;
import org.testng.annotations.Test;

public final class AltScreenTouchScrollEngineTest {

    @Test
    public void subSlopMovesAreNotCommittedAndFastSwipesEmitMultiTickBatches() {
        AltScreenTouchScrollEngine engine = new AltScreenTouchScrollEngine();
        engine.beginGesture(500f, -1, -1, 58, 36);
        Assert.assertEquals(engine.latchedCol1Based(), 29);
        Assert.assertEquals(engine.latchedRow1Based(), 18);

        AltScreenTouchScrollEngine.StepBatch subSlop = engine.onTouchMove(512f, 24f, 30f);
        Assert.assertFalse(subSlop.committed());
        Assert.assertEquals(subSlop.ticks(), 0);

        // Crossing slop (+24px) plus +95px excess at 30px/row -> 1 + 3 = 4 wheel-up ticks in 1 frame
        AltScreenTouchScrollEngine.StepBatch burst = engine.onTouchMove(619f, 24f, 30f);
        Assert.assertTrue(burst.committed());
        Assert.assertTrue(burst.scrollUp());
        Assert.assertEquals(burst.ticks(), 4);

        // Reverse drag (-65px) -> 2 wheel-down ticks preserving latched coordinates
        AltScreenTouchScrollEngine.StepBatch rev = engine.onTouchMove(554f, 24f, 30f);
        Assert.assertTrue(rev.committed());
        Assert.assertFalse(rev.scrollUp());
        Assert.assertEquals(rev.ticks(), 2);
        Assert.assertEquals(engine.latchedCol1Based(), 29);
        Assert.assertEquals(engine.latchedRow1Based(), 18);
    }

    @Test
    public void kineticFlingDeltasAccumulateSubStepPixelsCleanly() {
        AltScreenTouchScrollEngine engine = new AltScreenTouchScrollEngine();
        engine.beginGesture(400f, 12, 8, 58, 36);

        Assert.assertEquals(engine.onFlingDelta(14f, 28f).ticks(), 0);
        AltScreenTouchScrollEngine.StepBatch second = engine.onFlingDelta(16f, 28f);
        Assert.assertTrue(second.committed());
        Assert.assertTrue(second.scrollUp());
        Assert.assertEquals(second.ticks(), 1);

        // Per-frame cap guards TUI input buffer against synthetic 10,000px spike
        AltScreenTouchScrollEngine.StepBatch capped = engine.onFlingDelta(-5000f, 28f);
        Assert.assertFalse(capped.scrollUp());
        Assert.assertEquals(capped.ticks(), AltScreenTouchScrollEngine.MAX_TICKS_PER_FRAME);
    }

    @Test
    public void alternateScrollFallbackAndBidirectionalGeometrySyncPredicate() {
        Assert.assertEquals(
                AltScreenTouchScrollEngine.encodeAlternateScrollFallback(true, false), "\u001B[A");
        Assert.assertEquals(
                AltScreenTouchScrollEngine.encodeAlternateScrollFallback(true, true), "\u001BOA");
        Assert.assertEquals(
                AltScreenTouchScrollEngine.encodeAlternateScrollFallback(false, false), "\u001B[B");
        Assert.assertEquals(
                AltScreenTouchScrollEngine.encodeAlternateScrollFallback(false, true), "\u001BOB");

        // Narrower (47x36 vs 58x36), shorter (58x30 vs 58x36), and wider (120x36 vs 58x36) all offer Sync PTY
        Assert.assertTrue(AltScreenTouchScrollEngine.shouldOfferPtyGeometrySync(47, 36, 58, 36));
        Assert.assertTrue(AltScreenTouchScrollEngine.shouldOfferPtyGeometrySync(58, 30, 58, 36));
        Assert.assertTrue(AltScreenTouchScrollEngine.shouldOfferPtyGeometrySync(120, 36, 58, 36));
        Assert.assertFalse(AltScreenTouchScrollEngine.shouldOfferPtyGeometrySync(58, 36, 58, 36));

        Assert.assertTrue(
                AltScreenTouchScrollEngine.containsSingleCellBoxOrBlockGlyph(
                        "\u2500\u2500\u2500 Grok 4.7 (xhigh) \u2500\u2500\u2518"));
        Assert.assertTrue(
                AltScreenTouchScrollEngine.containsSingleCellBoxOrBlockGlyph("\u283F Responding..."));
        Assert.assertFalse(
                AltScreenTouchScrollEngine.containsSingleCellBoxOrBlockGlyph(
                        "delete-code: WZVVZY (one use, 30 min)"));

        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(58, 36, 100);
        Assert.assertFalse(buf.alternateScrollEnabled());
        buf.feedBytes("\u001B[?1007h".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        Assert.assertTrue(buf.alternateScrollEnabled());
        buf.feedBytes("\u001B[?1007l".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        Assert.assertFalse(buf.alternateScrollEnabled());
        buf.feedBytes("\u001B[?1007h\u001B[!p".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        Assert.assertFalse(buf.alternateScrollEnabled());
    }
}

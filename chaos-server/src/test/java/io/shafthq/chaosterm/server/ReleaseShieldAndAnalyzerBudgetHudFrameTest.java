package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;

import org.testng.annotations.Test;

public final class ReleaseShieldAndAnalyzerBudgetHudFrameTest {

    @Test
    public void rendersExactShieldFormatAndPaletteConstants() {
        assertThat(ReleaseShieldAndAnalyzerBudgetHudFrame.render(2, 65, "OK", false, 80))
                .isEqualTo("[SHIELD exp=2 bud=65% pin=OK dir=CLEAN]");
        assertThat(ReleaseShieldAndAnalyzerBudgetHudFrame.render(0, 120, "SELF", true, 12))
                .hasSize(12)
                .isEqualTo("[SHIELD exp=");
        assertThat(ReleaseShieldAndAnalyzerBudgetHudFrame.BG + ReleaseShieldAndAnalyzerBudgetHudFrame.OK
                + ReleaseShieldAndAnalyzerBudgetHudFrame.ACT + ReleaseShieldAndAnalyzerBudgetHudFrame.FAIL)
                .isEqualTo("#0F172A#3C8527#4ADE32#C4162A");
    }

    @Test
    public void clampsExpiredBudgetAndFallsBackUnknownPinToFail() {
        assertThat(ReleaseShieldAndAnalyzerBudgetHudFrame.render(-5, -10, "UNKNOWN", true, 0))
                .isEqualTo("[SHIELD exp=0 bud=0% pin=FAIL dir=QUAR]");
        assertThat(ReleaseShieldAndAnalyzerBudgetHudFrame.render(3, 150, null, false, 80))
                .isEqualTo("[SHIELD exp=3 bud=100% pin=FAIL dir=CLEAN]");
        assertThat(ReleaseShieldAndAnalyzerBudgetHudFrame.render(1, 50, "FAIL", true, -1))
                .isEqualTo("[SHIELD exp=1 bud=50% pin=FAIL dir=QUAR]");
    }

    @Test
    public void stripsAnsiCsiOscC0C1BidiAndHandlesNull() {
        String dirty = "\u001B[31mA\u001B[0m\u001B]0;x\u0007\u009B32m\u009D52;c;Z\u009C"
                + "\u001BP+q544e\u001B\\\u001B_apc\u001B\\\u0090dcs\u009C\u0005\u0085\u007F\u202E\u2066\u2028\u2029\u061CB";
        assertThat(ReleaseShieldAndAnalyzerBudgetHudFrame.strip(dirty)).isEqualTo("AB");
        assertThat(ReleaseShieldAndAnalyzerBudgetHudFrame.strip("x\u001B]0;unterminated")).isEqualTo("x");
        assertThat(ReleaseShieldAndAnalyzerBudgetHudFrame.strip(null)).isEmpty();
    }

    @Test
    public void checksMtlsFrameBoundaries() {
        assertThat(ReleaseShieldAndAnalyzerBudgetHudFrame.mtlsOk(null)).isFalse();
        assertThat(ReleaseShieldAndAnalyzerBudgetHudFrame.mtlsOk(new byte[0])).isTrue();
        assertThat(ReleaseShieldAndAnalyzerBudgetHudFrame.mtlsOk(
                new byte[ReleaseShieldAndAnalyzerBudgetHudFrame.MAX_MTLS_FRAME_BYTES])).isTrue();
        assertThat(ReleaseShieldAndAnalyzerBudgetHudFrame.mtlsOk(
                new byte[ReleaseShieldAndAnalyzerBudgetHudFrame.MAX_MTLS_FRAME_BYTES + 1])).isFalse();
    }
}

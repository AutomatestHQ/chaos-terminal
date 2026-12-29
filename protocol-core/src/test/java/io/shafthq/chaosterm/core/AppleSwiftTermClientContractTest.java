package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.AppleSwiftTermClientContract.AppleLifecycleAction;
import java.util.Collections;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class AppleSwiftTermClientContractTest {

    @Test
    public void enforcesTls13LeafSpkiAndDualPinRotation() {
        String cur = "1".repeat(64);
        String next = "2".repeat(64);
        Assertions.assertThat(AppleSwiftTermClientContract.verifyLeafSpkiPinOnly(
                "TLSv1.3", 1, false, cur, cur, next)).isTrue();
        Assertions.assertThat(AppleSwiftTermClientContract.verifyLeafSpkiPinOnly(
                "TLSv1.3", 1, false, next, cur, next)).isTrue();
        Assertions.assertThat(AppleSwiftTermClientContract.verifyLeafSpkiPinOnly(
                "TLSv1.3", 1, false, cur.toUpperCase(java.util.Locale.ROOT), cur, null)).isTrue();
        Assertions.assertThat(AppleSwiftTermClientContract.verifyLeafSpkiPinOnly(
                "TLSv1.2", 1, false, cur, cur, next)).isFalse();
        Assertions.assertThat(AppleSwiftTermClientContract.verifyLeafSpkiPinOnly(
                "TLSv1.3", 2, false, cur, cur, next)).isFalse();
        Assertions.assertThat(AppleSwiftTermClientContract.verifyLeafSpkiPinOnly(
                "TLSv1.3", 1, true, cur, cur, next)).isFalse();
        Assertions.assertThat(AppleSwiftTermClientContract.verifyLeafSpkiPinOnly(
                "TLSv1.3", 1, false, "3".repeat(64), cur, next)).isFalse();
        Assertions.assertThat(AppleSwiftTermClientContract.verifyLeafSpkiPinOnly(
                "TLSv1.3", 1, false, "not-hex", cur, next)).isFalse();
    }

    @Test
    public void rejectsAppStore254KeepAliveHacksAndHandlesTmuxResume() {
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> AppleSwiftTermClientContract.resolveIosBackgroundTransition(
                        Collections.singleton("location"), 5, false)).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> AppleSwiftTermClientContract.resolveIosBackgroundTransition(
                        Collections.singleton("audio"), 5, false)).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> AppleSwiftTermClientContract.resolveIosBackgroundTransition(
                        Collections.singleton("voip"), 5, false)).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> AppleSwiftTermClientContract.resolveIosBackgroundTransition(
                        Collections.emptySet(), -1, false)).actual();
        Set<String> withNull = new HashSet<>();
        withNull.add(null);
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> AppleSwiftTermClientContract.resolveIosBackgroundTransition(withNull, 5, false)).actual();

        Assertions.assertThat(AppleSwiftTermClientContract.resolveIosBackgroundTransition(Collections.emptySet(), 12, false)).isEqualTo(AppleLifecycleAction.KEEP_SOCKET_ALIVE_IN_GRACE_WINDOW);
        Assertions.assertThat(AppleSwiftTermClientContract.resolveIosBackgroundTransition(Collections.emptySet(), 28, false)).isEqualTo(AppleLifecycleAction.FLUSH_PAUSE_AND_RECONNECT_TMUX_ON_FOREGROUND);
        Assertions.assertThat(AppleSwiftTermClientContract.resolveIosBackgroundTransition(Collections.emptySet(), 45, false)).isEqualTo(AppleLifecycleAction.FLUSH_PAUSE_AND_RECONNECT_TMUX_ON_FOREGROUND);
        Assertions.assertThat(AppleSwiftTermClientContract.resolveIosBackgroundTransition(Collections.emptySet(), 120, true)).isEqualTo(AppleLifecycleAction.KEEP_SOCKET_ALIVE_VIA_PUBLIC_PIP_MONITOR);
    }

    @Test
    public void routesAltScreenKineticScrollAndSelectBypass() {
        Assertions.assertThat(AppleSwiftTermClientContract.routeTouchDragInAltScreen(true, true, false, 3)).isEqualTo("EMIT_SGR_WHEEL_UP_64");
        Assertions.assertThat(AppleSwiftTermClientContract.routeTouchDragInAltScreen(true, false, false, -2)).isEqualTo("EMIT_SGR_WHEEL_DOWN_65");
        Assertions.assertThat(AppleSwiftTermClientContract.routeTouchDragInAltScreen(true, true, false, 0)).isEqualTo("NOOP");
        Assertions.assertThat(AppleSwiftTermClientContract.routeTouchDragInAltScreen(true, true, true, 3)).isEqualTo("LOCAL_SOFT_WRAP_TEXT_SELECTION");
        Assertions.assertThat(AppleSwiftTermClientContract.routeTouchDragInAltScreen(false, false, false, 3)).isEqualTo("SCROLL_PRIMARY_BUFFER");
    }

    @Test
    public void validates48PtZeroSigwinchDockAndCwe023SafeAttach() {
        String token = AppleSwiftTermClientContract.formatAttachInjectionPayload(
                48, false, "STAGE", "AGENT_AT", "/var/tmp/chaos-terminal/attachments/spec.pdf");
        Assertions.assertThat(token).isEqualTo("@/var/tmp/chaos-terminal/attachments/spec.pdf ");

        String doubleDotName = AppleSwiftTermClientContract.formatAttachInjectionPayload(
                48, false, "STAGE", "AGENT_AT", "/var/tmp/chaos-terminal/report..v2.pdf");
        Assertions.assertThat(doubleDotName).isEqualTo("@/var/tmp/chaos-terminal/report..v2.pdf ");

        String quotedAt = AppleSwiftTermClientContract.formatAttachInjectionPayload(
                48, false, "STAGE", "AGENT_AT", "/var/tmp/chaos-terminal/my spec.pdf");
        Assertions.assertThat(quotedAt).isEqualTo("@'/var/tmp/chaos-terminal/my spec.pdf' ");

        String shellTok = AppleSwiftTermClientContract.formatAttachInjectionPayload(
                48, false, "CWD", "SHELL", "/tmp/o'reilly.txt");
        Assertions.assertThat(shellTok).isEqualTo("'/tmp/o'\\''reilly.txt' ");

        Assertions.assertThat(AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, false, "STAGE", "STAGE_ONLY", "/tmp/a.txt")).isEqualTo("");

        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        44, false, "STAGE", "AGENT_AT", "/tmp/a.txt")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, true, "STAGE", "AGENT_AT", "/tmp/a.txt")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, false, "STAGE", "AGENT_AT", "/tmp/../etc/shadow")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, false, "STAGE", "AGENT_AT", "/tmp/./a.txt")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, false, "STAGE", "AGENT_AT", "//etc/passwd")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, false, "STAGE", "AGENT_AT", "/.")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, false, "STAGE", "AGENT_AT", "/tmp/evil\u0000.txt")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, false, "STAGE", "AGENT_AT", "/tmp/a.txt\u0000")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, false, "STAGE", "AGENT_AT", "/tmp/a.txt\n")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, false, "STAGE", "AGENT_AT", "/tmp/a.txt\u001B")).actual();
        IllegalArgumentException ctrlEx = Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, false, "STAGE", "AGENT_AT", "/tmp/evil\nrm -rf /")).actual();
        Assertions.assertThat(ctrlEx.getMessage().contains("\n")).as("%s", "Exception must not echo raw control chars").isFalse();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, false, "STAGE", "AGENT_AT", "/tmp/evil\u2028line.txt")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, false, "STAGE", "AGENT_AT", "relative/path.txt")).actual();
    }

    @Test
    public void emitsCaliberV2DrawerTokensWithZeroLegacySapphire() {
        Map<String, String> dark = AppleSwiftTermClientContract.sessionDrawerTokens(true);
        Assertions.assertThat(dark.get("bg")).isEqualTo("#0F172A");
        Assertions.assertThat(dark.get("activeTabSurface")).isEqualTo("#162033");
        Assertions.assertThat(dark.get("ctaAccent")).isEqualTo("#E11D48");
        Assertions.assertThat(dark.values().contains("#" + "005596")).isFalse();

        Map<String, String> light = AppleSwiftTermClientContract.sessionDrawerTokens(false);
        Assertions.assertThat(light.get("bg")).isEqualTo("#FFFFFF");
        Assertions.assertThat(light.get("activeTabInk")).isEqualTo("#0F172A");
        Assertions.assertThat(light.get("ctaAccent")).isEqualTo("#C4162A");
        Assertions.assertThat(light.values().contains("#" + "005596")).isFalse();
        Assertions.assertThat(AppleSwiftTermClientContract.CALIBER_DARK_GARNET).isEqualTo("#E11D48");
        Assertions.assertThat(AppleSwiftTermClientContract.CALIBER_LIGHT_CTA).isEqualTo("#C4162A");
    }
}

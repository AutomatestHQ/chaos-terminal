package io.shafthq.chaosterm.core;

import io.shafthq.chaosterm.core.AppleSwiftTermClientContract.AppleLifecycleAction;
import java.util.Collections;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class AppleSwiftTermClientContractTest {

    @Test
    public void enforcesTls13LeafSpkiAndDualPinRotation() {
        String cur = "1".repeat(64);
        String next = "2".repeat(64);
        Assert.assertTrue(AppleSwiftTermClientContract.verifyLeafSpkiPinOnly(
                "TLSv1.3", 1, false, cur, cur, next));
        Assert.assertTrue(AppleSwiftTermClientContract.verifyLeafSpkiPinOnly(
                "TLSv1.3", 1, false, next, cur, next));
        Assert.assertTrue(AppleSwiftTermClientContract.verifyLeafSpkiPinOnly(
                "TLSv1.3", 1, false, cur.toUpperCase(java.util.Locale.ROOT), cur, null));
        Assert.assertFalse(AppleSwiftTermClientContract.verifyLeafSpkiPinOnly(
                "TLSv1.2", 1, false, cur, cur, next));
        Assert.assertFalse(AppleSwiftTermClientContract.verifyLeafSpkiPinOnly(
                "TLSv1.3", 2, false, cur, cur, next));
        Assert.assertFalse(AppleSwiftTermClientContract.verifyLeafSpkiPinOnly(
                "TLSv1.3", 1, true, cur, cur, next));
        Assert.assertFalse(AppleSwiftTermClientContract.verifyLeafSpkiPinOnly(
                "TLSv1.3", 1, false, "3".repeat(64), cur, next));
        Assert.assertFalse(AppleSwiftTermClientContract.verifyLeafSpkiPinOnly(
                "TLSv1.3", 1, false, "not-hex", cur, next));
    }

    @Test
    public void rejectsAppStore254KeepAliveHacksAndHandlesTmuxResume() {
        Assert.expectThrows(IllegalArgumentException.class,
                () -> AppleSwiftTermClientContract.resolveIosBackgroundTransition(
                        Collections.singleton("location"), 5, false));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> AppleSwiftTermClientContract.resolveIosBackgroundTransition(
                        Collections.singleton("audio"), 5, false));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> AppleSwiftTermClientContract.resolveIosBackgroundTransition(
                        Collections.singleton("voip"), 5, false));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> AppleSwiftTermClientContract.resolveIosBackgroundTransition(
                        Collections.emptySet(), -1, false));
        Set<String> withNull = new HashSet<>();
        withNull.add(null);
        Assert.expectThrows(IllegalArgumentException.class,
                () -> AppleSwiftTermClientContract.resolveIosBackgroundTransition(withNull, 5, false));

        Assert.assertEquals(
                AppleSwiftTermClientContract.resolveIosBackgroundTransition(Collections.emptySet(), 12, false),
                AppleLifecycleAction.KEEP_SOCKET_ALIVE_IN_GRACE_WINDOW);
        Assert.assertEquals(
                AppleSwiftTermClientContract.resolveIosBackgroundTransition(Collections.emptySet(), 28, false),
                AppleLifecycleAction.FLUSH_PAUSE_AND_RECONNECT_TMUX_ON_FOREGROUND);
        Assert.assertEquals(
                AppleSwiftTermClientContract.resolveIosBackgroundTransition(Collections.emptySet(), 45, false),
                AppleLifecycleAction.FLUSH_PAUSE_AND_RECONNECT_TMUX_ON_FOREGROUND);
        Assert.assertEquals(
                AppleSwiftTermClientContract.resolveIosBackgroundTransition(Collections.emptySet(), 120, true),
                AppleLifecycleAction.KEEP_SOCKET_ALIVE_VIA_PUBLIC_PIP_MONITOR);
    }

    @Test
    public void routesAltScreenKineticScrollAndSelectBypass() {
        Assert.assertEquals(
                AppleSwiftTermClientContract.routeTouchDragInAltScreen(true, true, false, 3),
                "EMIT_SGR_WHEEL_UP_64");
        Assert.assertEquals(
                AppleSwiftTermClientContract.routeTouchDragInAltScreen(true, false, false, -2),
                "EMIT_SGR_WHEEL_DOWN_65");
        Assert.assertEquals(
                AppleSwiftTermClientContract.routeTouchDragInAltScreen(true, true, false, 0),
                "NOOP");
        Assert.assertEquals(
                AppleSwiftTermClientContract.routeTouchDragInAltScreen(true, true, true, 3),
                "LOCAL_SOFT_WRAP_TEXT_SELECTION");
        Assert.assertEquals(
                AppleSwiftTermClientContract.routeTouchDragInAltScreen(false, false, false, 3),
                "SCROLL_PRIMARY_BUFFER");
    }

    @Test
    public void validates48PtZeroSigwinchDockAndCwe023SafeAttach() {
        String token = AppleSwiftTermClientContract.formatAttachInjectionPayload(
                48, false, "STAGE", "AGENT_AT", "/var/tmp/chaos-terminal/attachments/spec.pdf");
        Assert.assertEquals(token, "@/var/tmp/chaos-terminal/attachments/spec.pdf ");

        String doubleDotName = AppleSwiftTermClientContract.formatAttachInjectionPayload(
                48, false, "STAGE", "AGENT_AT", "/var/tmp/chaos-terminal/report..v2.pdf");
        Assert.assertEquals(doubleDotName, "@/var/tmp/chaos-terminal/report..v2.pdf ");

        String quotedAt = AppleSwiftTermClientContract.formatAttachInjectionPayload(
                48, false, "STAGE", "AGENT_AT", "/var/tmp/chaos-terminal/my spec.pdf");
        Assert.assertEquals(quotedAt, "@'/var/tmp/chaos-terminal/my spec.pdf' ");

        String shellTok = AppleSwiftTermClientContract.formatAttachInjectionPayload(
                48, false, "CWD", "SHELL", "/tmp/o'reilly.txt");
        Assert.assertEquals(shellTok, "'/tmp/o'\\''reilly.txt' ");

        Assert.assertEquals(
                AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, false, "STAGE", "STAGE_ONLY", "/tmp/a.txt"),
                "");

        Assert.expectThrows(IllegalArgumentException.class,
                () -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        44, false, "STAGE", "AGENT_AT", "/tmp/a.txt"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, true, "STAGE", "AGENT_AT", "/tmp/a.txt"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, false, "STAGE", "AGENT_AT", "/tmp/../etc/shadow"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, false, "STAGE", "AGENT_AT", "/tmp/./a.txt"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, false, "STAGE", "AGENT_AT", "//etc/passwd"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, false, "STAGE", "AGENT_AT", "/."));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, false, "STAGE", "AGENT_AT", "/tmp/evil\u0000.txt"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, false, "STAGE", "AGENT_AT", "/tmp/a.txt\u0000"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, false, "STAGE", "AGENT_AT", "/tmp/a.txt\n"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, false, "STAGE", "AGENT_AT", "/tmp/a.txt\u001B"));
        IllegalArgumentException ctrlEx = Assert.expectThrows(IllegalArgumentException.class,
                () -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, false, "STAGE", "AGENT_AT", "/tmp/evil\nrm -rf /"));
        Assert.assertFalse(ctrlEx.getMessage().contains("\n"), "Exception must not echo raw control chars");
        Assert.expectThrows(IllegalArgumentException.class,
                () -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, false, "STAGE", "AGENT_AT", "/tmp/evil\u2028line.txt"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> AppleSwiftTermClientContract.formatAttachInjectionPayload(
                        48, false, "STAGE", "AGENT_AT", "relative/path.txt"));
    }

    @Test
    public void emitsCaliberV2DrawerTokensWithZeroLegacySapphire() {
        Map<String, String> dark = AppleSwiftTermClientContract.sessionDrawerTokens(true);
        Assert.assertEquals(dark.get("bg"), "#0F172A");
        Assert.assertEquals(dark.get("activeTabSurface"), "#162033");
        Assert.assertEquals(dark.get("ctaAccent"), "#C4162A");
        Assert.assertFalse(dark.values().contains("#" + "005596"));

        Map<String, String> light = AppleSwiftTermClientContract.sessionDrawerTokens(false);
        Assert.assertEquals(light.get("bg"), "#F2F7FC");
        Assert.assertEquals(light.get("activeTabInk"), "#181D27");
        Assert.assertEquals(light.get("ctaAccent"), "#C4162A");
        Assert.assertFalse(light.values().contains("#" + "005596"));
    }
}

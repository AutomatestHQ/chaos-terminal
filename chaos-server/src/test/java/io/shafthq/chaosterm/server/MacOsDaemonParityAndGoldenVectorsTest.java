package io.shafthq.chaosterm.server;

import java.util.Map;
import java.util.Set;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class MacOsDaemonParityAndGoldenVectorsTest {

    @Test
    public void parsesBsdDefaultRouteInterfaceAndRejectsTunnels() {
        String sample = "   route to: default\n"
                + "destination: default\n"
                + "    gateway: 192.168.1.1\n"
                + "  interface: en0\n"
                + "      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING>\n";
        Assert.assertEquals(MacOsDaemonParityAndGoldenVectors.parseBsdDefaultRouteInterface(sample), "en0");

        Assert.expectThrows(IllegalArgumentException.class,
                () -> MacOsDaemonParityAndGoldenVectors.parseBsdDefaultRouteInterface("interface: utun4\n"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> MacOsDaemonParityAndGoldenVectors.parseBsdDefaultRouteInterface("interface: tun0\n"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> MacOsDaemonParityAndGoldenVectors.parseBsdDefaultRouteInterface("interface: ppp0\n"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> MacOsDaemonParityAndGoldenVectors.parseBsdDefaultRouteInterface("interface: awdl0\n"));
    }

    @Test
    public void validatesPairUriIpv4AndSimulatorLoopbackGate() {
        String spki1 = "a".repeat(64);
        String spki2 = "b".repeat(64);
        String uri = MacOsDaemonParityAndGoldenVectors.buildSingleQrPairUri(
                spki1, spki2, "192.168.1.42", 8443, false);
        Assert.assertTrue(uri.contains("serverSpki=" + spki1));
        Assert.assertTrue(uri.contains("nextServerSpki=" + spki2));
        Assert.assertTrue(uri.contains("host=192.168.1.42&port=8443"));

        Assert.expectThrows(IllegalArgumentException.class,
                () -> MacOsDaemonParityAndGoldenVectors.buildSingleQrPairUri(spki1, null, "127.0.0.1", 8443, false));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> MacOsDaemonParityAndGoldenVectors.buildSingleQrPairUri(spki1, null, "0.0.0.1", 8443, false));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> MacOsDaemonParityAndGoldenVectors.buildSingleQrPairUri(spki1, null, "224.0.0.1", 8443, false));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> MacOsDaemonParityAndGoldenVectors.buildSingleQrPairUri(spki1, null, "169.254.1.2", 8443, false));
        String simUri = MacOsDaemonParityAndGoldenVectors.buildSingleQrPairUri(spki1, null, "127.0.0.1", 8443, true);
        Assert.assertTrue(simUri.contains("host=127.0.0.1"));
    }

    @Test
    public void resolvesHomebrewTmuxUnderMinimalLaunchdPath() {
        String resolved = MacOsDaemonParityAndGoldenVectors.resolveMacOsTmuxPath(
                Set.of("/opt/homebrew/bin/tmux", "/usr/local/bin/tmux"));
        Assert.assertEquals(resolved, "/opt/homebrew/bin/tmux");
        Assert.expectThrows(IllegalStateException.class,
                () -> MacOsDaemonParityAndGoldenVectors.resolveMacOsTmuxPath(Set.of("/tmp/untrusted/tmux")));
    }

    @Test
    public void rendersHardenedLaunchAgentPlistWith0077Umask() {
        String plist = MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                "/Library/Java/JavaVirtualMachines/temurin-17.jdk/Contents/Home/bin/java",
                "/Users/operator/.local/share/chaos-terminal/chaos-terminal-daemon.jar",
                "/Users/operator/.config/chaos-terminal/chaosterm-lock.properties");
        Assert.assertTrue(plist.contains("<string>io.shafthq.chaosterm.daemon</string>"));
        Assert.assertTrue(plist.contains("<integer>63</integer>"));
        String benignDotsPlist = MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                "/usr/bin/java",
                "/opt/app..v2/daemon.jar",
                "/Users/operator/\uD83D\uDE80/chaosterm-lock.properties");
        Assert.assertTrue(benignDotsPlist.contains("<string>/opt/app..v2/daemon.jar</string>"));
        Assert.assertTrue(benignDotsPlist.contains("<string>/Users/operator/\uD83D\uDE80/chaosterm-lock.properties</string>"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/usr/bin/java; touch /tmp/pwn", "/opt/daemon.jar", "/opt/cfg"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/usr/bin/java\nfoo\nbar", "/opt/daemon.jar", "/opt/cfg"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/usr/bin/java\n", "/opt/daemon.jar", "/opt/cfg"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "\u0007/usr/bin/java", "/opt/daemon.jar", "/opt/cfg"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/usr/bin/java\u007F", "/opt/daemon.jar", "/opt/cfg"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/usr/bin/java\u0085", "/opt/daemon.jar", "/opt/cfg"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "\u009B/usr/bin/java", "/opt/daemon.jar", "/opt/cfg"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/usr/bin/\uD800", "/opt/daemon.jar", "/opt/cfg"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/usr/bin/\uDC00", "/opt/daemon.jar", "/opt/cfg"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/usr/bin/\uDC00\uD800", "/opt/daemon.jar", "/opt/cfg"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/usr/bin/\uFFFE", "/opt/daemon.jar", "/opt/cfg"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/usr/bin/\uFFFF", "/opt/daemon.jar", "/opt/cfg"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/opt/../etc/passwd", "/opt/daemon.jar", "/opt/cfg"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/usr/bin/java", "/opt/..", "/opt/cfg"));
        Assert.expectThrows(IllegalArgumentException.class,
                () -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/usr/bin/java\"evil", "/opt/daemon.jar", "/opt/cfg"));
    }

    @Test
    public void enforcesItms90186ExtensionCalVerParity() {
        Assert.assertTrue(MacOsDaemonParityAndGoldenVectors.validateAppleBundleVersionParity(
                "4.20261227.0",
                400_360_000L,
                Map.of("BroadcastExt", "4.20261227.0", "ShareExt", "4.20261227.0"),
                Map.of("BroadcastExt", 400_360_000L, "ShareExt", 400_360_000L)));
        Assert.assertFalse(MacOsDaemonParityAndGoldenVectors.validateAppleBundleVersionParity(
                "4.20261227.0",
                400_360_000L,
                Map.of("BroadcastExt", "4.20261227.0"),
                Map.of("BroadcastExt", 400_359_000L)));
        Assert.assertFalse(MacOsDaemonParityAndGoldenVectors.validateAppleBundleVersionParity(
                "4.20261345.0",
                400_360_000L,
                Map.of(),
                Map.of()));
    }

    @Test
    public void exposesDeterministicCrossLanguageGoldenVectors() {
        Map<String, String> vectors = MacOsDaemonParityAndGoldenVectors.canonicalGoldenWireVectors();
        Assert.assertEquals(vectors.get("spki_sha256_hex").length(), 64);
        Assert.assertEquals(vectors.get("osc52_read_probe_denied"), "\u001b]52;c;?\u0007");
        Assert.assertEquals(vectors.get("paste_traversal_neutralized"), "@ /etc/passwd");
        Assert.assertEquals(vectors.get("calver_bijective_build_sample"), "400360000");
    }
}

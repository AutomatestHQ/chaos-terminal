package io.shafthq.chaosterm.server;

import java.util.Map;
import java.util.Set;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class MacOsDaemonParityAndGoldenVectorsTest {

    @Test
    public void parsesBsdDefaultRouteInterfaceAndRejectsTunnels() {
        String sample = "   route to: default\n"
                + "destination: default\n"
                + "    gateway: 192.168.1.1\n"
                + "  interface: en0\n"
                + "      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING>\n";
        Assertions.assertThat(MacOsDaemonParityAndGoldenVectors.parseBsdDefaultRouteInterface(sample)).isEqualTo("en0");

        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacOsDaemonParityAndGoldenVectors.parseBsdDefaultRouteInterface("interface: utun4\n")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacOsDaemonParityAndGoldenVectors.parseBsdDefaultRouteInterface("interface: tun0\n")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacOsDaemonParityAndGoldenVectors.parseBsdDefaultRouteInterface("interface: ppp0\n")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacOsDaemonParityAndGoldenVectors.parseBsdDefaultRouteInterface("interface: awdl0\n")).actual();
    }

    @Test
    public void validatesPairUriIpv4AndSimulatorLoopbackGate() {
        String spki1 = "a".repeat(64);
        String spki2 = "b".repeat(64);
        String uri = MacOsDaemonParityAndGoldenVectors.buildSingleQrPairUri(
                spki1, spki2, "192.168.1.42", 8443, false);
        Assertions.assertThat(uri.contains("serverSpki=" + spki1)).isTrue();
        Assertions.assertThat(uri.contains("nextServerSpki=" + spki2)).isTrue();
        Assertions.assertThat(uri.contains("host=192.168.1.42&port=8443")).isTrue();

        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacOsDaemonParityAndGoldenVectors.buildSingleQrPairUri(spki1, null, "127.0.0.1", 8443, false)).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacOsDaemonParityAndGoldenVectors.buildSingleQrPairUri(spki1, null, "0.0.0.1", 8443, false)).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacOsDaemonParityAndGoldenVectors.buildSingleQrPairUri(spki1, null, "224.0.0.1", 8443, false)).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacOsDaemonParityAndGoldenVectors.buildSingleQrPairUri(spki1, null, "169.254.1.2", 8443, false)).actual();
        String simUri = MacOsDaemonParityAndGoldenVectors.buildSingleQrPairUri(spki1, null, "127.0.0.1", 8443, true);
        Assertions.assertThat(simUri.contains("host=127.0.0.1")).isTrue();
    }

    @Test
    public void resolvesHomebrewTmuxUnderMinimalLaunchdPath() {
        String resolved = MacOsDaemonParityAndGoldenVectors.resolveMacOsTmuxPath(
                Set.of("/opt/homebrew/bin/tmux", "/usr/local/bin/tmux"));
        Assertions.assertThat(resolved).isEqualTo("/opt/homebrew/bin/tmux");
        Assertions.assertThatExceptionOfType(IllegalStateException.class).isThrownBy(() -> MacOsDaemonParityAndGoldenVectors.resolveMacOsTmuxPath(Set.of("/tmp/untrusted/tmux"))).actual();
    }

    @Test
    public void rendersHardenedLaunchAgentPlistWith0077Umask() {
        String plist = MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                "/Library/Java/JavaVirtualMachines/temurin-17.jdk/Contents/Home/bin/java",
                "/Users/operator/.local/share/chaos-terminal/chaos-terminal-daemon.jar",
                "/Users/operator/.config/chaos-terminal/chaosterm-lock.properties");
        Assertions.assertThat(plist.contains("<string>io.shafthq.chaosterm.daemon</string>")).isTrue();
        Assertions.assertThat(plist.contains("<integer>63</integer>")).isTrue();
        String benignDotsPlist = MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                "/usr/bin/java",
                "/opt/app..v2/daemon.jar",
                "/Users/operator/\uD83D\uDE80/chaosterm-lock.properties");
        Assertions.assertThat(benignDotsPlist.contains("<string>/opt/app..v2/daemon.jar</string>")).isTrue();
        Assertions.assertThat(benignDotsPlist.contains("<string>/Users/operator/\uD83D\uDE80/chaosterm-lock.properties</string>")).isTrue();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/usr/bin/java; touch /tmp/pwn", "/opt/daemon.jar", "/opt/cfg")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/usr/bin/java\nfoo\nbar", "/opt/daemon.jar", "/opt/cfg")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/usr/bin/java\n", "/opt/daemon.jar", "/opt/cfg")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "\u0007/usr/bin/java", "/opt/daemon.jar", "/opt/cfg")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/usr/bin/java\u007F", "/opt/daemon.jar", "/opt/cfg")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/usr/bin/java\u0085", "/opt/daemon.jar", "/opt/cfg")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "\u009B/usr/bin/java", "/opt/daemon.jar", "/opt/cfg")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/usr/bin/\uD800", "/opt/daemon.jar", "/opt/cfg")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/usr/bin/\uDC00", "/opt/daemon.jar", "/opt/cfg")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/usr/bin/\uDC00\uD800", "/opt/daemon.jar", "/opt/cfg")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/usr/bin/\uFFFE", "/opt/daemon.jar", "/opt/cfg")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/usr/bin/\uFFFF", "/opt/daemon.jar", "/opt/cfg")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/opt/../etc/passwd", "/opt/daemon.jar", "/opt/cfg")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/usr/bin/java", "/opt/..", "/opt/cfg")).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> MacOsDaemonParityAndGoldenVectors.renderLaunchAgentPlist(
                        "/usr/bin/java\"evil", "/opt/daemon.jar", "/opt/cfg")).actual();
    }

    @Test
    public void enforcesItms90186ExtensionCalVerParity() {
        Assertions.assertThat(MacOsDaemonParityAndGoldenVectors.validateAppleBundleVersionParity(
                "4.20261227.0",
                400_360_000L,
                Map.of("BroadcastExt", "4.20261227.0", "ShareExt", "4.20261227.0"),
                Map.of("BroadcastExt", 400_360_000L, "ShareExt", 400_360_000L))).isTrue();
        Assertions.assertThat(MacOsDaemonParityAndGoldenVectors.validateAppleBundleVersionParity(
                "4.20261227.0",
                400_360_000L,
                Map.of("BroadcastExt", "4.20261227.0"),
                Map.of("BroadcastExt", 400_359_000L))).isFalse();
        Assertions.assertThat(MacOsDaemonParityAndGoldenVectors.validateAppleBundleVersionParity(
                "4.20261345.0",
                400_360_000L,
                Map.of(),
                Map.of())).isFalse();
    }

    @Test
    public void exposesDeterministicCrossLanguageGoldenVectors() {
        Map<String, String> vectors = MacOsDaemonParityAndGoldenVectors.canonicalGoldenWireVectors();
        Assertions.assertThat(vectors.get("spki_sha256_hex").length()).isEqualTo(64);
        Assertions.assertThat(vectors.get("osc52_read_probe_denied")).isEqualTo("\u001b]52;c;?\u0007");
        Assertions.assertThat(vectors.get("paste_traversal_neutralized")).isEqualTo("@ /etc/passwd");
        Assertions.assertThat(vectors.get("calver_bijective_build_sample")).isEqualTo("400360000");
    }
}

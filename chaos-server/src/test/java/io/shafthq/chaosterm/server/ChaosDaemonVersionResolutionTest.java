package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.ChaosTerminalVersion;
import io.shafthq.chaosterm.core.StrictJson;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class ChaosDaemonVersionResolutionTest {

    @Test
    public void cliVersionAndDoctorHonorInjectedDerivedEnvAndReleaseMeta() throws Exception {
        ByteArrayOutputStream verOut = new ByteArrayOutputStream();
        int verCode = ChaosDaemonMain.executeCli(
                new String[]{"--version"},
                Map.of(ChaosTerminalVersion.ENV_DERIVED_VERSION, "v4.20261227.5"),
                new PrintStream(verOut, true, StandardCharsets.UTF_8),
                new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
        Assertions.assertThat(verCode).isEqualTo(ChaosDaemonMain.EX_OK);
        Assertions.assertThat(verOut.toString(StandardCharsets.UTF_8).trim().startsWith("ChaosTerminal server v4.20261227.5 ")).as("%s", "Unexpected --version output: " + verOut.toString(StandardCharsets.UTF_8)).isTrue();

        Path meta = Files.createTempFile("ct-daemon-release-meta", ".json");
        Path stateDir = Files.createTempDirectory("ct-daemon-state");
        try {
            Files.writeString(
                    meta,
                    "{\"version\":\"4.20261227.8\",\"android_version_code\":400360008}\n",
                    StandardCharsets.UTF_8);
            ByteArrayOutputStream docOut = new ByteArrayOutputStream();
            ChaosDaemonMain.executeCli(
                    new String[]{"--doctor", "--json", "--offline", "--state-dir", stateDir.toString()},
                    Map.of(ChaosTerminalVersion.ENV_RELEASE_META_PATH, meta.toString()),
                    new PrintStream(docOut, true, StandardCharsets.UTF_8),
                    new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
            Map<String, Object> parsed = StrictJson.parseObject(docOut.toString(StandardCharsets.UTF_8));
            Assertions.assertThat(StrictJson.reqString(parsed, "version")).isEqualTo("4.20261227.8");
        } finally {
            Files.deleteIfExists(meta);
            try (java.util.stream.Stream<Path> walk = Files.walk(stateDir)) {
                walk.sorted(java.util.Comparator.reverseOrder())
                        .forEach(p -> {
                            try {
                                Files.deleteIfExists(p);
                            } catch (Exception ignored) {
                            }
                        });
            }
        }
    }
}

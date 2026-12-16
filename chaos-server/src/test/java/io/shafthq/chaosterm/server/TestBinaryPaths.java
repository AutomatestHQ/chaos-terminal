// assert-justified: shared test helper utility resolving absolute keytool binary path (assertions live in caller tests)
package io.shafthq.chaosterm.server;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Shared test helper resolving absolute JDK tool paths (avoiding relative PATH command lookups).
 */
final class TestBinaryPaths {

    private TestBinaryPaths() {
    }

    static String resolveKeytoolBinaryPath() {
        boolean windows = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
        String exeName = windows ? "keytool.exe" : "keytool";

        String javaHome = System.getProperty("java.home");
        if (javaHome != null && !javaHome.isBlank()) {
            Path candidate = Path.of(javaHome, "bin", exeName).toAbsolutePath().normalize();
            if (Files.isRegularFile(candidate) && Files.isExecutable(candidate)) {
                return candidate.toString();
            }
            Path parentBin = Path.of(javaHome).toAbsolutePath().normalize().getParent();
            if (parentBin != null) {
                Path jdkCandidate = parentBin.resolve("bin").resolve(exeName).normalize();
                if (Files.isRegularFile(jdkCandidate) && Files.isExecutable(jdkCandidate)) {
                    return jdkCandidate.toString();
                }
            }
        }

        String pathEnv = System.getenv("PATH");
        if (pathEnv != null && !pathEnv.isBlank()) {
            for (String dir : pathEnv.split(Pattern.quote(File.pathSeparator))) {
                if (dir == null || dir.isBlank()) {
                    continue;
                }
                Path candidate = Path.of(dir.trim(), exeName).toAbsolutePath().normalize();
                if (Files.isRegularFile(candidate) && Files.isExecutable(candidate)) {
                    return candidate.toString();
                }
            }
        }
        throw new IllegalStateException("Unable to resolve absolute keytool executable path");
    }
}

package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.core.EmergencyStopFrames;
import io.shafthq.chaosterm.core.VoicePttFrames;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.Set;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class VoiceAndEmergencyStopLaneTest {

    @Test
    public void voiceForwarderRequires0700AndDropsOnOverflow() throws Exception {
        Path dir = Files.createTempDirectory("chaosterm-voice-ipc-");
        boolean posix = FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
        try {
            if (posix) {
                Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"));
            }
            VoiceIpcForwarder forwarder = new VoiceIpcForwarder(dir);
            forwarder.requireSecureDirectory();
            Path missing = dir.resolve("missing-voice-ipc");
            Assertions.assertThatExceptionOfType(Exception.class).isThrownBy(() -> new VoiceIpcForwarder(missing).requireSecureDirectory());
            String frame = VoicePttFrames.encode(
                    new VoicePttFrames.Frame(VoicePttFrames.TYPE_START, "sid", 1L, new byte[0], null));
            for (int i = 0; i < VoiceIpcForwarder.MAX_QUEUE + 3; i++) {
                Assertions.assertThat(forwarder.offer(frame)).isTrue();
            }
            Assertions.assertThat(forwarder.queuedCount()).isEqualTo(VoiceIpcForwarder.MAX_QUEUE);
            Assertions.assertThat(forwarder.droppedCount() >= 3).isTrue();
            forwarder.clear();
            Assertions.assertThat(forwarder.queuedCount()).isEqualTo(0);
            if (posix) {
                Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwxr-xr-x"));
                Assertions.assertThatExceptionOfType(Exception.class).isThrownBy(forwarder::requireSecureDirectory);
            }
        } finally {
            Files.walk(dir)
                    .sorted((a, b) -> b.compareTo(a))
                    .forEach(
                            p -> {
                                try {
                                    Files.deleteIfExists(p);
                                } catch (Exception ignored) {
                                }
                            });
        }
    }

    @Test
    public void voiceIpcDirectoryIsPrivateOwnerOnlyAndNotSharedTempFallback() throws Exception {
        Path dir = VoiceIpcForwarder.createPrivateIpcDirectory();
        boolean posix = FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
        try {
            Path normalized = dir.toAbsolutePath().normalize();
            Path sharedFallback = Path.of(System.getProperty("java.io.tmpdir"), "chaosterm-voice-ipc-fallback")
                    .toAbsolutePath()
                    .normalize();
            Assertions.assertThat(normalized).isNotEqualTo(sharedFallback);
            Assertions.assertThat(normalized.getFileName().toString().startsWith("chaosterm-voice-ipc-")).isTrue();
            Assertions.assertThat(normalized.getFileName().toString().equals("chaosterm-voice-ipc-fallback")).isFalse();
            UserPrincipal owner = Files.getOwner(dir);
            Assertions.assertThat(VoiceIpcForwarder.sameUser(owner.getName(), System.getProperty("user.name"))).isTrue();
            VoiceIpcForwarder forwarder = new VoiceIpcForwarder(dir);
            forwarder.requireSecureDirectory();
            if (posix) {
                Set<PosixFilePermission> perms = Files.getPosixFilePermissions(dir);
                Assertions.assertThat(perms).isEqualTo(PosixFilePermissions.fromString("rwx------"));
            }
        } finally {
            Files.walk(dir)
                    .sorted((a, b) -> b.compareTo(a))
                    .forEach(
                            p -> {
                                try {
                                    Files.deleteIfExists(p);
                                } catch (Exception ignored) {
                                }
                            });
        }
    }

    @Test
    public void emergencyStopPreemptsUnderSyntheticLoadWithoutSleep() {
        EmergencyStopLane lane = new EmergencyStopLane();
        long started = System.nanoTime();
        EmergencyStopFrames.Stop stop = new EmergencyStopFrames.Stop("req-stop", "nonce-stop", 0L);
        EmergencyStopFrames.Ack ack = lane.accept(stop, started, System.nanoTime());
        Assertions.assertThat(ack.generationEpoch()).isEqualTo(1L);
        Assertions.assertThat(ack.latencyMs() <= EmergencyStopFrames.MAX_ACK_LATENCY_MS).isTrue();
        Assertions.assertThat(lane.generationEpoch()).isEqualTo(1L);
        // Synthetic PTY flood stand-in: many encode/decode cycles must not block epoch bump.
        for (int i = 0; i < 200; i++) {
            EmergencyStopFrames.decodeStop(EmergencyStopFrames.encodeStop(stop));
        }
        EmergencyStopFrames.Ack second = lane.accept(stop, System.nanoTime(), System.nanoTime());
        Assertions.assertThat(second.generationEpoch()).isEqualTo(2L);
    }

    @Test
    public void cpuOnlyZeroVramSttStagesPreviewWithoutNewlinesAndFirewallsMoonshine() throws Exception {
        Assertions.assertThat(VoiceIpcForwarder.isAllowedCpuSttDescriptor(VoiceIpcForwarder.DEFAULT_CPU_ENGINE)).isTrue();
        Assertions.assertThat(VoiceIpcForwarder.isAllowedCpuSttDescriptor(
                        new VoiceIpcForwarder.SttEngineDescriptor("silero-vad-v6.2", "moonshine-base", 0))).isFalse();
        Assertions.assertThat(VoiceIpcForwarder.isAllowedCpuSttDescriptor(
                        new VoiceIpcForwarder.SttEngineDescriptor("silero-vad-v6.2", "parakeet-tdt-0.6b-v3", 512))).isFalse();

        Path dir = VoiceIpcForwarder.createPrivateIpcDirectory();
        boolean posix = FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
        try {
            VoiceIpcForwarder forwarder = new VoiceIpcForwarder(dir);
            Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> forwarder.attachSttProvider(
                            new VoiceIpcForwarder.SttEngineDescriptor("silero-vad-v6.2", "moonshine-tiny", 0),
                            (sid, pcm) -> "bad"));
            forwarder.attachSttProvider(
                    VoiceIpcForwarder.DEFAULT_CPU_ENGINE,
                    (sid, pcm) -> "git diff --stat\r\nrm -rf /");
            String previewFrame = forwarder.transcribeToPreviewFrame("sid-ptt", new byte[] {1, 2, 3, 4}, 7L);
            VoicePttFrames.Frame decoded = VoicePttFrames.decode(previewFrame);
            Assertions.assertThat(decoded.type()).isEqualTo(VoicePttFrames.TYPE_TRANSCRIPT_PREVIEW);
            Assertions.assertThat(decoded.statusText()).isEqualTo("git diff --stat rm -rf /");
            Assertions.assertThat(decoded.statusText().contains("\n")).isFalse();
            Assertions.assertThat(decoded.statusText().contains("\r")).isFalse();

            Path stagedFile = dir.resolve("voice-transcript-preview.json");
            Assertions.assertThat(Files.isRegularFile(stagedFile)).isTrue();
            if (posix) {
                Assertions.assertThat(Files.getPosixFilePermissions(stagedFile)).isEqualTo(PosixFilePermissions.fromString("rw-------"));
            }
            Files.deleteIfExists(stagedFile);
            Path target = dir.resolve("other.json");
            Files.writeString(target, "{}");
            Files.createSymbolicLink(stagedFile, target);
            Assertions.assertThatExceptionOfType(Exception.class).isThrownBy(() -> forwarder.stageTranscriptPreviewFile(previewFrame));
        } finally {
            Files.walk(dir)
                    .sorted((a, b) -> b.compareTo(a))
                    .forEach(
                            p -> {
                                try {
                                    Files.deleteIfExists(p);
                                } catch (Exception ignored) {
                                }
                            });
        }
    }
}

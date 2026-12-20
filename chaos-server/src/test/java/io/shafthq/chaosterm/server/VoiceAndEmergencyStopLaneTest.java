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
import org.testng.Assert;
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
            Assert.assertThrows(Exception.class, () -> new VoiceIpcForwarder(missing).requireSecureDirectory());
            String frame = VoicePttFrames.encode(
                    new VoicePttFrames.Frame(VoicePttFrames.TYPE_START, "sid", 1L, new byte[0], null));
            for (int i = 0; i < VoiceIpcForwarder.MAX_QUEUE + 3; i++) {
                Assert.assertTrue(forwarder.offer(frame));
            }
            Assert.assertEquals(forwarder.queuedCount(), VoiceIpcForwarder.MAX_QUEUE);
            Assert.assertTrue(forwarder.droppedCount() >= 3);
            forwarder.clear();
            Assert.assertEquals(forwarder.queuedCount(), 0);
            if (posix) {
                Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwxr-xr-x"));
                Assert.assertThrows(Exception.class, forwarder::requireSecureDirectory);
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
            Assert.assertNotEquals(normalized, sharedFallback);
            Assert.assertTrue(normalized.getFileName().toString().startsWith("chaosterm-voice-ipc-"));
            Assert.assertFalse(normalized.getFileName().toString().equals("chaosterm-voice-ipc-fallback"));
            UserPrincipal owner = Files.getOwner(dir);
            Assert.assertTrue(VoiceIpcForwarder.sameUser(owner.getName(), System.getProperty("user.name")));
            VoiceIpcForwarder forwarder = new VoiceIpcForwarder(dir);
            forwarder.requireSecureDirectory();
            if (posix) {
                Set<PosixFilePermission> perms = Files.getPosixFilePermissions(dir);
                Assert.assertEquals(perms, PosixFilePermissions.fromString("rwx------"));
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
        Assert.assertEquals(ack.generationEpoch(), 1L);
        Assert.assertTrue(ack.latencyMs() <= EmergencyStopFrames.MAX_ACK_LATENCY_MS);
        Assert.assertEquals(lane.generationEpoch(), 1L);
        // Synthetic PTY flood stand-in: many encode/decode cycles must not block epoch bump.
        for (int i = 0; i < 200; i++) {
            EmergencyStopFrames.decodeStop(EmergencyStopFrames.encodeStop(stop));
        }
        EmergencyStopFrames.Ack second = lane.accept(stop, System.nanoTime(), System.nanoTime());
        Assert.assertEquals(second.generationEpoch(), 2L);
    }
}

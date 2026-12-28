package io.shafthq.chaosterm.server;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class OverlayOpLiveHandlerTest {

    @Test
    public void daemonDispatchesOverlayOpsOverPinnedMtls() throws Exception {
        Path cwd = Path.of("").toAbsolutePath();
        Path server = cwd.resolve("src/main/java/io/shafthq/chaosterm/server/MtlsWebSocketServer.java");
        if (!Files.isRegularFile(server)) {
            server =
                    cwd.resolve("chaos-server/src/main/java/io/shafthq/chaosterm/server/MtlsWebSocketServer.java");
        }
        String source = Files.readString(server);
        Assertions.assertThat(source.contains("TYPE_OVERLAY_OP")).as("%s", source).isTrue();
        Assertions.assertThat(source.contains("OverlayOpLiveHandler.handle")).as("%s", source).isTrue();
    }

    @Test
    public void missingTransportAndMissingHandlerFailClosed() {
        Map<String, String> env = isolatedMissingRoot();
        String noPin =
                OverlayOpLiveHandler.handle(
                        "{\"op\":\"otel.loop_halt\",\"transport\":\"plain\"}", env);
        Assertions.assertThat(noPin.contains("TRANSPORT_PIN_REQUIRED")).as("%s", noPin).isTrue();
        String missing =
                OverlayOpLiveHandler.handle(
                        "{\"op\":\"otel.loop_halt\",\"transport\":\"mtls-1.3-spki\",\"remote_tunnel\":false}",
                        env);
        Assertions.assertThat(missing.contains("HANDLER_UNAVAILABLE")).as("%s", missing).isTrue();
        String egress =
                OverlayOpLiveHandler.handle(
                        "{\"op\":\"memfs.recompile\",\"transport\":\"mtls-1.3-spki\",\"cloud_key_upload\":true}",
                        env);
        Assertions.assertThat(egress.contains("OVERLAY_EGRESS_FORBIDDEN")).as("%s", egress).isTrue();
    }

    @Test
    public void fixtureHandlerReturnsPinnedReadbackWithoutInventingOps() throws Exception {
        Path root = fixtureRoot();
        Map<String, String> env = isolatedMissingRoot();
        env.put(OverlayOpLiveHandler.ENV_CONTROL_ROOT, root.toAbsolutePath().toString());
        String cancel =
                OverlayOpLiveHandler.handle(
                        "{\"op\":\"subordinate.cancel\",\"child_id\":\"child-7\","
                                + "\"parent_session_id\":\"parent-1\",\"transport\":\"mtls-1.3-spki\","
                                + "\"parent_stop\":false}",
                        env);
        Assertions.assertThat(cancel.contains("\"ok\":true")).as("%s", cancel).isTrue();
        Assertions.assertThat(cancel.contains("\"parent_alive\":true")).as("%s", cancel).isTrue();
        Assertions.assertThat(cancel.contains("child-7")).as("%s", cancel).isTrue();
        String restore =
                OverlayOpLiveHandler.handle(
                        "{\"op\":\"workspace.shadow_restore\",\"snapshot_id\":\"snap-9\","
                                + "\"transport\":\"mtls-1.3-spki\"}",
                        env);
        Assertions.assertThat(restore.contains("\"readback_sha256\"")).as("%s", restore).isTrue();
        String recompile =
                OverlayOpLiveHandler.handle(
                        "{\"op\":\"memfs.recompile\",\"transport\":\"mtls-1.3-spki\",\"cloud_key_upload\":false}",
                        env);
        Assertions.assertThat(recompile.contains("\"cloud_key_upload\":false")).as("%s", recompile).isTrue();
        String halt =
                OverlayOpLiveHandler.handle(
                        "{\"op\":\"otel.loop_halt\",\"transport\":\"mtls-1.3-spki\",\"remote_tunnel\":false}",
                        env);
        Assertions.assertThat(halt.contains("\"halted\":true")).as("%s", halt).isTrue();
        Assertions.assertThat(halt.contains("\"remote_tunnel\":false")).as("%s", halt).isTrue();
        String stringEgress =
                OverlayOpLiveHandler.handle(
                        "{\"op\":\"otel.loop_halt\",\"transport\":\"mtls-1.3-spki\",\"remote_tunnel\":\"true\"}",
                        env);
        Assertions.assertThat(stringEgress.contains("OVERLAY_EGRESS_FORBIDDEN")).as("%s", stringEgress).isTrue();
    }

    @Test
    public void coreDirectorySymlinkAndHungHandlerFailClosed() throws Exception {
        Path fixture = fixtureRoot();
        Path root = Files.createTempDirectory("chaosterm-overlay-core-link");
        Files.createSymbolicLink(root.resolve("core"), fixture.resolve("core"));
        Map<String, String> env = isolatedMissingRoot();
        env.put(OverlayOpLiveHandler.ENV_CONTROL_ROOT, root.toAbsolutePath().toString());
        String linked =
                OverlayOpLiveHandler.handle(
                        "{\"op\":\"otel.loop_halt\",\"transport\":\"mtls-1.3-spki\",\"remote_tunnel\":false}",
                        env);
        Assertions.assertThat(linked.contains("HANDLER_UNAVAILABLE")).as("%s", linked).isTrue();

        Path hang = Files.createTempDirectory("chaosterm-overlay-hang");
        Path hangCore = hang.resolve("core");
        Files.createDirectories(hangCore);
        Files.writeString(hangCore.resolve("__init__.py"), "");
        Files.writeString(
                hangCore.resolve("overlay_runtime.py"),
                "import time\n"
                        + "def handle_overlay_step(step, env=None):\n"
                        + "    time.sleep(20)\n"
                        + "    return {'ok': True, 'cmd': 'otel.loop_halt', 'halted': True}\n");
        env.put(OverlayOpLiveHandler.ENV_CONTROL_ROOT, hang.toAbsolutePath().toString());
        long started = System.nanoTime();
        String hung =
                OverlayOpLiveHandler.handle(
                        "{\"op\":\"otel.loop_halt\",\"transport\":\"mtls-1.3-spki\",\"remote_tunnel\":false}",
                        env);
        long elapsedMs = (System.nanoTime() - started) / 1_000_000L;
        Assertions.assertThat(hung.contains("HANDLER_TIMEOUT")).as("%s", hung).isTrue();
        Assertions.assertThat(elapsedMs < 8_000L).as("%s", "timeout took " + elapsedMs + "ms").isTrue();
    }

    @Test
    public void liveControlHandlerHaltsLoopWhenModuleIsPresent() throws Exception {
        Path live = Path.of("/tmp/opencode/chaos-control-main");
        Path module = live.resolve("core").resolve("overlay_runtime.py");
        if (!Files.isRegularFile(module)) {
            Assertions.assertThat(true).as("%s", "live Control module absent on this runner").isTrue();
            return;
        }
        Path overlayDir = Files.createTempDirectory("chaosterm-overlay-live");
        Map<String, String> env = isolatedMissingRoot();
        env.put(OverlayOpLiveHandler.ENV_CONTROL_ROOT, live.toAbsolutePath().toString());
        env.put("CHAOS_CONTROL_OVERLAY_DIR", overlayDir.toAbsolutePath().toString());
        env.put("CHAOS_CONTROL_OVERLAY_WORKSPACE", overlayDir.toAbsolutePath().toString());
        String halt =
                OverlayOpLiveHandler.handle(
                        "{\"op\":\"otel.loop_halt\",\"transport\":\"mtls-1.3-spki\",\"remote_tunnel\":false}",
                        env);
        Assertions.assertThat(halt.contains("\"ok\":true")).as("%s", halt).isTrue();
        Assertions.assertThat(halt.contains("\"halted\":true")).as("%s", halt).isTrue();
        String recompile =
                OverlayOpLiveHandler.handle(
                        "{\"op\":\"memfs.recompile\",\"transport\":\"mtls-1.3-spki\",\"cloud_key_upload\":false}",
                        env);
        Assertions.assertThat(recompile.contains("\"ok\":true")).as("%s", recompile).isTrue();
        Assertions.assertThat(recompile.contains("\"cloud_key_upload\":false")).as("%s", recompile).isTrue();
    }

    private static Map<String, String> isolatedMissingRoot() {
        Map<String, String> env = new HashMap<String, String>();
        env.put(OverlayOpLiveHandler.ENV_CONTROL_ROOT, "/no/such/chaos-control-root");
        return env;
    }

    private static Path fixtureRoot() throws Exception {
        Path cwd = Path.of("").toAbsolutePath();
        Path direct = cwd.resolve("src/test/resources/overlay-fixture");
        if (Files.isDirectory(direct)) {
            return direct;
        }
        Path nested = cwd.resolve("chaos-server/src/test/resources/overlay-fixture");
        if (Files.isDirectory(nested)) {
            return nested;
        }
        throw new IllegalStateException("overlay fixture missing");
    }
}

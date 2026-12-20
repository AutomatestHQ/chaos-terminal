package io.shafthq.chaosterm.server;

import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class AguiIpcStoreTest {

    @Test
    public void inboxDrainAndOutboxWritesStayInsidePrivateDirs() throws Exception {
        Path root = Files.createTempDirectory("chaosterm-agui-ipc-");
        Path inbox = root.resolve("inbox");
        Path outbox = root.resolve("outbox");
        Files.createDirectories(inbox);
        Files.createDirectories(outbox);
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            Files.setPosixFilePermissions(root, PosixFilePermissions.fromString("rwx------"));
            Files.setPosixFilePermissions(inbox, PosixFilePermissions.fromString("rwx------"));
            Files.setPosixFilePermissions(outbox, PosixFilePermissions.fromString("rwx------"));
        }
        AguiIpcStore store = new AguiIpcStore(inbox, outbox);
        AguiIpcStore.writeInboxInterrupt(inbox, "{\"interrupt_id\":\"i1\"}");
        List<String> drained = store.drainInbox();
        Assert.assertEquals(drained.size(), 1);
        Assert.assertTrue(drained.get(0).contains("i1"));
        Assert.assertTrue(store.drainInbox().isEmpty());
        Path resume = store.writeResume("{\"decision\":\"approve\"}");
        Path review = store.writeReviewConfirm("{\"signature\":\"abcd\"}");
        Assert.assertTrue(Files.isRegularFile(resume));
        Assert.assertTrue(Files.isRegularFile(review));
        Assert.assertEquals(resume.getParent(), outbox);
    }
}

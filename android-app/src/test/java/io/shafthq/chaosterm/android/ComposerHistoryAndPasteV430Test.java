package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.android.TerminalKeyDockController.CommandHistoryNavigator;
import io.shafthq.chaosterm.android.TerminalKeyDockController.CommandHistoryNavigator.RecallStep;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Pure-JVM TestNG suite for v4.3.0 stacked {@code ↑}/{@code ↓} command-history navigation,
 * unsent composer draft preservation, fault-isolated disk persistence ({@code command_history_v1.json}),
 * non-destructive {@code ⏎ Line} paste bounds/sanitization, {@code >16 KiB} UTF-8 safe wire chunking,
 * and {@code combineDraftAndClipboardForPasteAndSend} composition rules.
 */
public final class ComposerHistoryAndPasteV430Test {

    @Test
    public void testUpDownHistoryRecallPreservesAndRestoresUnsentComposerDraft() {
        CommandHistoryNavigator nav = new CommandHistoryNavigator();
        Assert.assertTrue(nav.shouldDimUp(), "Empty history must dim Up arrow");
        Assert.assertTrue(nav.shouldDimDown(), "Empty history must dim Down arrow");

        // Recall on empty history leaves unsent draft untouched
        RecallStep emptyStep = nav.recall(-1, "draft in progress");
        Assert.assertFalse(emptyStep.changed());
        Assert.assertEquals(emptyStep.editorText(), "draft in progress");

        Assert.assertTrue(nav.recordSubmittedCommand("git status"));
        Assert.assertTrue(nav.recordSubmittedCommand("mvn -B test"));
        Assert.assertTrue(nav.recordSubmittedCommand("kubectl get pods -A"));
        Assert.assertEquals(nav.size(), 3);
        Assert.assertEquals(nav.historyCursor(), 3);
        Assert.assertFalse(nav.shouldDimUp(), "Up must be active when history is non-empty at bottom");
        Assert.assertTrue(nav.shouldDimDown(), "Down must be dimmed at live bottom draft slot");

        // User types an unsent multi-word draft, then presses ↑ three times
        final String unsentDraft = "docker compose -f prod.yml ";
        RecallStep up1 = nav.recall(-1, unsentDraft);
        Assert.assertTrue(up1.changed());
        Assert.assertEquals(up1.editorText(), "kubectl get pods -A");
        Assert.assertEquals(nav.historyCursor(), 2);
        Assert.assertEquals(nav.savedUnsentDraftBeforeHistory(), unsentDraft);
        Assert.assertFalse(nav.shouldDimUp());
        Assert.assertFalse(nav.shouldDimDown(), "Down must activate as soon as viewing history");

        RecallStep up2 = nav.recall(-1, up1.editorText());
        Assert.assertTrue(up2.changed());
        Assert.assertEquals(up2.editorText(), "mvn -B test");
        Assert.assertEquals(nav.historyCursor(), 1);

        RecallStep up3 = nav.recall(-1, up2.editorText());
        Assert.assertTrue(up3.changed());
        Assert.assertEquals(up3.editorText(), "git status");
        Assert.assertEquals(nav.historyCursor(), 0);
        Assert.assertTrue(nav.shouldDimUp(), "Up must dim at oldest index 0");
        Assert.assertFalse(nav.shouldDimDown());

        // Pressing ↑ again at index 0 clamps cleanly without wiping user edits or saved draft
        RecallStep upClamped = nav.recall(-1, "git status --short");
        Assert.assertFalse(upClamped.changed());
        Assert.assertEquals(upClamped.editorText(), "git status --short");
        Assert.assertEquals(nav.savedUnsentDraftBeforeHistory(), unsentDraft);

        // Step ↓ forward through history and back to the live bottom draft slot
        RecallStep down1 = nav.recall(+1, up3.editorText());
        Assert.assertTrue(down1.changed());
        Assert.assertEquals(down1.editorText(), "mvn -B test");
        Assert.assertEquals(nav.historyCursor(), 1);

        RecallStep down2 = nav.recall(+1, down1.editorText());
        Assert.assertTrue(down2.changed());
        Assert.assertEquals(down2.editorText(), "kubectl get pods -A");
        Assert.assertEquals(nav.historyCursor(), 2);

        RecallStep downToDraft = nav.recall(+1, down2.editorText());
        Assert.assertTrue(downToDraft.changed());
        Assert.assertEquals(
                downToDraft.editorText(),
                unsentDraft,
                "Stepping ↓ past newest history entry must restore savedUnsentDraftBeforeHistory verbatim!");
        Assert.assertEquals(nav.historyCursor(), 3);
        Assert.assertFalse(nav.shouldDimUp());
        Assert.assertTrue(nav.shouldDimDown(), "Down must dim once back at live draft slot");

        // Pressing ↓ while already at bottom draft slot never wipes current draft
        RecallStep downAtBottom = nav.recall(+1, unsentDraft + "up -d");
        Assert.assertFalse(downAtBottom.changed());
        Assert.assertEquals(downAtBottom.editorText(), unsentDraft + "up -d");

        // Submitting a command resets savedUnsentDraftBeforeHistory to "" and cursor to size()
        nav.recall(-1, "temporary unsent text");
        Assert.assertEquals(nav.savedUnsentDraftBeforeHistory(), "temporary unsent text");
        nav.recordSubmittedCommand("echo deployed");
        Assert.assertEquals(nav.savedUnsentDraftBeforeHistory(), "");
        Assert.assertEquals(nav.historyCursor(), 4);
    }

    @Test
    public void testCommandHistoryDiskPersistenceBoundsAndFaultIsolation() throws Exception {
        Path tmpDir = Files.createTempDirectory("chaosterm-hist-v430-");
        try {
            File sessionCacheFile = tmpDir.resolve("session_cache_v3.json").toFile();
            TerminalSessionDiskCache diskCache = new TerminalSessionDiskCache(sessionCacheFile);
            Assert.assertTrue(diskCache.loadCommandHistory().isEmpty());

            // Build 58 entries (exceeding 50 cap), plus a >4096 char oversize entry and duplicates
            StringBuilder oversize = new StringBuilder(4_200);
            for (int i = 0; i < 4_200; i++) {
                oversize.append('x');
            }
            List<String> input = new ArrayList<>();
            for (int i = 1; i <= 58; i++) {
                input.add("cmd-" + i);
            }
            input.add("cmd-58"); // consecutive duplicate must deduplicate
            input.add(oversize.toString()); // >4096 must be skipped

            diskCache.saveCommandHistoryAsync(input);
            Assert.assertTrue(
                    diskCache.awaitPendingAsyncFlush(2_000L),
                    "Async history flush must complete within timeout");

            File siblingHistoryFile = tmpDir.resolve("command_history_v1.json").toFile();
            Assert.assertTrue(
                    siblingHistoryFile.isFile(),
                    "Sibling command_history_v1.json must be written atomically");

            TerminalSessionDiskCache reloadedCache = new TerminalSessionDiskCache(sessionCacheFile);
            List<String> loaded = reloadedCache.loadCommandHistory();
            Assert.assertEquals(
                    loaded.size(),
                    50,
                    "Persisted command history must retain the 50 most recent bounded commands");
            Assert.assertEquals(loaded.get(0), "cmd-9");
            Assert.assertEquals(loaded.get(49), "cmd-58");

            // Corrupt JSON in command_history_v1.json must fault-isolate cleanly to empty list
            Files.write(
                    siblingHistoryFile.toPath(),
                    "{corrupt-json".getBytes(StandardCharsets.UTF_8));
            Assert.assertEquals(reloadedCache.loadCommandHistory(), Collections.emptyList());

            // Re-save valid commands and verify clearNow() purges command_history_v1.json
            reloadedCache.saveCommandHistoryNow(Arrays.asList("ls -la", "pwd"));
            Assert.assertEquals(reloadedCache.loadCommandHistory(), Arrays.asList("ls -la", "pwd"));
            reloadedCache.clearNow();
            Assert.assertFalse(siblingHistoryFile.exists(), "clearNow() must delete command_history_v1.json");
            Assert.assertTrue(reloadedCache.loadCommandHistory().isEmpty());
        } finally {
            Files.walk(tmpDir)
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
    public void testCombineDraftAndClipboardForPasteAndSendAllJoinModes() {
        // 1. Empty / null existing draft
        Assert.assertEquals(
                TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "", "kubectl logs pod-1\r\n"),
                "kubectl logs pod-1");
        Assert.assertEquals(
                TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        null, "echo ok\n"),
                "echo ok");

        // 2. Empty clipboard preserves normalized existing draft
        Assert.assertEquals(
                TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "git diff --staged\n", ""),
                "git diff --staged");

        // 3. Single-line draft without trailing space + single-line clipboard -> joins with " "
        Assert.assertEquals(
                TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "git cherry-pick", "ac3d36b"),
                "git cherry-pick ac3d36b");

        // 4. Trailing-space / tab / newline draft or leading-space clip -> direct concatenation
        Assert.assertEquals(
                TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "docker logs -f ", "api-worker-2"),
                "docker logs -f api-worker-2");
        Assert.assertEquals(
                TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "printf\t", "%s"),
                "printf\t%s");
        Assert.assertEquals(
                TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "export A=1\n", "export B=2"),
                "export A=1\nexport B=2");
        Assert.assertEquals(
                TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "ls", " -la /tmp"),
                "ls -la /tmp");

        // 5. Flag-prefix & path/quote/bracket prefixes ('/', '=', ':', '-', '@', '"', '\'', '(', '[')
        Assert.assertEquals(
                TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "./deploy.sh --token=", "tok_abc123"),
                "./deploy.sh --token=tok_abc123");
        Assert.assertEquals(
                TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "cat /var/log/", "syslog"),
                "cat /var/log/syslog");
        Assert.assertEquals(
                TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "ssh operator@", "10.0.0.5"),
                "ssh operator@10.0.0.5");
        Assert.assertEquals(
                TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "curl --", "compressed"),
                "curl --compressed");
        Assert.assertEquals(
                TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "git commit -m \"", "feat: paste"),
                "git commit -m \"feat: paste");

        // 6. Multi-line clipboard payload joins onto non-newline draft with '\n' without losing draft
        Assert.assertEquals(
                TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "cat << 'EOF'", "first line\r\nsecond line\r\nEOF\r\n"),
                "cat << 'EOF'\nfirst line\nsecond line\nEOF");

        // 7. Multi-line existing draft + single-line or multi-line clipboard
        Assert.assertEquals(
                TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "set -e\necho", "ready"),
                "set -e\necho ready");
        Assert.assertEquals(
                TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "set -e\necho step1", "echo step2\necho step3"),
                "set -e\necho step1\necho step2\necho step3");
    }

    @Test
    public void testLineComposerDirectPasteSanitizationBoundsAndUtf8Chunking() {
        // C0/C1 unsafe controls stripped while \t and \n preserved up to 65,536 chars
        String rawClip = "col1\tcol2\r\nrow2\u0007\u001b\u009b_clean\n";
        String sanitized = RawTerminalEditText.sanitizeLineComposerPasteText(rawClip);
        Assert.assertEquals(sanitized, "col1\tcol2\nrow2_clean\n");

        // Missing selection (-1, -1) appends at end instead of overwriting [0, editableLen]!
        Assert.assertEquals(
                RawTerminalEditText.resolveLinePasteReplaceBounds(12, -1, -1),
                new int[] {12, 12});
        // Reversed selection normalizes cleanly to [min, max]
        Assert.assertEquals(
                RawTerminalEditText.resolveLinePasteReplaceBounds(20, 14, 6),
                new int[] {6, 14});

        // >16 KiB multi-byte UTF-8 payload chunks strictly on codepoint boundaries
        StringBuilder bigPayload = new StringBuilder(22_000);
        for (int i = 0; i < 4_500; i++) {
            bigPayload.append("α🚀z"); // 2 + 4 + 1 = 7 UTF-8 bytes per iteration -> 31,500 UTF-8 bytes
        }
        String original = bigPayload.toString();
        List<String> chunks =
                TerminalKeyDockController.splitWirePayloadIntoSafeChunks(
                        original, TerminalKeyDockController.MAX_WIRE_DISPATCH_CHUNK_UTF8_BYTES);
        Assert.assertTrue(chunks.size() >= 2, "31.5 KB UTF-8 payload must split across >= 2 chunks");
        StringBuilder reassembled = new StringBuilder(original.length());
        for (String c : chunks) {
            int utf8Len = c.getBytes(StandardCharsets.UTF_8).length;
            Assert.assertTrue(
                    utf8Len <= TerminalKeyDockController.MAX_WIRE_DISPATCH_CHUNK_UTF8_BYTES,
                    "Chunk exceeded 16 KiB cap: " + utf8Len);
            reassembled.append(c);
        }
        Assert.assertEquals(
                reassembled.toString(),
                original,
                "UTF-8 chunking must preserve every surrogate pair and multi-byte character losslessly");
    }
}

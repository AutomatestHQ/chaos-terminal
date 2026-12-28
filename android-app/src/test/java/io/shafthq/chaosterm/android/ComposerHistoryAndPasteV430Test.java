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
import org.assertj.core.api.Assertions;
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
        Assertions.assertThat(nav.shouldDimUp()).as("%s", "Empty history must dim Up arrow").isTrue();
        Assertions.assertThat(nav.shouldDimDown()).as("%s", "Empty history must dim Down arrow").isTrue();

        // Recall on empty history leaves unsent draft untouched
        RecallStep emptyStep = nav.recall(-1, "draft in progress");
        Assertions.assertThat(emptyStep.changed()).isFalse();
        Assertions.assertThat(emptyStep.editorText()).isEqualTo("draft in progress");

        Assertions.assertThat(nav.recordSubmittedCommand("git status")).isTrue();
        Assertions.assertThat(nav.recordSubmittedCommand("mvn -B test")).isTrue();
        Assertions.assertThat(nav.recordSubmittedCommand("kubectl get pods -A")).isTrue();
        Assertions.assertThat(nav.size()).isEqualTo(3);
        Assertions.assertThat(nav.historyCursor()).isEqualTo(3);
        Assertions.assertThat(nav.shouldDimUp()).as("%s", "Up must be active when history is non-empty at bottom").isFalse();
        Assertions.assertThat(nav.shouldDimDown()).as("%s", "Down must be dimmed at live bottom draft slot").isTrue();

        // User types an unsent multi-word draft, then presses ↑ three times
        final String unsentDraft = "docker compose -f prod.yml ";
        RecallStep up1 = nav.recall(-1, unsentDraft);
        Assertions.assertThat(up1.changed()).isTrue();
        Assertions.assertThat(up1.editorText()).isEqualTo("kubectl get pods -A");
        Assertions.assertThat(nav.historyCursor()).isEqualTo(2);
        Assertions.assertThat(nav.savedUnsentDraftBeforeHistory()).isEqualTo(unsentDraft);
        Assertions.assertThat(nav.shouldDimUp()).isFalse();
        Assertions.assertThat(nav.shouldDimDown()).as("%s", "Down must activate as soon as viewing history").isFalse();

        RecallStep up2 = nav.recall(-1, up1.editorText());
        Assertions.assertThat(up2.changed()).isTrue();
        Assertions.assertThat(up2.editorText()).isEqualTo("mvn -B test");
        Assertions.assertThat(nav.historyCursor()).isEqualTo(1);

        RecallStep up3 = nav.recall(-1, up2.editorText());
        Assertions.assertThat(up3.changed()).isTrue();
        Assertions.assertThat(up3.editorText()).isEqualTo("git status");
        Assertions.assertThat(nav.historyCursor()).isEqualTo(0);
        Assertions.assertThat(nav.shouldDimUp()).as("%s", "Up must dim at oldest index 0").isTrue();
        Assertions.assertThat(nav.shouldDimDown()).isFalse();

        // Pressing ↑ again at index 0 clamps cleanly without wiping user edits or saved draft
        RecallStep upClamped = nav.recall(-1, "git status --short");
        Assertions.assertThat(upClamped.changed()).isFalse();
        Assertions.assertThat(upClamped.editorText()).isEqualTo("git status --short");
        Assertions.assertThat(nav.savedUnsentDraftBeforeHistory()).isEqualTo(unsentDraft);

        // Step ↓ forward through history and back to the live bottom draft slot
        RecallStep down1 = nav.recall(+1, up3.editorText());
        Assertions.assertThat(down1.changed()).isTrue();
        Assertions.assertThat(down1.editorText()).isEqualTo("mvn -B test");
        Assertions.assertThat(nav.historyCursor()).isEqualTo(1);

        RecallStep down2 = nav.recall(+1, down1.editorText());
        Assertions.assertThat(down2.changed()).isTrue();
        Assertions.assertThat(down2.editorText()).isEqualTo("kubectl get pods -A");
        Assertions.assertThat(nav.historyCursor()).isEqualTo(2);

        RecallStep downToDraft = nav.recall(+1, down2.editorText());
        Assertions.assertThat(downToDraft.changed()).isTrue();
        Assertions.assertThat(downToDraft.editorText()).as("%s", "Stepping ↓ past newest history entry must restore savedUnsentDraftBeforeHistory verbatim!").isEqualTo(unsentDraft);
        Assertions.assertThat(nav.historyCursor()).isEqualTo(3);
        Assertions.assertThat(nav.shouldDimUp()).isFalse();
        Assertions.assertThat(nav.shouldDimDown()).as("%s", "Down must dim once back at live draft slot").isTrue();

        // Pressing ↓ while already at bottom draft slot never wipes current draft
        RecallStep downAtBottom = nav.recall(+1, unsentDraft + "up -d");
        Assertions.assertThat(downAtBottom.changed()).isFalse();
        Assertions.assertThat(downAtBottom.editorText()).isEqualTo(unsentDraft + "up -d");

        // Submitting a command resets savedUnsentDraftBeforeHistory to "" and cursor to size()
        nav.recall(-1, "temporary unsent text");
        Assertions.assertThat(nav.savedUnsentDraftBeforeHistory()).isEqualTo("temporary unsent text");
        nav.recordSubmittedCommand("echo deployed");
        Assertions.assertThat(nav.savedUnsentDraftBeforeHistory()).isEqualTo("");
        Assertions.assertThat(nav.historyCursor()).isEqualTo(4);
    }

    @Test
    public void testCommandHistoryDiskPersistenceBoundsAndFaultIsolation() throws Exception {
        Path tmpDir = Files.createTempDirectory("chaosterm-hist-v430-");
        try {
            File sessionCacheFile = tmpDir.resolve("session_cache_v3.json").toFile();
            TerminalSessionDiskCache diskCache = new TerminalSessionDiskCache(sessionCacheFile);
            Assertions.assertThat(diskCache.loadCommandHistory().isEmpty()).isTrue();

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
            Assertions.assertThat(diskCache.awaitPendingAsyncFlush(2_000L)).as("%s", "Async history flush must complete within timeout").isTrue();

            File siblingHistoryFile = tmpDir.resolve("command_history_v1.json").toFile();
            Assertions.assertThat(siblingHistoryFile.isFile()).as("%s", "Sibling command_history_v1.json must be written atomically").isTrue();

            TerminalSessionDiskCache reloadedCache = new TerminalSessionDiskCache(sessionCacheFile);
            List<String> loaded = reloadedCache.loadCommandHistory();
            Assertions.assertThat(loaded.size()).as("%s", "Persisted command history must retain the 50 most recent bounded commands").isEqualTo(50);
            Assertions.assertThat(loaded.get(0)).isEqualTo("cmd-9");
            Assertions.assertThat(loaded.get(49)).isEqualTo("cmd-58");

            // Corrupt JSON in command_history_v1.json must fault-isolate cleanly to empty list
            Files.write(
                    siblingHistoryFile.toPath(),
                    "{corrupt-json".getBytes(StandardCharsets.UTF_8));
            Assertions.assertThat(reloadedCache.loadCommandHistory()).isEqualTo(Collections.emptyList());

            // Re-save valid commands and verify clearNow() purges command_history_v1.json
            reloadedCache.saveCommandHistoryNow(Arrays.asList("ls -la", "pwd"));
            Assertions.assertThat(reloadedCache.loadCommandHistory()).isEqualTo(Arrays.asList("ls -la", "pwd"));
            reloadedCache.clearNow();
            Assertions.assertThat(siblingHistoryFile.exists()).as("%s", "clearNow() must delete command_history_v1.json").isFalse();
            Assertions.assertThat(reloadedCache.loadCommandHistory().isEmpty()).isTrue();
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
        Assertions.assertThat(TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "", "kubectl logs pod-1\r\n")).isEqualTo("kubectl logs pod-1");
        Assertions.assertThat(TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        null, "echo ok\n")).isEqualTo("echo ok");

        // 2. Empty clipboard preserves normalized existing draft
        Assertions.assertThat(TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "git diff --staged\n", "")).isEqualTo("git diff --staged");

        // 3. Single-line draft without trailing space + single-line clipboard -> joins with " "
        Assertions.assertThat(TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "git cherry-pick", "ac3d36b")).isEqualTo("git cherry-pick ac3d36b");

        // 4. Trailing-space / tab / newline draft or leading-space clip -> direct concatenation
        Assertions.assertThat(TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "docker logs -f ", "api-worker-2")).isEqualTo("docker logs -f api-worker-2");
        Assertions.assertThat(TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "printf\t", "%s")).isEqualTo("printf\t%s");
        Assertions.assertThat(TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "export A=1\n", "export B=2")).isEqualTo("export A=1\nexport B=2");
        Assertions.assertThat(TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "ls", " -la /tmp")).isEqualTo("ls -la /tmp");

        // 5. Flag-prefix & path/quote/bracket prefixes ('/', '=', ':', '-', '@', '"', '\'', '(', '[')
        Assertions.assertThat(TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "./deploy.sh --token=", "tok_abc123")).isEqualTo("./deploy.sh --token=tok_abc123");
        Assertions.assertThat(TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "cat /var/log/", "syslog")).isEqualTo("cat /var/log/syslog");
        Assertions.assertThat(TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "ssh operator@", "10.0.0.5")).isEqualTo("ssh operator@10.0.0.5");
        Assertions.assertThat(TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "curl --", "compressed")).isEqualTo("curl --compressed");
        Assertions.assertThat(TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "git commit -m \"", "feat: paste")).isEqualTo("git commit -m \"feat: paste");

        // 6. Multi-line clipboard payload joins onto non-newline draft with '\n' without losing draft
        Assertions.assertThat(TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "cat << 'EOF'", "first line\r\nsecond line\r\nEOF\r\n")).isEqualTo("cat << 'EOF'\nfirst line\nsecond line\nEOF");

        // 7. Multi-line existing draft + single-line or multi-line clipboard
        Assertions.assertThat(TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "set -e\necho", "ready")).isEqualTo("set -e\necho ready");
        Assertions.assertThat(TerminalKeyDockController.combineDraftAndClipboardForPasteAndSend(
                        "set -e\necho step1", "echo step2\necho step3")).isEqualTo("set -e\necho step1\necho step2\necho step3");
    }

    @Test
    public void testLineComposerDirectPasteSanitizationBoundsAndUtf8Chunking() {
        // C0/C1 unsafe controls stripped while \t and \n preserved up to 65,536 chars
        String rawClip = "col1\tcol2\r\nrow2\u0007\u001b\u009b_clean\n";
        String sanitized = RawTerminalEditText.sanitizeLineComposerPasteText(rawClip);
        Assertions.assertThat(sanitized).isEqualTo("col1\tcol2\nrow2_clean\n");

        // Missing selection (-1, -1) appends at end instead of overwriting [0, editableLen]!
        Assertions.assertThat(RawTerminalEditText.resolveLinePasteReplaceBounds(12, -1, -1)).isEqualTo(new int[] {12, 12});
        // Reversed selection normalizes cleanly to [min, max]
        Assertions.assertThat(RawTerminalEditText.resolveLinePasteReplaceBounds(20, 14, 6)).isEqualTo(new int[] {6, 14});

        // >16 KiB multi-byte UTF-8 payload chunks strictly on codepoint boundaries
        StringBuilder bigPayload = new StringBuilder(22_000);
        for (int i = 0; i < 4_500; i++) {
            bigPayload.append("α🚀z"); // 2 + 4 + 1 = 7 UTF-8 bytes per iteration -> 31,500 UTF-8 bytes
        }
        String original = bigPayload.toString();
        List<String> chunks =
                TerminalKeyDockController.splitWirePayloadIntoSafeChunks(
                        original, TerminalKeyDockController.MAX_WIRE_DISPATCH_CHUNK_UTF8_BYTES);
        Assertions.assertThat(chunks.size() >= 2).as("%s", "31.5 KB UTF-8 payload must split across >= 2 chunks").isTrue();
        StringBuilder reassembled = new StringBuilder(original.length());
        for (String c : chunks) {
            int utf8Len = c.getBytes(StandardCharsets.UTF_8).length;
            Assertions.assertThat(utf8Len <= TerminalKeyDockController.MAX_WIRE_DISPATCH_CHUNK_UTF8_BYTES).as("%s", "Chunk exceeded 16 KiB cap: " + utf8Len).isTrue();
            reassembled.append(c);
        }
        Assertions.assertThat(reassembled.toString()).as("%s", "UTF-8 chunking must preserve every surrogate pair and multi-byte character losslessly").isEqualTo(original);
    }
}

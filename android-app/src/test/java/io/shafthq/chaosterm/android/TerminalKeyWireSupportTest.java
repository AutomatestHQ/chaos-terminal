package io.shafthq.chaosterm.android;

import android.view.KeyEvent;
import io.shafthq.chaosterm.core.ModifierStateMachine;
import io.shafthq.chaosterm.core.TerminalKeyEncoder.SpecialKey;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Pure-JVM TestNG suite covering key-mapping, composer framing, bracketed-paste heuristics,
 * UTF-8 wire chunking, and echo-summary formatting in {@link TerminalKeyWireSupport}.
 */
public final class TerminalKeyWireSupportTest {

    @Test
    public void testIsEmptyOrNewlineOnlyDraft() {
        Assert.assertTrue(TerminalKeyWireSupport.isEmptyOrNewlineOnlyDraft(null));
        Assert.assertTrue(TerminalKeyWireSupport.isEmptyOrNewlineOnlyDraft(""));
        Assert.assertTrue(TerminalKeyWireSupport.isEmptyOrNewlineOnlyDraft("\n\r\n"));
        Assert.assertFalse(TerminalKeyWireSupport.isEmptyOrNewlineOnlyDraft(" "));
        Assert.assertFalse(TerminalKeyWireSupport.isEmptyOrNewlineOnlyDraft("ls\n"));
    }

    @Test
    public void testBuildLineComposerSendWireFrames() {
        Assert.assertEquals(
                TerminalKeyWireSupport.buildLineComposerSendWireFrames(null, true),
                Collections.singletonList("\r"));
        Assert.assertEquals(
                TerminalKeyWireSupport.buildLineComposerSendWireFrames("\r\n\n", true),
                Collections.singletonList("\r"));
        // Unsafe C0/C1 control-only draft collapses to empty frame list after sanitization.
        Assert.assertTrue(
                TerminalKeyWireSupport.buildLineComposerSendWireFrames("\u0007\u009B", true)
                        .isEmpty());

        List<String> singleLine =
                TerminalKeyWireSupport.buildLineComposerSendWireFrames("echo hi\r\n", true);
        Assert.assertEquals(singleLine, Arrays.asList("echo hi", "\r"));
        Assert.assertThrows(UnsupportedOperationException.class, () -> singleLine.add("x"));

        Assert.assertEquals(
                TerminalKeyWireSupport.buildLineComposerSendWireFrames("a\r\nb\n", false),
                Arrays.asList("a\nb", "\r"));
        Assert.assertEquals(
                TerminalKeyWireSupport.buildLineComposerSendWireFrames("a\r\nb\n", true),
                Arrays.asList("\033[200~a\nb\033[201~", "\r"));
    }

    @Test
    public void testFormatSpokenArmedChordDescription() {
        Assert.assertEquals(
                TerminalKeyWireSupport.formatSpokenArmedChordDescription(
                        ModifierStateMachine.State.LATCHED,
                        ModifierStateMachine.State.OFF,
                        ModifierStateMachine.State.LOCKED),
                "Armed chord: Control latched, Shift locked. Tap Clear to disarm.");
        Assert.assertEquals(
                TerminalKeyWireSupport.formatSpokenArmedChordDescription(
                        ModifierStateMachine.State.LOCKED,
                        ModifierStateMachine.State.LATCHED,
                        ModifierStateMachine.State.LATCHED),
                "Armed chord: Control locked, Alt latched, Shift latched. Tap Clear to disarm.");
    }

    @Test
    public void testKeyCodeClassifiersAndSpecialKeyMapping() {
        Assert.assertTrue(
                TerminalKeyWireSupport.isUiNavigationOrActivateKeyCode(KeyEvent.KEYCODE_ENTER));
        Assert.assertTrue(
                TerminalKeyWireSupport.isUiNavigationOrActivateKeyCode(
                        KeyEvent.KEYCODE_NUMPAD_ENTER));
        Assert.assertTrue(
                TerminalKeyWireSupport.isUiNavigationOrActivateKeyCode(
                        KeyEvent.KEYCODE_DPAD_CENTER));
        Assert.assertTrue(
                TerminalKeyWireSupport.isUiNavigationOrActivateKeyCode(KeyEvent.KEYCODE_TAB));
        Assert.assertTrue(
                TerminalKeyWireSupport.isUiNavigationOrActivateKeyCode(KeyEvent.KEYCODE_DPAD_UP));
        Assert.assertFalse(
                TerminalKeyWireSupport.isUiNavigationOrActivateKeyCode(KeyEvent.KEYCODE_A));

        Assert.assertTrue(TerminalKeyWireSupport.isPureModifierKeyCode(KeyEvent.KEYCODE_CTRL_LEFT));
        Assert.assertTrue(TerminalKeyWireSupport.isPureModifierKeyCode(KeyEvent.KEYCODE_ALT_RIGHT));
        Assert.assertTrue(
                TerminalKeyWireSupport.isPureModifierKeyCode(KeyEvent.KEYCODE_SHIFT_LEFT));
        Assert.assertTrue(TerminalKeyWireSupport.isPureModifierKeyCode(KeyEvent.KEYCODE_META_RIGHT));
        Assert.assertTrue(TerminalKeyWireSupport.isPureModifierKeyCode(KeyEvent.KEYCODE_CAPS_LOCK));
        Assert.assertTrue(TerminalKeyWireSupport.isPureModifierKeyCode(KeyEvent.KEYCODE_FUNCTION));
        Assert.assertFalse(TerminalKeyWireSupport.isPureModifierKeyCode(KeyEvent.KEYCODE_SPACE));

        Assert.assertEquals(
                TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_ESCAPE),
                SpecialKey.ESCAPE);
        Assert.assertEquals(
                TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_TAB), SpecialKey.TAB);
        Assert.assertEquals(
                TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_ENTER),
                SpecialKey.ENTER);
        Assert.assertEquals(
                TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_NUMPAD_ENTER),
                SpecialKey.ENTER);
        Assert.assertEquals(
                TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_DEL),
                SpecialKey.BACKSPACE);
        Assert.assertEquals(
                TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_FORWARD_DEL),
                SpecialKey.DELETE);
        Assert.assertEquals(
                TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_INSERT),
                SpecialKey.INSERT);
        Assert.assertEquals(
                TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_DPAD_LEFT),
                SpecialKey.LEFT);
        Assert.assertEquals(
                TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_DPAD_RIGHT),
                SpecialKey.RIGHT);
        Assert.assertEquals(
                TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_MOVE_HOME),
                SpecialKey.HOME);
        Assert.assertEquals(
                TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_MOVE_END),
                SpecialKey.END);
        Assert.assertEquals(
                TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_PAGE_UP),
                SpecialKey.PAGE_UP);
        Assert.assertEquals(
                TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_PAGE_DOWN),
                SpecialKey.PAGE_DOWN);
        Assert.assertEquals(
                TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_F1), SpecialKey.F1);
        Assert.assertEquals(
                TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_F12),
                SpecialKey.F12);
        Assert.assertNull(TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_A));
    }

    @Test
    public void testMatchesBracketedCapableShellOrAgent() {
        Assert.assertTrue(
                TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent("-bash", "/bin/sh"));
        Assert.assertTrue(
                TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent(
                        "env FOO=1 claude-code --resume", "/bin/sh"));
        Assert.assertTrue(
                TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent(
                        "\"C:\\Program Files\\Git\\bin\\bash.exe\" -l", ""));
        Assert.assertTrue(
                TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent(
                        "C:\\Program Files\\PowerShell\\7\\pwsh.exe -NoLogo", ""));
        Assert.assertTrue(
                TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent(
                        "/mnt/c/Program Files/Git/usr/bin/bash.exe", ""));
        Assert.assertTrue(
                TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent("", "/usr/bin/python3.12"));
        Assert.assertTrue(
                TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent("codex-cli", "/bin/sh"));
        Assert.assertTrue(
                TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent("gemini-cli", "/bin/sh"));

        Assert.assertFalse(
                TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent("cat file.txt", "/bin/bash"));
        Assert.assertFalse(
                TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent("nc host 4444", "/bin/zsh"));
        Assert.assertFalse(
                TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent("dd if=/dev/zero", "/bin/bash"));
        Assert.assertFalse(
                TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent(
                        "C:\\scripts\\run.bat C:\\Program Files\\bin\\bash.exe", ""));
        Assert.assertFalse(
                TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent(null, null));
        Assert.assertFalse(
                TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent("\"\"", "/bin/sh"));
    }

    @Test
    public void testShouldUseBracketedPasteForSession() {
        Assert.assertFalse(TerminalKeyWireSupport.shouldUseBracketedPasteForSession(null, true));

        TerminalSessionModel shPty =
                new TerminalSessionModel("p1", "Sh", "pty", "~", "/bin/sh", true, 0, false);
        Assert.assertFalse(TerminalKeyWireSupport.shouldUseBracketedPasteForSession(shPty, false));
        Assert.assertFalse(TerminalKeyWireSupport.shouldUseBracketedPasteForSession(shPty, true));

        TerminalSessionModel bashPty =
                new TerminalSessionModel("p2", "Bash", "pty", "~", "/bin/bash", true, 0, false);
        Assert.assertFalse(TerminalKeyWireSupport.shouldUseBracketedPasteForSession(bashPty, false));
        Assert.assertTrue(TerminalKeyWireSupport.shouldUseBracketedPasteForSession(bashPty, true));

        // Explicit ?2004h enables bracketed paste even for single-line /bin/sh input.
        shPty.buffer().appendAnsi("\033[?2004h");
        Assert.assertTrue(TerminalKeyWireSupport.shouldUseBracketedPasteForSession(shPty, false));

        // Desktop-shared session enables bracketed paste on multi-line/large pastes even for /bin/sh.
        TerminalSessionModel desk =
                new TerminalSessionModel("tmux:1", "Desk", "tmux", "~", "/bin/sh", true, 0, false);
        Assert.assertTrue(desk.isDesktopSharedSession());
        Assert.assertTrue(TerminalKeyWireSupport.shouldUseBracketedPasteForSession(desk, true));
        Assert.assertFalse(TerminalKeyWireSupport.shouldUseBracketedPasteForSession(desk, false));
    }

    @Test
    public void testComputePostPayloadCrDelayMsAndInterruptSequence() {
        Assert.assertEquals(TerminalKeyWireSupport.computePostPayloadCrDelayMs(0, 1024, 45L), 45L);
        Assert.assertEquals(
                TerminalKeyWireSupport.computePostPayloadCrDelayMs(-5, 0, 45L), 45L);
        Assert.assertEquals(
                TerminalKeyWireSupport.computePostPayloadCrDelayMs(2049, 1024, 45L), 45L + 36L);
        Assert.assertEquals(
                TerminalKeyWireSupport.computePostPayloadCrDelayMs(1_000_000, 1024, 45L), 650L);

        Assert.assertTrue(TerminalKeyWireSupport.isInterruptWireSequence("\u0003"));
        Assert.assertTrue(TerminalKeyWireSupport.isInterruptWireSequence("\u001B[99;5u"));
        Assert.assertTrue(TerminalKeyWireSupport.isInterruptWireSequence("\u001B[67;5u"));
        Assert.assertFalse(TerminalKeyWireSupport.isInterruptWireSequence("\u0004"));
        Assert.assertFalse(TerminalKeyWireSupport.isInterruptWireSequence(null));
    }

    @Test
    public void testSplitWirePayloadIntoSafeChunks() {
        Assert.assertTrue(TerminalKeyWireSupport.splitWirePayloadIntoSafeChunks(null, 32).isEmpty());
        Assert.assertTrue(TerminalKeyWireSupport.splitWirePayloadIntoSafeChunks("", 32).isEmpty());
        Assert.assertEquals(
                TerminalKeyWireSupport.splitWirePayloadIntoSafeChunks("hello", 32),
                Collections.singletonList("hello"));

        // 13 bytes before 🚀 puts the clamped 16-byte UTF-8 boundary mid-surrogate-pair.
        String mixed = "aéم中😀x🚀b漢cdefghijklmnop";
        List<String> chunks = TerminalKeyWireSupport.splitWirePayloadIntoSafeChunks(mixed, 4);
        // Cap below 16 clamps to 16 UTF-8 bytes.
        Assert.assertEquals(chunks.get(0), "aéم中😀x");
        StringBuilder joined = new StringBuilder();
        for (String chunk : chunks) {
            int bytes = chunk.getBytes(StandardCharsets.UTF_8).length;
            Assert.assertTrue(bytes > 0 && bytes <= 16);
            Assert.assertFalse(Character.isHighSurrogate(chunk.charAt(chunk.length() - 1)));
            Assert.assertFalse(Character.isLowSurrogate(chunk.charAt(0)));
            joined.append(chunk);
        }
        Assert.assertEquals(joined.toString(), mixed);
        Assert.assertThrows(UnsupportedOperationException.class, () -> chunks.add("z"));
    }

    @Test
    public void testCombineDraftAndClipboardForPasteAndSend() {
        Assert.assertEquals(
                TerminalKeyWireSupport.combineDraftAndClipboardForPasteAndSend("", "echo\r\nok\n"),
                "echo\nok");
        Assert.assertEquals(
                TerminalKeyWireSupport.combineDraftAndClipboardForPasteAndSend("ls ", "\u0007"),
                "ls ");
        Assert.assertEquals(
                TerminalKeyWireSupport.combineDraftAndClipboardForPasteAndSend("\u0007", "pwd"),
                "pwd");
        Assert.assertEquals(
                TerminalKeyWireSupport.combineDraftAndClipboardForPasteAndSend("git", "status"),
                "git status");
        Assert.assertEquals(
                TerminalKeyWireSupport.combineDraftAndClipboardForPasteAndSend("cd /tmp/", "app"),
                "cd /tmp/app");
        Assert.assertEquals(
                TerminalKeyWireSupport.combineDraftAndClipboardForPasteAndSend("echo ", "hi"),
                "echo hi");
        Assert.assertEquals(
                TerminalKeyWireSupport.combineDraftAndClipboardForPasteAndSend("cat <<EOF", "a\nb"),
                "cat <<EOF\na\nb");
    }

    @Test
    public void testFormatCommandEchoSummary() {
        Assert.assertEquals(TerminalKeyWireSupport.formatCommandEchoSummary(null, 20), "");
        Assert.assertEquals(TerminalKeyWireSupport.formatCommandEchoSummary("", 20), "");
        Assert.assertEquals(
                TerminalKeyWireSupport.formatCommandEchoSummary("  echo\t\tfoo\r\n  bar  ", 40),
                "echo foo   bar");
        Assert.assertEquals(
                TerminalKeyWireSupport.formatCommandEchoSummary("abcdef", 4),
                "abcd … (6 chars)");

        // Truncating right between a UTF-16 surrogate pair must backtrack before the high surrogate.
        String withEmoji = "ab😀cd";
        String summary = TerminalKeyWireSupport.formatCommandEchoSummary(withEmoji, 3);
        Assert.assertEquals(summary, "ab … (6 chars)");
        Assert.assertFalse(summary.chars().anyMatch(c -> Character.isHighSurrogate((char) c)));
    }
}

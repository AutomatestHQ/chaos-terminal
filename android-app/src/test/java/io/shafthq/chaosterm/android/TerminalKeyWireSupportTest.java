package io.shafthq.chaosterm.android;

import android.view.KeyEvent;
import io.shafthq.chaosterm.core.ModifierStateMachine;
import io.shafthq.chaosterm.core.TerminalKeyEncoder.SpecialKey;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Pure-JVM TestNG suite covering key-mapping, composer framing, bracketed-paste heuristics,
 * UTF-8 wire chunking, and echo-summary formatting in {@link TerminalKeyWireSupport}.
 */
public final class TerminalKeyWireSupportTest {

    @Test
    public void testIsEmptyOrNewlineOnlyDraft() {
        Assertions.assertThat(TerminalKeyWireSupport.isEmptyOrNewlineOnlyDraft(null)).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.isEmptyOrNewlineOnlyDraft("")).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.isEmptyOrNewlineOnlyDraft("\n\r\n")).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.isEmptyOrNewlineOnlyDraft(" ")).isFalse();
        Assertions.assertThat(TerminalKeyWireSupport.isEmptyOrNewlineOnlyDraft("ls\n")).isFalse();
    }

    @Test
    public void testBuildLineComposerSendWireFrames() {
        Assertions.assertThat(TerminalKeyWireSupport.buildLineComposerSendWireFrames(null, true)).isEqualTo(Collections.singletonList("\r"));
        Assertions.assertThat(TerminalKeyWireSupport.buildLineComposerSendWireFrames("\r\n\n", true)).isEqualTo(Collections.singletonList("\r"));
        // Unsafe C0/C1 control-only draft collapses to empty frame list after sanitization.
        Assertions.assertThat(TerminalKeyWireSupport.buildLineComposerSendWireFrames("\u0007\u009B", true)
                        .isEmpty()).isTrue();

        List<String> singleLine =
                TerminalKeyWireSupport.buildLineComposerSendWireFrames("echo hi\r\n", true);
        Assertions.assertThat(singleLine).isEqualTo(Arrays.asList("echo hi", "\r"));
        Assertions.assertThatExceptionOfType(UnsupportedOperationException.class).isThrownBy(() -> singleLine.add("x"));

        Assertions.assertThat(TerminalKeyWireSupport.buildLineComposerSendWireFrames("a\r\nb\n", false)).isEqualTo(Arrays.asList("a\nb", "\r"));
        Assertions.assertThat(TerminalKeyWireSupport.buildLineComposerSendWireFrames("a\r\nb\n", true)).isEqualTo(Arrays.asList("\033[200~a\nb\033[201~", "\r"));
    }

    @Test
    public void testFormatSpokenArmedChordDescription() {
        Assertions.assertThat(TerminalKeyWireSupport.formatSpokenArmedChordDescription(
                        ModifierStateMachine.State.LATCHED,
                        ModifierStateMachine.State.OFF,
                        ModifierStateMachine.State.LOCKED)).isEqualTo("Armed chord: Control latched, Shift locked. Tap Clear to disarm.");
        Assertions.assertThat(TerminalKeyWireSupport.formatSpokenArmedChordDescription(
                        ModifierStateMachine.State.LOCKED,
                        ModifierStateMachine.State.LATCHED,
                        ModifierStateMachine.State.LATCHED)).isEqualTo("Armed chord: Control locked, Alt latched, Shift latched. Tap Clear to disarm.");
    }

    @Test
    public void testKeyCodeClassifiersAndSpecialKeyMapping() {
        Assertions.assertThat(TerminalKeyWireSupport.isUiNavigationOrActivateKeyCode(KeyEvent.KEYCODE_ENTER)).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.isUiNavigationOrActivateKeyCode(
                        KeyEvent.KEYCODE_NUMPAD_ENTER)).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.isUiNavigationOrActivateKeyCode(
                        KeyEvent.KEYCODE_DPAD_CENTER)).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.isUiNavigationOrActivateKeyCode(KeyEvent.KEYCODE_TAB)).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.isUiNavigationOrActivateKeyCode(KeyEvent.KEYCODE_DPAD_UP)).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.isUiNavigationOrActivateKeyCode(KeyEvent.KEYCODE_A)).isFalse();

        Assertions.assertThat(TerminalKeyWireSupport.isPureModifierKeyCode(KeyEvent.KEYCODE_CTRL_LEFT)).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.isPureModifierKeyCode(KeyEvent.KEYCODE_ALT_RIGHT)).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.isPureModifierKeyCode(KeyEvent.KEYCODE_SHIFT_LEFT)).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.isPureModifierKeyCode(KeyEvent.KEYCODE_META_RIGHT)).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.isPureModifierKeyCode(KeyEvent.KEYCODE_CAPS_LOCK)).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.isPureModifierKeyCode(KeyEvent.KEYCODE_FUNCTION)).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.isPureModifierKeyCode(KeyEvent.KEYCODE_SPACE)).isFalse();

        Assertions.assertThat(TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_ESCAPE)).isEqualTo(SpecialKey.ESCAPE);
        Assertions.assertThat(TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_TAB)).isEqualTo(SpecialKey.TAB);
        Assertions.assertThat(TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_ENTER)).isEqualTo(SpecialKey.ENTER);
        Assertions.assertThat(TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_NUMPAD_ENTER)).isEqualTo(SpecialKey.ENTER);
        Assertions.assertThat(TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_DEL)).isEqualTo(SpecialKey.BACKSPACE);
        Assertions.assertThat(TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_FORWARD_DEL)).isEqualTo(SpecialKey.DELETE);
        Assertions.assertThat(TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_INSERT)).isEqualTo(SpecialKey.INSERT);
        Assertions.assertThat(TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_DPAD_LEFT)).isEqualTo(SpecialKey.LEFT);
        Assertions.assertThat(TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_DPAD_RIGHT)).isEqualTo(SpecialKey.RIGHT);
        Assertions.assertThat(TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_MOVE_HOME)).isEqualTo(SpecialKey.HOME);
        Assertions.assertThat(TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_MOVE_END)).isEqualTo(SpecialKey.END);
        Assertions.assertThat(TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_PAGE_UP)).isEqualTo(SpecialKey.PAGE_UP);
        Assertions.assertThat(TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_PAGE_DOWN)).isEqualTo(SpecialKey.PAGE_DOWN);
        Assertions.assertThat(TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_F1)).isEqualTo(SpecialKey.F1);
        Assertions.assertThat(TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_F12)).isEqualTo(SpecialKey.F12);
        Assertions.assertThat(TerminalKeyWireSupport.mapKeyCodeToSpecialKey(KeyEvent.KEYCODE_A)).isNull();
    }

    @Test
    public void testMatchesBracketedCapableShellOrAgent() {
        Assertions.assertThat(TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent("-bash", "/bin/sh")).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent(
                        "env FOO=1 claude-code --resume", "/bin/sh")).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent(
                        "\"C:\\Program Files\\Git\\bin\\bash.exe\" -l", "")).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent(
                        "C:\\Program Files\\PowerShell\\7\\pwsh.exe -NoLogo", "")).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent(
                        "/mnt/c/Program Files/Git/usr/bin/bash.exe", "")).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent("", "/usr/bin/python3.12")).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent("codex-cli", "/bin/sh")).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent("codex-cli", "/bin/sh")).isTrue();

        Assertions.assertThat(TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent("cat file.txt", "/bin/bash")).isFalse();
        Assertions.assertThat(TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent("nc host 4444", "/bin/zsh")).isFalse();
        Assertions.assertThat(TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent("dd if=/dev/zero", "/bin/bash")).isFalse();
        Assertions.assertThat(TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent(
                        "C:\\scripts\\run.bat C:\\Program Files\\bin\\bash.exe", "")).isFalse();
        Assertions.assertThat(TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent(null, null)).isFalse();
        Assertions.assertThat(TerminalKeyWireSupport.matchesBracketedCapableShellOrAgent("\"\"", "/bin/sh")).isFalse();
    }

    @Test
    public void testShouldUseBracketedPasteForSession() {
        Assertions.assertThat(TerminalKeyWireSupport.shouldUseBracketedPasteForSession(null, true)).isFalse();

        TerminalSessionModel shPty =
                new TerminalSessionModel("p1", "Sh", "pty", "~", "/bin/sh", true, 0, false);
        Assertions.assertThat(TerminalKeyWireSupport.shouldUseBracketedPasteForSession(shPty, false)).isFalse();
        Assertions.assertThat(TerminalKeyWireSupport.shouldUseBracketedPasteForSession(shPty, true)).isFalse();

        TerminalSessionModel bashPty =
                new TerminalSessionModel("p2", "Bash", "pty", "~", "/bin/bash", true, 0, false);
        Assertions.assertThat(TerminalKeyWireSupport.shouldUseBracketedPasteForSession(bashPty, false)).isFalse();
        Assertions.assertThat(TerminalKeyWireSupport.shouldUseBracketedPasteForSession(bashPty, true)).isTrue();

        // Explicit ?2004h enables bracketed paste even for single-line /bin/sh input.
        shPty.buffer().appendAnsi("\033[?2004h");
        Assertions.assertThat(TerminalKeyWireSupport.shouldUseBracketedPasteForSession(shPty, false)).isTrue();

        // Desktop-shared session enables bracketed paste on multi-line/large pastes even for /bin/sh.
        TerminalSessionModel desk =
                new TerminalSessionModel("tmux:1", "Desk", "tmux", "~", "/bin/sh", true, 0, false);
        Assertions.assertThat(desk.isDesktopSharedSession()).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.shouldUseBracketedPasteForSession(desk, true)).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.shouldUseBracketedPasteForSession(desk, false)).isFalse();

        // RC-2: Local device shell sessions never use bracketed paste unless ?2004h is explicitly enabled.
        TerminalSessionModel localBash =
                new TerminalSessionModel("local:7", "Local", "LOCAL", "~", "/bin/bash", true, 0, false);
        Assertions.assertThat(TerminalKeyWireSupport.shouldUseBracketedPasteForSession(localBash, true)).isFalse();
        Assertions.assertThat(TerminalKeyWireSupport.shouldUseBracketedPasteForSession(localBash, false)).isFalse();
        localBash.buffer().appendAnsi("\033[?2004h");
        Assertions.assertThat(TerminalKeyWireSupport.shouldUseBracketedPasteForSession(localBash, true)).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.shouldUseBracketedPasteForSession(localBash, false)).isTrue();
    }

    @Test
    public void testComputePostPayloadCrDelayMsAndInterruptSequence() {
        Assertions.assertThat(TerminalKeyWireSupport.computePostPayloadCrDelayMs(0, 1024, 45L)).isEqualTo(45L);
        Assertions.assertThat(TerminalKeyWireSupport.computePostPayloadCrDelayMs(-5, 0, 45L)).isEqualTo(45L);
        Assertions.assertThat(TerminalKeyWireSupport.computePostPayloadCrDelayMs(2049, 1024, 45L)).isEqualTo(45L + 36L);
        Assertions.assertThat(TerminalKeyWireSupport.computePostPayloadCrDelayMs(1_000_000, 1024, 45L)).isEqualTo(650L);

        Assertions.assertThat(TerminalKeyWireSupport.isInterruptWireSequence("\u0003")).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.isInterruptWireSequence("\u001B[99;5u")).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.isInterruptWireSequence("\u001B[67;5u")).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.isInterruptWireSequence("\u0004")).isFalse();
        Assertions.assertThat(TerminalKeyWireSupport.isInterruptWireSequence(null)).isFalse();
    }

    @Test
    public void testSplitWirePayloadIntoSafeChunks() {
        Assertions.assertThat(TerminalKeyWireSupport.splitWirePayloadIntoSafeChunks(null, 32).isEmpty()).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.splitWirePayloadIntoSafeChunks("", 32).isEmpty()).isTrue();
        Assertions.assertThat(TerminalKeyWireSupport.splitWirePayloadIntoSafeChunks("hello", 32)).isEqualTo(Collections.singletonList("hello"));

        // 13 bytes before 🚀 puts the clamped 16-byte UTF-8 boundary mid-surrogate-pair.
        String mixed = "aéم中😀x🚀b漢cdefghijklmnop";
        List<String> chunks = TerminalKeyWireSupport.splitWirePayloadIntoSafeChunks(mixed, 4);
        // Cap below 16 clamps to 16 UTF-8 bytes.
        Assertions.assertThat(chunks.get(0)).isEqualTo("aéم中😀x");
        StringBuilder joined = new StringBuilder();
        for (String chunk : chunks) {
            int bytes = chunk.getBytes(StandardCharsets.UTF_8).length;
            Assertions.assertThat(bytes > 0 && bytes <= 16).isTrue();
            Assertions.assertThat(Character.isHighSurrogate(chunk.charAt(chunk.length() - 1))).isFalse();
            Assertions.assertThat(Character.isLowSurrogate(chunk.charAt(0))).isFalse();
            joined.append(chunk);
        }
        Assertions.assertThat(joined.toString()).isEqualTo(mixed);
        Assertions.assertThatExceptionOfType(UnsupportedOperationException.class).isThrownBy(() -> chunks.add("z"));
    }

    @Test
    public void testCombineDraftAndClipboardForPasteAndSend() {
        Assertions.assertThat(TerminalKeyWireSupport.combineDraftAndClipboardForPasteAndSend("", "echo\r\nok\n")).isEqualTo("echo\nok");
        Assertions.assertThat(TerminalKeyWireSupport.combineDraftAndClipboardForPasteAndSend("ls ", "\u0007")).isEqualTo("ls ");
        Assertions.assertThat(TerminalKeyWireSupport.combineDraftAndClipboardForPasteAndSend("\u0007", "pwd")).isEqualTo("pwd");
        Assertions.assertThat(TerminalKeyWireSupport.combineDraftAndClipboardForPasteAndSend("git", "status")).isEqualTo("git status");
        Assertions.assertThat(TerminalKeyWireSupport.combineDraftAndClipboardForPasteAndSend("cd /tmp/", "app")).isEqualTo("cd /tmp/app");
        Assertions.assertThat(TerminalKeyWireSupport.combineDraftAndClipboardForPasteAndSend("echo ", "hi")).isEqualTo("echo hi");
        Assertions.assertThat(TerminalKeyWireSupport.combineDraftAndClipboardForPasteAndSend("cat <<EOF", "a\nb")).isEqualTo("cat <<EOF\na\nb");
    }

    @Test
    public void testFormatCommandEchoSummary() {
        Assertions.assertThat(TerminalKeyWireSupport.formatCommandEchoSummary(null, 20)).isEqualTo("");
        Assertions.assertThat(TerminalKeyWireSupport.formatCommandEchoSummary("", 20)).isEqualTo("");
        Assertions.assertThat(TerminalKeyWireSupport.formatCommandEchoSummary("  echo\t\tfoo\r\n  bar  ", 40)).isEqualTo("echo foo   bar");
        Assertions.assertThat(TerminalKeyWireSupport.formatCommandEchoSummary("abcdef", 4)).isEqualTo("abcd … (6 chars)");

        // Truncating right between a UTF-16 surrogate pair must backtrack before the high surrogate.
        String withEmoji = "ab😀cd";
        String summary = TerminalKeyWireSupport.formatCommandEchoSummary(withEmoji, 3);
        Assertions.assertThat(summary).isEqualTo("ab … (6 chars)");
        Assertions.assertThat(summary.chars().anyMatch(c -> Character.isHighSurrogate((char) c))).isFalse();
    }
}

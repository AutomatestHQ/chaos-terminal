package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Unit tests for {@link TerminalAgentTextSanitizer}.
 */
public final class TerminalAgentTextSanitizerTest {

    @Test
    public void safeRawKeySequenceChecksLengthAndAllowedChars() {
        Assertions.assertThat(TerminalAgentTextSanitizer.isSafeRawKeySequence("\u001B[A\r")).isTrue();
        Assertions.assertThat(TerminalAgentTextSanitizer.isSafeRawKeySequence("y")).isTrue();
        Assertions.assertThat(TerminalAgentTextSanitizer.isSafeRawKeySequence(null)).isFalse();
        Assertions.assertThat(TerminalAgentTextSanitizer.isSafeRawKeySequence("")).isFalse();
        Assertions.assertThat(TerminalAgentTextSanitizer.isSafeRawKeySequence("a".repeat(65))).isFalse();
    }

    @Test
    public void truncateCodePointSafeNeverSplitsSurrogatePairs() {
        String text = "ab\uD83D\uDE80cd";
        Assertions.assertThat(TerminalAgentTextSanitizer.truncateCodePointSafe(null, 4, true)).isEqualTo("");
        Assertions.assertThat(TerminalAgentTextSanitizer.truncateCodePointSafe(text, 0, true)).isEqualTo("");
        Assertions.assertThat(TerminalAgentTextSanitizer.truncateCodePointSafe(text, 6, true)).isEqualTo(text);
        Assertions.assertThat(TerminalAgentTextSanitizer.truncateCodePointSafe(text, 4, true)).isEqualTo("ab…");
        Assertions.assertThat(TerminalAgentTextSanitizer.truncateCodePointSafe(text, 3, false)).isEqualTo("ab");
        Assertions.assertThat(TerminalAgentTextSanitizer.truncateCodePointSafe("abcdef", 1, true)).isEqualTo("a");
    }

    @Test
    public void stripControlsAndSanitizeRedactPreserveSafeTextAndHideSecrets() {
        Assertions.assertThat(TerminalAgentTextSanitizer.stripControlsPreservingText("\u001B[31mhi\r\n\tthere\u0007\u0085!", 32)).isEqualTo("hi\n\tthere!");
        Assertions.assertThat(TerminalAgentTextSanitizer.sanitizeAndRedact("Enter password: ", 64)).isEqualTo(TerminalAgentStateDetector.REDACTED_AUTH_PROMPT_MSG);
        Assertions.assertThat(TerminalAgentTextSanitizer.redactSecretsIfPresent("")).isEqualTo("");
        Assertions.assertThat(TerminalAgentTextSanitizer.redactSecretsIfPresent(null)).isNull();
        Assertions.assertThat(TerminalAgentTextSanitizer.redactSecretsIfPresent("All checks green")).isEqualTo("All checks green");
    }

    @Test
    public void sanitizeMultilineAndPreviewTrimChromeAndCapLengths() {
        String multiline = "│ · line one · │\r\n│  \u001B[32mline two\u001B[0m  |";
        Assertions.assertThat(TerminalAgentTextSanitizer.sanitizeMultilineAlertMessage(multiline)).isEqualTo("line one\nline two");
        Assertions.assertThat(TerminalAgentTextSanitizer.sanitizeMultilineAlertMessage("API key:")).isEqualTo("Authentication prompt waiting for input");
        Assertions.assertThat(TerminalAgentTextSanitizer.sanitizeAlertPreview("│ · \u001B[1mhello   world\u001B[0m |")).isEqualTo("hello world");
        Assertions.assertThat(TerminalAgentTextSanitizer.sanitizeAlertPreview("x".repeat(400)).length()
                        <= TerminalAgentStateDetector.MAX_ALERT_PREVIEW_CHARS).isTrue();
        Assertions.assertThat(TerminalAgentTextSanitizer.sanitizeMultilineAlertMessage("y".repeat(3_000)).length()
                        <= TerminalAgentStateDetector.MAX_FULL_QUESTION_CHARS).isTrue();
    }

    @Test
    public void normalizeFingerprintAndInlineStripWorkOnPrompts() {
        Assertions.assertThat(TerminalAgentTextSanitizer.normalizePromptFingerprint("❯ Allow step 42?  ")).isEqualTo("allow step ##?");
        Assertions.assertThat(TerminalAgentTextSanitizer.normalizePromptFingerprint(null)).isEqualTo("");
        Assertions.assertThat(TerminalAgentTextSanitizer.stripInlineCodeAndDoubleQuotes("plain text")).isEqualTo("plain text");
        Assertions.assertThat(TerminalAgentTextSanitizer.stripInlineCodeAndDoubleQuotes("run `esc to interrupt` now")
                        .contains("esc to interrupt")).isFalse();
        Assertions.assertThat(TerminalAgentTextSanitizer.stripInlineCodeAndDoubleQuotes("")).isEqualTo("");
    }

    @Test
    public void blankCheckKittyCsiUAndRepeatAsciiSeqMatchContract() {
        Assertions.assertThat(TerminalAgentTextSanitizer.isBlankString(null)).isTrue();
        Assertions.assertThat(TerminalAgentTextSanitizer.isBlankString("  \t\u2003\n")).isTrue();
        Assertions.assertThat(TerminalAgentTextSanitizer.isBlankString(" a ")).isFalse();

        Assertions.assertThat(TerminalAgentTextSanitizer.isKittyEscapeCsiU("\u001B[27u".getBytes(StandardCharsets.US_ASCII))).isTrue();
        Assertions.assertThat(TerminalAgentTextSanitizer.isKittyEscapeCsiU("\u001B[27;1:1u".getBytes(StandardCharsets.US_ASCII))).isTrue();
        Assertions.assertThat(TerminalAgentTextSanitizer.isKittyEscapeCsiU("\u001B[27;x:1u".getBytes(StandardCharsets.US_ASCII))).isFalse();
        Assertions.assertThat(TerminalAgentTextSanitizer.isKittyEnterCsiU("x\u001B[13;1u".getBytes(StandardCharsets.US_ASCII), 1)).isTrue();
        Assertions.assertThat(TerminalAgentTextSanitizer.isKittyEnterCsiU("\u001B[13".getBytes(StandardCharsets.US_ASCII), 0)).isFalse();

        Assertions.assertThat(TerminalAgentTextSanitizer.repeatAsciiSeq("\u001B[A", 3)).isEqualTo("\u001B[A\u001B[A\u001B[A");
        Assertions.assertThat(TerminalAgentTextSanitizer.repeatAsciiSeq("\u001B[A", 0)).isEqualTo("");
        Assertions.assertThat(TerminalAgentTextSanitizer.repeatAsciiSeq(null, 2)).isEqualTo("");
    }
}

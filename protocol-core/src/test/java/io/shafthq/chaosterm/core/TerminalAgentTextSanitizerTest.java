package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Unit tests for {@link TerminalAgentTextSanitizer}.
 */
public final class TerminalAgentTextSanitizerTest {

    @Test
    public void safeRawKeySequenceChecksLengthAndAllowedChars() {
        Assert.assertTrue(TerminalAgentTextSanitizer.isSafeRawKeySequence("\u001B[A\r"));
        Assert.assertTrue(TerminalAgentTextSanitizer.isSafeRawKeySequence("y"));
        Assert.assertFalse(TerminalAgentTextSanitizer.isSafeRawKeySequence(null));
        Assert.assertFalse(TerminalAgentTextSanitizer.isSafeRawKeySequence(""));
        Assert.assertFalse(TerminalAgentTextSanitizer.isSafeRawKeySequence("a".repeat(65)));
    }

    @Test
    public void truncateCodePointSafeNeverSplitsSurrogatePairs() {
        String text = "ab\uD83D\uDE80cd";
        Assert.assertEquals(TerminalAgentTextSanitizer.truncateCodePointSafe(null, 4, true), "");
        Assert.assertEquals(TerminalAgentTextSanitizer.truncateCodePointSafe(text, 0, true), "");
        Assert.assertEquals(TerminalAgentTextSanitizer.truncateCodePointSafe(text, 6, true), text);
        Assert.assertEquals(TerminalAgentTextSanitizer.truncateCodePointSafe(text, 4, true), "ab…");
        Assert.assertEquals(TerminalAgentTextSanitizer.truncateCodePointSafe(text, 3, false), "ab");
        Assert.assertEquals(TerminalAgentTextSanitizer.truncateCodePointSafe("abcdef", 1, true), "a");
    }

    @Test
    public void stripControlsAndSanitizeRedactPreserveSafeTextAndHideSecrets() {
        Assert.assertEquals(
                TerminalAgentTextSanitizer.stripControlsPreservingText("\u001B[31mhi\r\n\tthere\u0007\u0085!", 32),
                "hi\n\tthere!");
        Assert.assertEquals(
                TerminalAgentTextSanitizer.sanitizeAndRedact("Enter password: ", 64),
                TerminalAgentStateDetector.REDACTED_AUTH_PROMPT_MSG);
        Assert.assertEquals(
                TerminalAgentTextSanitizer.redactSecretsIfPresent(""),
                "");
        Assert.assertNull(TerminalAgentTextSanitizer.redactSecretsIfPresent(null));
        Assert.assertEquals(
                TerminalAgentTextSanitizer.redactSecretsIfPresent("All checks green"),
                "All checks green");
    }

    @Test
    public void sanitizeMultilineAndPreviewTrimChromeAndCapLengths() {
        String multiline = "│ · line one · │\r\n│  \u001B[32mline two\u001B[0m  |";
        Assert.assertEquals(
                TerminalAgentTextSanitizer.sanitizeMultilineAlertMessage(multiline),
                "line one\nline two");
        Assert.assertEquals(
                TerminalAgentTextSanitizer.sanitizeMultilineAlertMessage("API key:"),
                "Authentication prompt waiting for input");
        Assert.assertEquals(
                TerminalAgentTextSanitizer.sanitizeAlertPreview("│ · \u001B[1mhello   world\u001B[0m |"),
                "hello world");
        Assert.assertTrue(
                TerminalAgentTextSanitizer.sanitizeAlertPreview("x".repeat(400)).length()
                        <= TerminalAgentStateDetector.MAX_ALERT_PREVIEW_CHARS);
        Assert.assertTrue(
                TerminalAgentTextSanitizer.sanitizeMultilineAlertMessage("y".repeat(3_000)).length()
                        <= TerminalAgentStateDetector.MAX_FULL_QUESTION_CHARS);
    }

    @Test
    public void normalizeFingerprintAndInlineStripWorkOnPrompts() {
        Assert.assertEquals(
                TerminalAgentTextSanitizer.normalizePromptFingerprint("❯ Allow step 42?  "),
                "allow step ##?");
        Assert.assertEquals(TerminalAgentTextSanitizer.normalizePromptFingerprint(null), "");
        Assert.assertEquals(
                TerminalAgentTextSanitizer.stripInlineCodeAndDoubleQuotes("plain text"),
                "plain text");
        Assert.assertFalse(
                TerminalAgentTextSanitizer.stripInlineCodeAndDoubleQuotes("run `esc to interrupt` now")
                        .contains("esc to interrupt"));
        Assert.assertEquals(TerminalAgentTextSanitizer.stripInlineCodeAndDoubleQuotes(""), "");
    }

    @Test
    public void blankCheckKittyCsiUAndRepeatAsciiSeqMatchContract() {
        Assert.assertTrue(TerminalAgentTextSanitizer.isBlankString(null));
        Assert.assertTrue(TerminalAgentTextSanitizer.isBlankString("  \t\u2003\n"));
        Assert.assertFalse(TerminalAgentTextSanitizer.isBlankString(" a "));

        Assert.assertTrue(TerminalAgentTextSanitizer.isKittyEscapeCsiU("\u001B[27u".getBytes(StandardCharsets.US_ASCII)));
        Assert.assertTrue(TerminalAgentTextSanitizer.isKittyEscapeCsiU("\u001B[27;1:1u".getBytes(StandardCharsets.US_ASCII)));
        Assert.assertFalse(TerminalAgentTextSanitizer.isKittyEscapeCsiU("\u001B[27;x:1u".getBytes(StandardCharsets.US_ASCII)));
        Assert.assertTrue(TerminalAgentTextSanitizer.isKittyEnterCsiU("x\u001B[13;1u".getBytes(StandardCharsets.US_ASCII), 1));
        Assert.assertFalse(TerminalAgentTextSanitizer.isKittyEnterCsiU("\u001B[13".getBytes(StandardCharsets.US_ASCII), 0));

        Assert.assertEquals(TerminalAgentTextSanitizer.repeatAsciiSeq("\u001B[A", 3), "\u001B[A\u001B[A\u001B[A");
        Assert.assertEquals(TerminalAgentTextSanitizer.repeatAsciiSeq("\u001B[A", 0), "");
        Assert.assertEquals(TerminalAgentTextSanitizer.repeatAsciiSeq(null, 2), "");
    }
}

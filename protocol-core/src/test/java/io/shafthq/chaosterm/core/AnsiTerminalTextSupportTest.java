package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Unit tests for stateless helpers in {@link AnsiTerminalTextSupport}.
 */
public final class AnsiTerminalTextSupportTest {

    @Test
    public void isPurePrintableAsciiChecksBoundaries() {
        Assert.assertTrue(AnsiTerminalTextSupport.isPurePrintableAscii(""));
        Assert.assertTrue(AnsiTerminalTextSupport.isPurePrintableAscii(" "));
        Assert.assertTrue(AnsiTerminalTextSupport.isPurePrintableAscii("~"));
        Assert.assertTrue(AnsiTerminalTextSupport.isPurePrintableAscii("Hello, 0123456789! ~"));

        Assert.assertFalse(AnsiTerminalTextSupport.isPurePrintableAscii("\0"));
        Assert.assertFalse(AnsiTerminalTextSupport.isPurePrintableAscii("\u001F"));
        Assert.assertFalse(AnsiTerminalTextSupport.isPurePrintableAscii("a\tb"));
        Assert.assertFalse(AnsiTerminalTextSupport.isPurePrintableAscii("a\nb"));
        Assert.assertFalse(AnsiTerminalTextSupport.isPurePrintableAscii("\u001B[31m"));
        Assert.assertFalse(AnsiTerminalTextSupport.isPurePrintableAscii("\u007F"));
        Assert.assertFalse(AnsiTerminalTextSupport.isPurePrintableAscii("\u0080"));
        Assert.assertFalse(AnsiTerminalTextSupport.isPurePrintableAscii("caf\u00E9"));
        Assert.assertFalse(AnsiTerminalTextSupport.isPurePrintableAscii("\uD83D\uDE80"));
    }

    @Test
    public void decodeOsc99SingleChunkHandlesPlainValidUtf8AndMalformedBase64() {
        Assert.assertEquals(AnsiTerminalTextSupport.decodeOsc99SingleChunk("SGVsbG8=", false), "SGVsbG8=");
        Assert.assertEquals(AnsiTerminalTextSupport.decodeOsc99SingleChunk("", true), "");
        Assert.assertEquals(AnsiTerminalTextSupport.decodeOsc99SingleChunk("  SGVsbG8=\n", true), "Hello");

        String utf8 = "caf\u00E9 \uD83D\uDE80";
        String encoded = Base64.getEncoder().encodeToString(utf8.getBytes(StandardCharsets.UTF_8));
        Assert.assertEquals(AnsiTerminalTextSupport.decodeOsc99SingleChunk(encoded, true), utf8);

        String malformed = "!!!not-base64!!!";
        Assert.assertEquals(AnsiTerminalTextSupport.decodeOsc99SingleChunk(malformed, true), malformed);
    }

    @Test
    public void appendOsc99ChunkToDraftHandlesPlainAndMaxCap() {
        StringBuilder target = new StringBuilder();
        StringBuilder pending = new StringBuilder();

        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(target, pending, "", false, false, 5);
        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(target, pending, "abc", false, false, 5);
        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(target, pending, "defg", false, true, 5);
        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(target, pending, "hij", false, true, 5);

        Assert.assertEquals(target.toString(), "abcde");
        Assert.assertEquals(pending.length(), 0);
    }

    @Test
    public void appendOsc99ChunkToDraftDecodesSingleAndStreamSplitBase64() {
        StringBuilder singleTarget = new StringBuilder();
        StringBuilder singlePending = new StringBuilder();
        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(
                singleTarget, singlePending, "  SGVsbG8= ", true, true, 4);
        Assert.assertEquals(singleTarget.toString(), "Hell");
        Assert.assertEquals(singlePending.length(), 0);

        // Stream-split "Hello, world!" ("SGVsbG8sIHdvcmxkIQ==") across non-quad boundaries.
        StringBuilder target = new StringBuilder();
        StringBuilder pending = new StringBuilder();
        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(target, pending, "   ", true, false, 64);
        Assert.assertEquals(target.length(), 0);
        Assert.assertEquals(pending.length(), 0);

        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(target, pending, "SGVsb", true, false, 64);
        Assert.assertEquals(target.toString(), "Hel");
        Assert.assertEquals(pending.toString(), "b");

        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(target, pending, "G8sIHdvcm", true, false, 64);
        Assert.assertEquals(target.toString(), "Hello, wo");
        Assert.assertEquals(pending.toString(), "cm");

        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(target, pending, "xkIQ==", true, true, 64);
        Assert.assertEquals(target.toString(), "Hello, world!");
        Assert.assertEquals(pending.length(), 0);
    }

    @Test
    public void appendOsc99ChunkToDraftDefersPaddingAndClearsMalformedFinalChunk() {
        StringBuilder target = new StringBuilder();
        StringBuilder pending = new StringBuilder();

        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(target, pending, "SGVsb", true, false, 64);
        Assert.assertEquals(target.toString(), "Hel");
        Assert.assertEquals(pending.toString(), "b");

        // Padding '=' present before finalChunk=true must wait for finalChunk.
        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(target, pending, "G8=", true, false, 64);
        Assert.assertEquals(target.toString(), "Hel");
        Assert.assertEquals(pending.toString(), "bG8=");

        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(target, pending, "", true, true, 64);
        Assert.assertEquals(target.toString(), "Hello");
        Assert.assertEquals(pending.length(), 0);

        // Malformed intermediate full-quad waits until final chunk, which clears pendingB64.
        StringBuilder badTarget = new StringBuilder();
        StringBuilder badPending = new StringBuilder();
        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(badTarget, badPending, "!!!!", true, false, 64);
        Assert.assertEquals(badTarget.length(), 0);
        Assert.assertEquals(badPending.toString(), "!!!!");

        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(badTarget, badPending, "!", true, true, 64);
        Assert.assertEquals(badTarget.length(), 0);
        Assert.assertEquals(badPending.length(), 0);

        // pendingB64 stops accepting chunks once length reaches maxOscChars * 2.
        StringBuilder capTarget = new StringBuilder();
        StringBuilder capPending = new StringBuilder();
        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(capTarget, capPending, "!", true, false, 4);
        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(capTarget, capPending, "123456789", true, false, 4);
        int lenAtCap = capPending.length();
        Assert.assertEquals(lenAtCap, 8, "pendingB64 must clamp to maxOscChars * 2 on chunk boundaries");
        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(capTarget, capPending, "zzzz", true, false, 4);
        Assert.assertEquals(capPending.length(), 8);
    }

    @Test
    public void emojiAndScriptPredicatesMatchBoundaries() {
        Assert.assertFalse(AnsiTerminalTextSupport.isRegionalIndicator(0x1F1E5));
        Assert.assertTrue(AnsiTerminalTextSupport.isRegionalIndicator(0x1F1E6));
        Assert.assertTrue(AnsiTerminalTextSupport.isRegionalIndicator(0x1F1FF));
        Assert.assertFalse(AnsiTerminalTextSupport.isRegionalIndicator(0x1F200));

        Assert.assertFalse(AnsiTerminalTextSupport.isSkinToneModifier(0x1F3FA));
        Assert.assertTrue(AnsiTerminalTextSupport.isSkinToneModifier(0x1F3FB));
        Assert.assertTrue(AnsiTerminalTextSupport.isSkinToneModifier(0x1F3FF));
        Assert.assertFalse(AnsiTerminalTextSupport.isSkinToneModifier(0x1F400));

        Assert.assertFalse(AnsiTerminalTextSupport.isEmojiCapableBase(0x25FF));
        Assert.assertTrue(AnsiTerminalTextSupport.isEmojiCapableBase(0x2600));
        Assert.assertTrue(AnsiTerminalTextSupport.isEmojiCapableBase(0x27BF));
        Assert.assertFalse(AnsiTerminalTextSupport.isEmojiCapableBase(0x27C0));
        Assert.assertTrue(AnsiTerminalTextSupport.isEmojiCapableBase(0x2B50));
        Assert.assertTrue(AnsiTerminalTextSupport.isEmojiCapableBase(0x1F1E6));
        Assert.assertTrue(AnsiTerminalTextSupport.isEmojiCapableBase(0x1FAFF));
        Assert.assertFalse(AnsiTerminalTextSupport.isEmojiCapableBase(0x1FB00));

        Assert.assertFalse(AnsiTerminalTextSupport.isEmojiModifierBase(0x261C));
        Assert.assertTrue(AnsiTerminalTextSupport.isEmojiModifierBase(0x261D));
        Assert.assertTrue(AnsiTerminalTextSupport.isEmojiModifierBase(0x26F9));
        Assert.assertTrue(AnsiTerminalTextSupport.isEmojiModifierBase(0x270A));
        Assert.assertTrue(AnsiTerminalTextSupport.isEmojiModifierBase(0x270D));
        Assert.assertFalse(AnsiTerminalTextSupport.isEmojiModifierBase(0x270E));
        Assert.assertTrue(AnsiTerminalTextSupport.isEmojiModifierBase(0x1F44B));
        Assert.assertTrue(AnsiTerminalTextSupport.isEmojiModifierBase(0x1F468));
        Assert.assertTrue(AnsiTerminalTextSupport.isEmojiModifierBase(0x1F9D1));
        Assert.assertTrue(AnsiTerminalTextSupport.isEmojiModifierBase(0x1FAF8));
        Assert.assertFalse(AnsiTerminalTextSupport.isEmojiModifierBase(0x1FAF9));
        Assert.assertFalse(AnsiTerminalTextSupport.isEmojiModifierBase('a'));

        Assert.assertTrue(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x00A9));
        Assert.assertTrue(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x00AE));
        Assert.assertTrue(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x203C));
        Assert.assertTrue(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x2194));
        Assert.assertTrue(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x21AA));
        Assert.assertTrue(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x231A));
        Assert.assertTrue(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x2B05));
        Assert.assertTrue(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x2B55));
        Assert.assertTrue(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x3030));
        Assert.assertTrue(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x3299));
        Assert.assertTrue(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x1F000));
        Assert.assertTrue(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x1FAFF));
        Assert.assertFalse(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x00A8));
        Assert.assertFalse(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x2193));
        Assert.assertFalse(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x21AB));
        Assert.assertFalse(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x1EFFF));
        Assert.assertFalse(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x1FB00));

        Assert.assertTrue(AnsiTerminalTextSupport.isZwjJoinableEmoji(0x2600));
        Assert.assertTrue(AnsiTerminalTextSupport.isZwjJoinableEmoji(0x00A9));
        Assert.assertTrue(AnsiTerminalTextSupport.isZwjJoinableEmoji(0x1F680));
        Assert.assertFalse(AnsiTerminalTextSupport.isZwjJoinableEmoji('A'));
        Assert.assertFalse(AnsiTerminalTextSupport.isZwjJoinableEmoji(0x0627));

        Assert.assertFalse(AnsiTerminalTextSupport.isCursiveScriptJoinable(0x05FF));
        Assert.assertTrue(AnsiTerminalTextSupport.isCursiveScriptJoinable(0x0600));
        Assert.assertTrue(AnsiTerminalTextSupport.isCursiveScriptJoinable(0x08FF));
        Assert.assertTrue(AnsiTerminalTextSupport.isCursiveScriptJoinable(0x0900));
        Assert.assertTrue(AnsiTerminalTextSupport.isCursiveScriptJoinable(0x0DFF));
        Assert.assertFalse(AnsiTerminalTextSupport.isCursiveScriptJoinable(0x0E00));
    }

    @Test
    public void wcwidthCoversControlsZeroWidthNarrowAndWideCodePoints() {
        // C0, DEL, C1 controls
        for (int cp : new int[]{0x00, 0x07, 0x0A, 0x1B, 0x1F, 0x7F, 0x80, 0x9F}) {
            Assert.assertEquals(AnsiTerminalTextSupport.wcwidth(cp), 0, "Expected 0 for U+" + Integer.toHexString(cp));
        }
        // Zero-width joiners, variation selectors, Hangul fillers, BOM, combining/enclosing/format
        for (int cp : new int[]{0x0301, 0x0600, 0x1160, 0x11FF, 0x200B, 0x200D, 0x200F, 0x20DD,
                0xFE00, 0xFE0F, 0xFEFF, 0xE0100, 0xE01EF}) {
            Assert.assertEquals(AnsiTerminalTextSupport.wcwidth(cp), 0, "Expected 0 for U+" + Integer.toHexString(cp));
        }
        // Narrow printable ASCII, soft hyphen, Latin-1, Cyrillic, Arabic, boundary non-wide
        for (int cp : new int[]{0x20, 'A', 0x7E, 0x00AD, 0x00E9, 0x0416, 0x0627,
                0x10FF, 0x2319, 0x2BF0, 0xFF61, 0x1F005}) {
            Assert.assertEquals(AnsiTerminalTextSupport.wcwidth(cp), 1, "Expected 1 for U+" + Integer.toHexString(cp));
        }
        // Wide Hangul, symbols, CJK, fullwidth, emoji, SIP/TIP
        for (int cp : new int[]{0x1100, 0x115F, 0x231A, 0x231B, 0x2329, 0x23E9, 0x2615,
                0x2705, 0x2B50, 0x2B55, 0x2E80, 0x3040, 0x4E00, 0xAC00, 0xD7A3,
                0xFF01, 0xFF60, 0xFFE0, 0xFFE6, 0x1F004, 0x1F1E6, 0x1F600, 0x1F680,
                0x1F900, 0x1FA70, 0x1FAFF, 0x20000, 0x30000}) {
            Assert.assertEquals(AnsiTerminalTextSupport.wcwidth(cp), 2, "Expected 2 for U+" + Integer.toHexString(cp));
        }
    }

    @Test
    public void resolveCursorClusterHandlesAsciiCombiningWideFlagsZwjVs16SkinToneAndSurrogates() {
        // Empty string and negative column
        AnsiTerminalBuffer.CursorClusterHit empty = AnsiTerminalTextSupport.resolveCursorCluster("", 3);
        Assert.assertFalse(empty.matched());
        Assert.assertEquals(empty.start(), -1);
        Assert.assertEquals(empty.end(), -1);
        Assert.assertEquals(empty.padSpaces(), 3);

        AnsiTerminalBuffer.CursorClusterHit neg = AnsiTerminalTextSupport.resolveCursorCluster("ab", -1);
        Assert.assertFalse(neg.matched());
        Assert.assertEquals(neg.padSpaces(), 0);

        // ASCII
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster("abc", 0), 0, 1);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster("abc", 2), 2, 3);
        AnsiTerminalBuffer.CursorClusterHit past = AnsiTerminalTextSupport.resolveCursorCluster("abc", 5);
        Assert.assertFalse(past.matched());
        Assert.assertEquals(past.padSpaces(), 2);

        // Combining mark
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster("e\u0301x", 0), 0, 2);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster("e\u0301x", 1), 2, 3);

        // Wide CJK
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster("\u4E2Da", 0), 0, 1);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster("\u4E2Da", 1), 0, 1);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster("\u4E2Da", 2), 1, 2);
        AnsiTerminalBuffer.CursorClusterHit pastWide = AnsiTerminalTextSupport.resolveCursorCluster("\u4E2Da", 4);
        Assert.assertFalse(pastWide.matched());
        Assert.assertEquals(pastWide.padSpaces(), 1);

        // Regional Indicator flag pair (US flag) vs unpaired Regional Indicator
        String usFlag = "\uD83C\uDDFA\uD83C\uDDF8x";
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster(usFlag, 0), 0, 4);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster(usFlag, 1), 0, 4);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster(usFlag, 2), 4, 5);

        String singleRi = "\uD83C\uDDFAx";
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster(singleRi, 0), 0, 2);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster(singleRi, 2), 2, 3);

        // ZWJ emoji join vs non-emoji ZWJ vs trailing ZWJ vs emoji ZWJ non-emoji
        String techEmoji = "\uD83D\uDC68\u200D\uD83D\uDCBBx";
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster(techEmoji, 0), 0, 5);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster(techEmoji, 1), 0, 5);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster(techEmoji, 2), 5, 6);

        assertHit(AnsiTerminalTextSupport.resolveCursorCluster("a\u200Db", 0), 0, 2);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster("a\u200Db", 1), 2, 3);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster("\uD83D\uDC68\u200D", 0), 0, 3);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster("\uD83D\uDC68\u200Da", 0), 0, 3);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster("\uD83D\uDC68\u200Da", 2), 3, 4);

        // VS16 widens copyright emoji-widenable symbol, leaves ASCII narrow
        String copyrightEmoji = "\u00A9\uFE0Fx";
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster(copyrightEmoji, 0), 0, 2);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster(copyrightEmoji, 1), 0, 2);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster(copyrightEmoji, 2), 2, 3);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster("a\uFE0Fb", 0), 0, 2);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster("a\uFE0Fb", 1), 2, 3);

        // Skin tone modifier merges on modifier base (and chains into ZWJ), stays separate on non-modifier base
        String waveTone = "\uD83D\uDC4B\uD83C\uDFFD x";
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster(waveTone, 0), 0, 4);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster(waveTone, 1), 0, 4);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster(waveTone, 2), 4, 5);

        String tonedTech = "\uD83D\uDC68\uD83C\uDFFB\u200D\uD83D\uDCBB";
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster(tonedTech, 0), 0, 7);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster(tonedTech, 1), 0, 7);

        String nonModTone = "a\uD83C\uDFFD";
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster(nonModTone, 0), 0, 1);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster(nonModTone, 1), 1, 3);

        // Unpaired high surrogate does not throw
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster("\uD83D", 0), 0, 1);
    }

    @Test
    public void numericParsingAndClampingHandleBoundaries() {
        Assert.assertEquals(AnsiTerminalTextSupport.parseSingleParam(null, 7), 7);
        Assert.assertEquals(AnsiTerminalTextSupport.parseSingleParam("", 7), 7);
        Assert.assertEquals(AnsiTerminalTextSupport.parseSingleParam("12", 7), 12);
        Assert.assertEquals(AnsiTerminalTextSupport.parseSingleParam("12;34;56", 7), 12);
        Assert.assertEquals(AnsiTerminalTextSupport.parseSingleParam(";34", 7), 7);
        Assert.assertEquals(AnsiTerminalTextSupport.parseSingleParam("abc", 7), 7);
        Assert.assertEquals(AnsiTerminalTextSupport.parseSingleParam("-5", 7), 7);
        Assert.assertEquals(AnsiTerminalTextSupport.parseSingleParam("0", 7), 0);

        Assert.assertEquals(AnsiTerminalTextSupport.parseNonNegativeInt(null, 9), 9);
        Assert.assertEquals(AnsiTerminalTextSupport.parseNonNegativeInt("", 9), 9);
        Assert.assertEquals(AnsiTerminalTextSupport.parseNonNegativeInt("-1", 9), 9);
        Assert.assertEquals(AnsiTerminalTextSupport.parseNonNegativeInt("12a", 9), 9);
        Assert.assertEquals(AnsiTerminalTextSupport.parseNonNegativeInt(" 5", 9), 9);
        Assert.assertEquals(AnsiTerminalTextSupport.parseNonNegativeInt("0", 9), 0);
        Assert.assertEquals(AnsiTerminalTextSupport.parseNonNegativeInt("42", 9), 42);
        Assert.assertEquals(AnsiTerminalTextSupport.parseNonNegativeInt("999999999", 9), 1_000_000);

        Assert.assertEquals(AnsiTerminalTextSupport.clampRange(-5, 0, 10), 0);
        Assert.assertEquals(AnsiTerminalTextSupport.clampRange(0, 0, 10), 0);
        Assert.assertEquals(AnsiTerminalTextSupport.clampRange(4, 0, 10), 4);
        Assert.assertEquals(AnsiTerminalTextSupport.clampRange(10, 0, 10), 10);
        Assert.assertEquals(AnsiTerminalTextSupport.clampRange(99, 0, 10), 10);
    }

    @Test
    public void buildXterm256PaletteMatchesStandardRampAndReturnsFreshArray() {
        int[] p1 = AnsiTerminalTextSupport.buildXterm256Palette();
        Assert.assertEquals(p1.length, 256);
        for (int i = 0; i < p1.length; i++) {
            Assert.assertEquals(p1[i] & 0xFF000000, 0xFF000000, "Opaque alpha missing at index " + i);
        }
        Assert.assertEquals(p1[0], 0xFF000000);
        Assert.assertEquals(p1[1], 0xFFCD0000);
        Assert.assertEquals(p1[7], 0xFFE5E5E5);
        Assert.assertEquals(p1[9], 0xFFFF0000);
        Assert.assertEquals(p1[15], 0xFFFFFFFF);

        // 6x6x6 cube corners
        Assert.assertEquals(p1[16], 0xFF000000);
        Assert.assertEquals(p1[17], 0xFF00005F);
        Assert.assertEquals(p1[21], 0xFF0000FF);
        Assert.assertEquals(p1[22], 0xFF005F00);
        Assert.assertEquals(p1[52], 0xFF5F0000);
        Assert.assertEquals(p1[196], 0xFFFF0000);
        Assert.assertEquals(p1[231], 0xFFFFFFFF);

        // Grayscale ramp
        Assert.assertEquals(p1[232], 0xFF080808);
        Assert.assertEquals(p1[233], 0xFF121212);
        Assert.assertEquals(p1[255], 0xFFEEEEEE);

        p1[0] = 0;
        int[] p2 = AnsiTerminalTextSupport.buildXterm256Palette();
        Assert.assertEquals(p2[0], 0xFF000000);
    }

    private static void assertHit(AnsiTerminalBuffer.CursorClusterHit hit, int start, int end) {
        Assert.assertTrue(hit.matched(), "Expected matched cluster");
        Assert.assertEquals(hit.start(), start);
        Assert.assertEquals(hit.end(), end);
        Assert.assertEquals(hit.padSpaces(), 0);
    }
}

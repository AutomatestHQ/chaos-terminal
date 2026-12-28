package io.shafthq.chaosterm.core;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Unit tests for stateless helpers in {@link AnsiTerminalTextSupport}.
 */
public final class AnsiTerminalTextSupportTest {

    @Test
    public void isPurePrintableAsciiChecksBoundaries() {
        Assertions.assertThat(AnsiTerminalTextSupport.isPurePrintableAscii("")).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isPurePrintableAscii(" ")).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isPurePrintableAscii("~")).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isPurePrintableAscii("Hello, 0123456789! ~")).isTrue();

        Assertions.assertThat(AnsiTerminalTextSupport.isPurePrintableAscii("\0")).isFalse();
        Assertions.assertThat(AnsiTerminalTextSupport.isPurePrintableAscii("\u001F")).isFalse();
        Assertions.assertThat(AnsiTerminalTextSupport.isPurePrintableAscii("a\tb")).isFalse();
        Assertions.assertThat(AnsiTerminalTextSupport.isPurePrintableAscii("a\nb")).isFalse();
        Assertions.assertThat(AnsiTerminalTextSupport.isPurePrintableAscii("\u001B[31m")).isFalse();
        Assertions.assertThat(AnsiTerminalTextSupport.isPurePrintableAscii("\u007F")).isFalse();
        Assertions.assertThat(AnsiTerminalTextSupport.isPurePrintableAscii("\u0080")).isFalse();
        Assertions.assertThat(AnsiTerminalTextSupport.isPurePrintableAscii("caf\u00E9")).isFalse();
        Assertions.assertThat(AnsiTerminalTextSupport.isPurePrintableAscii("\uD83D\uDE80")).isFalse();
    }

    @Test
    public void decodeOsc99SingleChunkHandlesPlainValidUtf8AndMalformedBase64() {
        Assertions.assertThat(AnsiTerminalTextSupport.decodeOsc99SingleChunk("SGVsbG8=", false)).isEqualTo("SGVsbG8=");
        Assertions.assertThat(AnsiTerminalTextSupport.decodeOsc99SingleChunk("", true)).isEqualTo("");
        Assertions.assertThat(AnsiTerminalTextSupport.decodeOsc99SingleChunk("  SGVsbG8=\n", true)).isEqualTo("Hello");

        String utf8 = "caf\u00E9 \uD83D\uDE80";
        String encoded = Base64.getEncoder().encodeToString(utf8.getBytes(StandardCharsets.UTF_8));
        Assertions.assertThat(AnsiTerminalTextSupport.decodeOsc99SingleChunk(encoded, true)).isEqualTo(utf8);

        String malformed = "!!!not-base64!!!";
        Assertions.assertThat(AnsiTerminalTextSupport.decodeOsc99SingleChunk(malformed, true)).isEqualTo(malformed);
    }

    @Test
    public void appendOsc99ChunkToDraftHandlesPlainAndMaxCap() {
        StringBuilder target = new StringBuilder();
        StringBuilder pending = new StringBuilder();

        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(target, pending, "", false, false, 5);
        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(target, pending, "abc", false, false, 5);
        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(target, pending, "defg", false, true, 5);
        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(target, pending, "hij", false, true, 5);

        Assertions.assertThat(target.toString()).isEqualTo("abcde");
        Assertions.assertThat(pending.length()).isEqualTo(0);
    }

    @Test
    public void appendOsc99ChunkToDraftDecodesSingleAndStreamSplitBase64() {
        StringBuilder singleTarget = new StringBuilder();
        StringBuilder singlePending = new StringBuilder();
        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(
                singleTarget, singlePending, "  SGVsbG8= ", true, true, 4);
        Assertions.assertThat(singleTarget.toString()).isEqualTo("Hell");
        Assertions.assertThat(singlePending.length()).isEqualTo(0);

        // Stream-split "Hello, world!" ("SGVsbG8sIHdvcmxkIQ==") across non-quad boundaries.
        StringBuilder target = new StringBuilder();
        StringBuilder pending = new StringBuilder();
        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(target, pending, "   ", true, false, 64);
        Assertions.assertThat(target.length()).isEqualTo(0);
        Assertions.assertThat(pending.length()).isEqualTo(0);

        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(target, pending, "SGVsb", true, false, 64);
        Assertions.assertThat(target.toString()).isEqualTo("Hel");
        Assertions.assertThat(pending.toString()).isEqualTo("b");

        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(target, pending, "G8sIHdvcm", true, false, 64);
        Assertions.assertThat(target.toString()).isEqualTo("Hello, wo");
        Assertions.assertThat(pending.toString()).isEqualTo("cm");

        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(target, pending, "xkIQ==", true, true, 64);
        Assertions.assertThat(target.toString()).isEqualTo("Hello, world!");
        Assertions.assertThat(pending.length()).isEqualTo(0);
    }

    @Test
    public void appendOsc99ChunkToDraftDefersPaddingAndClearsMalformedFinalChunk() {
        StringBuilder target = new StringBuilder();
        StringBuilder pending = new StringBuilder();

        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(target, pending, "SGVsb", true, false, 64);
        Assertions.assertThat(target.toString()).isEqualTo("Hel");
        Assertions.assertThat(pending.toString()).isEqualTo("b");

        // Padding '=' present before finalChunk=true must wait for finalChunk.
        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(target, pending, "G8=", true, false, 64);
        Assertions.assertThat(target.toString()).isEqualTo("Hel");
        Assertions.assertThat(pending.toString()).isEqualTo("bG8=");

        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(target, pending, "", true, true, 64);
        Assertions.assertThat(target.toString()).isEqualTo("Hello");
        Assertions.assertThat(pending.length()).isEqualTo(0);

        // Malformed intermediate full-quad waits until final chunk, which clears pendingB64.
        StringBuilder badTarget = new StringBuilder();
        StringBuilder badPending = new StringBuilder();
        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(badTarget, badPending, "!!!!", true, false, 64);
        Assertions.assertThat(badTarget.length()).isEqualTo(0);
        Assertions.assertThat(badPending.toString()).isEqualTo("!!!!");

        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(badTarget, badPending, "!", true, true, 64);
        Assertions.assertThat(badTarget.length()).isEqualTo(0);
        Assertions.assertThat(badPending.length()).isEqualTo(0);

        // pendingB64 stops accepting chunks once length reaches maxOscChars * 2.
        StringBuilder capTarget = new StringBuilder();
        StringBuilder capPending = new StringBuilder();
        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(capTarget, capPending, "!", true, false, 4);
        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(capTarget, capPending, "123456789", true, false, 4);
        int lenAtCap = capPending.length();
        Assertions.assertThat(lenAtCap).as("%s", "pendingB64 must clamp to maxOscChars * 2 on chunk boundaries").isEqualTo(8);
        AnsiTerminalTextSupport.appendOsc99ChunkToDraft(capTarget, capPending, "zzzz", true, false, 4);
        Assertions.assertThat(capPending.length()).isEqualTo(8);
    }

    @Test
    public void emojiAndScriptPredicatesMatchBoundaries() {
        Assertions.assertThat(AnsiTerminalTextSupport.isRegionalIndicator(0x1F1E5)).isFalse();
        Assertions.assertThat(AnsiTerminalTextSupport.isRegionalIndicator(0x1F1E6)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isRegionalIndicator(0x1F1FF)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isRegionalIndicator(0x1F200)).isFalse();

        Assertions.assertThat(AnsiTerminalTextSupport.isSkinToneModifier(0x1F3FA)).isFalse();
        Assertions.assertThat(AnsiTerminalTextSupport.isSkinToneModifier(0x1F3FB)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isSkinToneModifier(0x1F3FF)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isSkinToneModifier(0x1F400)).isFalse();

        Assertions.assertThat(AnsiTerminalTextSupport.isEmojiCapableBase(0x25FF)).isFalse();
        Assertions.assertThat(AnsiTerminalTextSupport.isEmojiCapableBase(0x2600)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isEmojiCapableBase(0x27BF)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isEmojiCapableBase(0x27C0)).isFalse();
        Assertions.assertThat(AnsiTerminalTextSupport.isEmojiCapableBase(0x2B50)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isEmojiCapableBase(0x1F1E6)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isEmojiCapableBase(0x1FAFF)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isEmojiCapableBase(0x1FB00)).isFalse();

        Assertions.assertThat(AnsiTerminalTextSupport.isEmojiModifierBase(0x261C)).isFalse();
        Assertions.assertThat(AnsiTerminalTextSupport.isEmojiModifierBase(0x261D)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isEmojiModifierBase(0x26F9)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isEmojiModifierBase(0x270A)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isEmojiModifierBase(0x270D)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isEmojiModifierBase(0x270E)).isFalse();
        Assertions.assertThat(AnsiTerminalTextSupport.isEmojiModifierBase(0x1F44B)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isEmojiModifierBase(0x1F468)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isEmojiModifierBase(0x1F9D1)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isEmojiModifierBase(0x1FAF8)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isEmojiModifierBase(0x1FAF9)).isFalse();
        Assertions.assertThat(AnsiTerminalTextSupport.isEmojiModifierBase('a')).isFalse();

        Assertions.assertThat(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x00A9)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x00AE)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x203C)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x2194)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x21AA)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x231A)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x2B05)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x2B55)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x3030)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x3299)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x1F000)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x1FAFF)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x00A8)).isFalse();
        Assertions.assertThat(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x2193)).isFalse();
        Assertions.assertThat(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x21AB)).isFalse();
        Assertions.assertThat(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x1EFFF)).isFalse();
        Assertions.assertThat(AnsiTerminalTextSupport.isVs16EmojiWidenable(0x1FB00)).isFalse();

        Assertions.assertThat(AnsiTerminalTextSupport.isZwjJoinableEmoji(0x2600)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isZwjJoinableEmoji(0x00A9)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isZwjJoinableEmoji(0x1F680)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isZwjJoinableEmoji('A')).isFalse();
        Assertions.assertThat(AnsiTerminalTextSupport.isZwjJoinableEmoji(0x0627)).isFalse();

        Assertions.assertThat(AnsiTerminalTextSupport.isCursiveScriptJoinable(0x05FF)).isFalse();
        Assertions.assertThat(AnsiTerminalTextSupport.isCursiveScriptJoinable(0x0600)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isCursiveScriptJoinable(0x08FF)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isCursiveScriptJoinable(0x0900)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isCursiveScriptJoinable(0x0DFF)).isTrue();
        Assertions.assertThat(AnsiTerminalTextSupport.isCursiveScriptJoinable(0x0E00)).isFalse();
    }

    @Test
    public void wcwidthCoversControlsZeroWidthNarrowAndWideCodePoints() {
        // C0, DEL, C1 controls
        for (int cp : new int[]{0x00, 0x07, 0x0A, 0x1B, 0x1F, 0x7F, 0x80, 0x9F}) {
            Assertions.assertThat(AnsiTerminalTextSupport.wcwidth(cp)).as("%s", "Expected 0 for U+" + Integer.toHexString(cp)).isEqualTo(0);
        }
        // Zero-width joiners, variation selectors, Hangul fillers, BOM, combining/enclosing/format
        for (int cp : new int[]{0x0301, 0x0600, 0x1160, 0x11FF, 0x200B, 0x200D, 0x200F, 0x20DD,
                0xFE00, 0xFE0F, 0xFEFF, 0xE0100, 0xE01EF}) {
            Assertions.assertThat(AnsiTerminalTextSupport.wcwidth(cp)).as("%s", "Expected 0 for U+" + Integer.toHexString(cp)).isEqualTo(0);
        }
        // Narrow printable ASCII, soft hyphen, Latin-1, Cyrillic, Arabic, boundary non-wide
        for (int cp : new int[]{0x20, 'A', 0x7E, 0x00AD, 0x00E9, 0x0416, 0x0627,
                0x10FF, 0x2319, 0x2BF0, 0xFF61, 0x1F005}) {
            Assertions.assertThat(AnsiTerminalTextSupport.wcwidth(cp)).as("%s", "Expected 1 for U+" + Integer.toHexString(cp)).isEqualTo(1);
        }
        // Wide Hangul, symbols, CJK, fullwidth, emoji, SIP/TIP
        for (int cp : new int[]{0x1100, 0x115F, 0x231A, 0x231B, 0x2329, 0x23E9, 0x2615,
                0x2705, 0x2B50, 0x2B55, 0x2E80, 0x3040, 0x4E00, 0xAC00, 0xD7A3,
                0xFF01, 0xFF60, 0xFFE0, 0xFFE6, 0x1F004, 0x1F1E6, 0x1F600, 0x1F680,
                0x1F900, 0x1FA70, 0x1FAFF, 0x20000, 0x30000}) {
            Assertions.assertThat(AnsiTerminalTextSupport.wcwidth(cp)).as("%s", "Expected 2 for U+" + Integer.toHexString(cp)).isEqualTo(2);
        }
    }

    @Test
    public void resolveCursorClusterHandlesAsciiCombiningWideFlagsZwjVs16SkinToneAndSurrogates() {
        // Empty string and negative column
        AnsiTerminalBuffer.CursorClusterHit empty = AnsiTerminalTextSupport.resolveCursorCluster("", 3);
        Assertions.assertThat(empty.matched()).isFalse();
        Assertions.assertThat(empty.start()).isEqualTo(-1);
        Assertions.assertThat(empty.end()).isEqualTo(-1);
        Assertions.assertThat(empty.padSpaces()).isEqualTo(3);

        AnsiTerminalBuffer.CursorClusterHit neg = AnsiTerminalTextSupport.resolveCursorCluster("ab", -1);
        Assertions.assertThat(neg.matched()).isFalse();
        Assertions.assertThat(neg.padSpaces()).isEqualTo(0);

        // ASCII
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster("abc", 0), 0, 1);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster("abc", 2), 2, 3);
        AnsiTerminalBuffer.CursorClusterHit past = AnsiTerminalTextSupport.resolveCursorCluster("abc", 5);
        Assertions.assertThat(past.matched()).isFalse();
        Assertions.assertThat(past.padSpaces()).isEqualTo(2);

        // Combining mark
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster("e\u0301x", 0), 0, 2);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster("e\u0301x", 1), 2, 3);

        // Wide CJK
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster("\u4E2Da", 0), 0, 1);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster("\u4E2Da", 1), 0, 1);
        assertHit(AnsiTerminalTextSupport.resolveCursorCluster("\u4E2Da", 2), 1, 2);
        AnsiTerminalBuffer.CursorClusterHit pastWide = AnsiTerminalTextSupport.resolveCursorCluster("\u4E2Da", 4);
        Assertions.assertThat(pastWide.matched()).isFalse();
        Assertions.assertThat(pastWide.padSpaces()).isEqualTo(1);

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
        Assertions.assertThat(AnsiTerminalTextSupport.parseSingleParam(null, 7)).isEqualTo(7);
        Assertions.assertThat(AnsiTerminalTextSupport.parseSingleParam("", 7)).isEqualTo(7);
        Assertions.assertThat(AnsiTerminalTextSupport.parseSingleParam("12", 7)).isEqualTo(12);
        Assertions.assertThat(AnsiTerminalTextSupport.parseSingleParam("12;34;56", 7)).isEqualTo(12);
        Assertions.assertThat(AnsiTerminalTextSupport.parseSingleParam(";34", 7)).isEqualTo(7);
        Assertions.assertThat(AnsiTerminalTextSupport.parseSingleParam("abc", 7)).isEqualTo(7);
        Assertions.assertThat(AnsiTerminalTextSupport.parseSingleParam("-5", 7)).isEqualTo(7);
        Assertions.assertThat(AnsiTerminalTextSupport.parseSingleParam("0", 7)).isEqualTo(0);

        Assertions.assertThat(AnsiTerminalTextSupport.parseNonNegativeInt(null, 9)).isEqualTo(9);
        Assertions.assertThat(AnsiTerminalTextSupport.parseNonNegativeInt("", 9)).isEqualTo(9);
        Assertions.assertThat(AnsiTerminalTextSupport.parseNonNegativeInt("-1", 9)).isEqualTo(9);
        Assertions.assertThat(AnsiTerminalTextSupport.parseNonNegativeInt("12a", 9)).isEqualTo(9);
        Assertions.assertThat(AnsiTerminalTextSupport.parseNonNegativeInt(" 5", 9)).isEqualTo(9);
        Assertions.assertThat(AnsiTerminalTextSupport.parseNonNegativeInt("0", 9)).isEqualTo(0);
        Assertions.assertThat(AnsiTerminalTextSupport.parseNonNegativeInt("42", 9)).isEqualTo(42);
        Assertions.assertThat(AnsiTerminalTextSupport.parseNonNegativeInt("999999999", 9)).isEqualTo(1_000_000);

        Assertions.assertThat(AnsiTerminalTextSupport.clampRange(-5, 0, 10)).isEqualTo(0);
        Assertions.assertThat(AnsiTerminalTextSupport.clampRange(0, 0, 10)).isEqualTo(0);
        Assertions.assertThat(AnsiTerminalTextSupport.clampRange(4, 0, 10)).isEqualTo(4);
        Assertions.assertThat(AnsiTerminalTextSupport.clampRange(10, 0, 10)).isEqualTo(10);
        Assertions.assertThat(AnsiTerminalTextSupport.clampRange(99, 0, 10)).isEqualTo(10);
    }

    @Test
    public void buildXterm256PaletteMatchesStandardRampAndReturnsFreshArray() {
        int[] p1 = AnsiTerminalTextSupport.buildXterm256Palette();
        Assertions.assertThat(p1.length).isEqualTo(256);
        for (int i = 0; i < p1.length; i++) {
            Assertions.assertThat(p1[i] & 0xFF000000).as("%s", "Opaque alpha missing at index " + i).isEqualTo(0xFF000000);
        }
        Assertions.assertThat(p1[0]).isEqualTo(0xFF000000);
        Assertions.assertThat(p1[1]).isEqualTo(0xFFCD0000);
        Assertions.assertThat(p1[7]).isEqualTo(0xFFE5E5E5);
        Assertions.assertThat(p1[9]).isEqualTo(0xFFFF0000);
        Assertions.assertThat(p1[15]).isEqualTo(0xFFFFFFFF);

        // 6x6x6 cube corners
        Assertions.assertThat(p1[16]).isEqualTo(0xFF000000);
        Assertions.assertThat(p1[17]).isEqualTo(0xFF00005F);
        Assertions.assertThat(p1[21]).isEqualTo(0xFF0000FF);
        Assertions.assertThat(p1[22]).isEqualTo(0xFF005F00);
        Assertions.assertThat(p1[52]).isEqualTo(0xFF5F0000);
        Assertions.assertThat(p1[196]).isEqualTo(0xFFFF0000);
        Assertions.assertThat(p1[231]).isEqualTo(0xFFFFFFFF);

        // Grayscale ramp
        Assertions.assertThat(p1[232]).isEqualTo(0xFF080808);
        Assertions.assertThat(p1[233]).isEqualTo(0xFF121212);
        Assertions.assertThat(p1[255]).isEqualTo(0xFFEEEEEE);

        p1[0] = 0;
        int[] p2 = AnsiTerminalTextSupport.buildXterm256Palette();
        Assertions.assertThat(p2[0]).isEqualTo(0xFF000000);
    }

    private static void assertHit(AnsiTerminalBuffer.CursorClusterHit hit, int start, int end) {
        Assertions.assertThat(hit.matched()).as("%s", "Expected matched cluster").isTrue();
        Assertions.assertThat(hit.start()).isEqualTo(start);
        Assertions.assertThat(hit.end()).isEqualTo(end);
        Assertions.assertThat(hit.padSpaces()).isEqualTo(0);
    }
}

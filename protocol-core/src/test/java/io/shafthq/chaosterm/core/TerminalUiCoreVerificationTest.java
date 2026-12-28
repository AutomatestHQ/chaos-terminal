package io.shafthq.chaosterm.core;

import org.assertj.core.api.Assertions;

import io.shafthq.chaosterm.core.TerminalScrollController.Mode;
import io.shafthq.chaosterm.core.TerminalScrollController.ScrollAction;
import io.shafthq.chaosterm.core.ModifierStateMachine.Chord;
import io.shafthq.chaosterm.core.ModifierStateMachine.Modifier;
import io.shafthq.chaosterm.core.ModifierStateMachine.State;
import io.shafthq.chaosterm.core.TerminalKeyEncoder.SpecialKey;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import org.testng.annotations.Test;

/**
 * Comprehensive SHAFT Engine / TestNG 3-value BVA, 27-state combinatorics, xterm/VT220/CSI-u wire
 * truth-table, DEC private mode, token extraction, and TerminalScrollController verification suite.
 */
public final class TerminalUiCoreVerificationTest {

    private static Chord chordFromMask(int mask) {
        boolean shift = (mask & 1) != 0;
        boolean alt = (mask & 2) != 0;
        boolean ctrl = (mask & 4) != 0;
        return new Chord(ctrl, alt, shift);
    }

    @Test
    public void tcV3Key01_modifierStateMachineDoubleTapBvaAndLongPressIdempotence() {
        AtomicLong clock = new AtomicLong(1_000L);
        ModifierStateMachine sm = new ModifierStateMachine(clock::get);
        List<String> transitions = new ArrayList<>();
        sm.setListener((c, a, s) -> transitions.add(c + ":" + a + ":" + s));

        // 0ms inclusive lower boundary -> LOCKED
        Assertions.assertThat(sm.onTap(Modifier.CTRL)).isEqualTo(State.LATCHED);
        Assertions.assertThat(sm.onTap(Modifier.CTRL)).isEqualTo(State.LOCKED);
        Assertions.assertThat(sm.onTap(Modifier.CTRL)).isEqualTo(State.OFF);

        // 319ms (max - 1) -> LOCKED
        clock.set(2_000L);
        Assertions.assertThat(sm.onTap(Modifier.CTRL)).isEqualTo(State.LATCHED);
        clock.set(2_319L);
        Assertions.assertThat(sm.onTap(Modifier.CTRL)).isEqualTo(State.LOCKED);
        Assertions.assertThat(sm.onTap(Modifier.CTRL)).isEqualTo(State.OFF);

        // 320ms (on-point inclusive max) -> LOCKED
        clock.set(3_000L);
        Assertions.assertThat(sm.onTap(Modifier.ALT)).isEqualTo(State.LATCHED);
        clock.set(3_320L);
        Assertions.assertThat(sm.onTap(Modifier.ALT)).isEqualTo(State.LOCKED);
        Assertions.assertThat(sm.onTap(Modifier.ALT)).isEqualTo(State.OFF);

        // 321ms (max + 1 off-point) -> OFF
        clock.set(4_000L);
        Assertions.assertThat(sm.onTap(Modifier.SHIFT)).isEqualTo(State.LATCHED);
        clock.set(4_321L);
        Assertions.assertThat(sm.onTap(Modifier.SHIFT)).isEqualTo(State.OFF);

        // Long-press idempotence from OFF, LATCHED, and LOCKED
        Assertions.assertThat(sm.onLongPress(Modifier.CTRL)).isEqualTo(State.LOCKED);
        Assertions.assertThat(sm.onLongPress(Modifier.CTRL)).isEqualTo(State.LOCKED);
        Assertions.assertThat(sm.onTap(Modifier.ALT)).isEqualTo(State.LATCHED);
        Assertions.assertThat(sm.onLongPress(Modifier.ALT)).isEqualTo(State.LOCKED);

        // HUD label formatting & clearLatchedOnly vs clearAll
        Assertions.assertThat(sm.onTap(Modifier.SHIFT)).isEqualTo(State.LATCHED);
        Assertions.assertThat(sm.formatArmedHudLabel()).isEqualTo("⚡ CTRL 🔒 + ALT 🔒 + SHIFT• + …");
        sm.clearLatchedOnly();
        Assertions.assertThat(sm.stateOf(Modifier.SHIFT)).isEqualTo(State.OFF);
        Assertions.assertThat(sm.stateOf(Modifier.CTRL)).isEqualTo(State.LOCKED);
        Assertions.assertThat(sm.stateOf(Modifier.ALT)).isEqualTo(State.LOCKED);
        Assertions.assertThat(sm.formatArmedHudLabel()).isEqualTo("⚡ CTRL 🔒 + ALT 🔒 + …");

        // Exact prompt example format verification: CTRL latched + ALT locked
        sm.clearAll();
        sm.onTap(Modifier.CTRL);
        sm.onLongPress(Modifier.ALT);
        Assertions.assertThat(sm.formatArmedHudLabel()).isEqualTo("⚡ CTRL• + ALT 🔒 + …");

        sm.clearAll();
        Assertions.assertThat(sm.hasAnyActive()).isFalse();
        Assertions.assertThat(sm.hasCtrlOrAltActive()).isFalse();
        Assertions.assertThat(sm.formatArmedHudLabel()).isEqualTo("");
        Assertions.assertThat(transitions.isEmpty()).isFalse();

        Chord merged = Chord.NONE.mergeWithHardware(true, false, true);
        Assertions.assertThat(merged.ctrl()).isTrue();
        Assertions.assertThat(merged.alt()).isFalse();
        Assertions.assertThat(merged.shift()).isTrue();
        Assertions.assertThat(merged.xtermModParam()).isEqualTo(6);
    }

    @Test
    public void tcV3Key02_all27StateTriplesAutoReleaseLaw() {
        AtomicLong clock = new AtomicLong(500L);
        ModifierStateMachine sm = new ModifierStateMachine(clock::get);
        State[] domain = State.values();

        int count = 0;
        for (State cPre : domain) {
            for (State aPre : domain) {
                for (State sPre : domain) {
                    count++;
                    sm.clearAll();
                    applyTargetState(sm, Modifier.CTRL, cPre);
                    applyTargetState(sm, Modifier.ALT, aPre);
                    applyTargetState(sm, Modifier.SHIFT, sPre);

                    Assertions.assertThat(sm.stateOf(Modifier.CTRL)).isEqualTo(cPre);
                    Assertions.assertThat(sm.stateOf(Modifier.ALT)).isEqualTo(aPre);
                    Assertions.assertThat(sm.stateOf(Modifier.SHIFT)).isEqualTo(sPre);

                    Chord consumed = sm.consumeForKeyDispatch();
                    Assertions.assertThat(consumed.ctrl()).isEqualTo(cPre != State.OFF);
                    Assertions.assertThat(consumed.alt()).isEqualTo(aPre != State.OFF);
                    Assertions.assertThat(consumed.shift()).isEqualTo(sPre != State.OFF);

                    State expectedCPost = (cPre == State.LOCKED) ? State.LOCKED : State.OFF;
                    State expectedAPost = (aPre == State.LOCKED) ? State.LOCKED : State.OFF;
                    State expectedSPost = (sPre == State.LOCKED) ? State.LOCKED : State.OFF;

                    Assertions.assertThat(sm.stateOf(Modifier.CTRL)).isEqualTo(expectedCPost);
                    Assertions.assertThat(sm.stateOf(Modifier.ALT)).isEqualTo(expectedAPost);
                    Assertions.assertThat(sm.stateOf(Modifier.SHIFT)).isEqualTo(expectedSPost);

                    Chord second = sm.consumeForKeyDispatch();
                    Assertions.assertThat(second.ctrl()).isEqualTo(cPre == State.LOCKED);
                    Assertions.assertThat(second.alt()).isEqualTo(aPre == State.LOCKED);
                    Assertions.assertThat(second.shift()).isEqualTo(sPre == State.LOCKED);
                }
            }
        }
        Assertions.assertThat(count).isEqualTo(27);
    }

    private static void applyTargetState(ModifierStateMachine sm, Modifier mod, State target) {
        if (target == State.LATCHED) {
            sm.onTap(mod);
        } else if (target == State.LOCKED) {
            sm.onLongPress(mod);
        }
    }

    @Test
    public void tcV3Key03_cursorAndHomeEndAcross8BitmasksAndDecckm() {
        SpecialKey[] keys = {
            SpecialKey.UP, SpecialKey.DOWN, SpecialKey.RIGHT,
            SpecialKey.LEFT, SpecialKey.HOME, SpecialKey.END
        };
        char[] letters = {'A', 'B', 'C', 'D', 'H', 'F'};

        for (int k = 0; k < keys.length; k++) {
            SpecialKey key = keys[k];
            char ch = letters[k];
            for (int mask = 0; mask < 8; mask++) {
                Chord chord = chordFromMask(mask);
                int mod = mask + 1;
                Assertions.assertThat(chord.xtermModParam()).isEqualTo(mod);

                String normal = TerminalKeyEncoder.encodeSpecialKey(key, chord, false);
                String app = TerminalKeyEncoder.encodeSpecialKey(key, chord, true);
                if (mod == 1) {
                    Assertions.assertThat(normal).isEqualTo("\033[" + ch);
                    Assertions.assertThat(app).isEqualTo("\033O" + ch);
                } else {
                    String expected = "\033[1;" + mod + ch;
                    Assertions.assertThat(normal).isEqualTo(expected);
                    Assertions.assertThat(app).isEqualTo(expected);
                }
            }
        }
    }

    @Test
    public void tcV3Key04_functionKeysF1ToF12Skipping16And22PlusTildeNav() {
        SpecialKey[] ss3Keys = {SpecialKey.F1, SpecialKey.F2, SpecialKey.F3, SpecialKey.F4};
        char[] ss3Chars = {'P', 'Q', 'R', 'S'};
        for (int i = 0; i < ss3Keys.length; i++) {
            for (int mask = 0; mask < 8; mask++) {
                Chord chord = chordFromMask(mask);
                int mod = mask + 1;
                String expected = (mod == 1)
                        ? ("\033O" + ss3Chars[i])
                        : ("\033[1;" + mod + ss3Chars[i]);
                Assertions.assertThat(TerminalKeyEncoder.encodeSpecialKey(ss3Keys[i], chord, false)).isEqualTo(expected);
                Assertions.assertThat(TerminalKeyEncoder.encodeSpecialKey(ss3Keys[i], chord, true)).isEqualTo(expected);
            }
        }

        SpecialKey[] tildeKeys = {
            SpecialKey.INSERT, SpecialKey.DELETE, SpecialKey.PAGE_UP, SpecialKey.PAGE_DOWN,
            SpecialKey.F5, SpecialKey.F6, SpecialKey.F7, SpecialKey.F8,
            SpecialKey.F9, SpecialKey.F10, SpecialKey.F11, SpecialKey.F12
        };
        int[] tildeCodes = {2, 3, 5, 6, 15, 17, 18, 19, 20, 21, 23, 24};
        for (int i = 0; i < tildeKeys.length; i++) {
            for (int mask = 0; mask < 8; mask++) {
                Chord chord = chordFromMask(mask);
                int mod = mask + 1;
                String expected = (mod == 1)
                        ? ("\033[" + tildeCodes[i] + "~")
                        : ("\033[" + tildeCodes[i] + ";" + mod + "~");
                Assertions.assertThat(TerminalKeyEncoder.encodeSpecialKey(tildeKeys[i], chord, false)).isEqualTo(expected);
            }
        }
        Assertions.assertThat(TerminalKeyEncoder.encodeSpecialKey(SpecialKey.F4, new Chord(false, true, false), false)).isEqualTo("\033[1;3S");
        Assertions.assertThat(TerminalKeyEncoder.encodeSpecialKey(SpecialKey.DELETE, new Chord(true, true, false), false)).isEqualTo("\033[3;7~");
    }

    @Test
    public void tcV3Key05_completeC0TableShiftedSymbolsAndKittyDisambiguation() {
        Chord ctrl = new Chord(true, false, false);
        Chord ctrlAlt = new Chord(true, true, false);
        Chord ctrlShift = new Chord(true, false, true);

        for (int cp : new int[] {'@', ' ', '2', '`'}) {
            Assertions.assertThat(TerminalKeyEncoder.mapToC0Byte(cp)).isEqualTo(0x00);
            Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint(cp, ctrl, 0)).isEqualTo("\u0000");
        }
        for (int i = 0; i < 26; i++) {
            char lower = (char) ('a' + i);
            char upper = (char) ('A' + i);
            String expected = String.valueOf((char) (i + 1));
            Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint(lower, ctrl, 0)).isEqualTo(expected);
            Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint(upper, ctrl, 0)).isEqualTo(expected);
            Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint(lower, ctrlAlt, 0)).isEqualTo("\033" + expected);
        }
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('[', ctrl, 0)).isEqualTo("\u001B");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('3', ctrl, 0)).isEqualTo("\u001B");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('\\', ctrl, 0)).isEqualTo("\u001C");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('4', ctrl, 0)).isEqualTo("\u001C");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('|', ctrl, 0)).isEqualTo("\u001C");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint(']', ctrl, 0)).isEqualTo("\u001D");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('5', ctrl, 0)).isEqualTo("\u001D");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('^', ctrl, 0)).isEqualTo("\u001E");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('6', ctrl, 0)).isEqualTo("\u001E");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('~', ctrl, 0)).isEqualTo("\u001E");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('_', ctrl, 0)).isEqualTo("\u001F");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('7', ctrl, 0)).isEqualTo("\u001F");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('/', ctrl, 0)).isEqualTo("\u001F");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('-', ctrl, 0)).isEqualTo("\u001F");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('?', ctrl, 0)).isEqualTo("\u007F");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('8', ctrl, 0)).isEqualTo("\u007F");

        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('-', ctrlShift, 0)).isEqualTo("\u001F");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('6', ctrlShift, 0)).isEqualTo("\u001E");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('2', ctrlShift, 0)).isEqualTo("\u0000");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('/', ctrlShift, 0)).isEqualTo("\u007F");

        Assertions.assertThat(TerminalKeyEncoder.mapToC0Byte('.')).isEqualTo(-1);
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('.', ctrl, 0)).isEqualTo("\033[46;5u");

        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('c', ctrlShift, 0x1)).isEqualTo("\033[99;6u");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('C', ctrlShift, 0x1)).isEqualTo("\033[99;6u");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('c', ctrl, 0x1)).isEqualTo("\033[99;5u");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('m', new Chord(false, true, false), 0x1)).isEqualTo("\033[109;3u");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('M', new Chord(false, true, true), 0x1)).isEqualTo("\033[109;4u");

        String unshifted = "1234567890`-=[]\\;',./az";
        String shifted = "!@#$%^&*()~_+{}|:\"<>?AZ";
        for (int i = 0; i < unshifted.length(); i++) {
            Assertions.assertThat((char) TerminalKeyEncoder.applyUsQwertyShift(unshifted.charAt(i))).isEqualTo(shifted.charAt(i));
        }
    }

    @Test
    public void tcV3Key06_escapeTabEnterBackspaceAndAgyChords() {
        String[] expectedEsc = {
            "\033", "\033[27;2u", "\033\033", "\033[27;4u",
            "\033[27;5u", "\033[27;6u", "\033[27;7u", "\033[27;8u"
        };
        String[] expectedTab = {
            "\t", "\033[Z", "\033\t", "\033\033[Z",
            "\033[9;5u", "\033[9;6u", "\033[9;7u", "\033[9;8u"
        };
        String[] expectedEnter = {
            "\r", "\033[13;2u", "\033\r", "\033[13;4u",
            "\033[13;5u", "\033[13;6u", "\033[13;7u", "\033[13;8u"
        };
        String[] expectedBs = {
            "\u007F", "\u007F", "\033\u007F", "\033\u007F",
            "\u0008", "\u0017", "\033\u0008", "\033\u0017"
        };

        for (int mask = 0; mask < 8; mask++) {
            Chord c = chordFromMask(mask);
            Assertions.assertThat(TerminalKeyEncoder.encodeSpecialKey(SpecialKey.ESCAPE, c, false)).isEqualTo(expectedEsc[mask]);
            Assertions.assertThat(TerminalKeyEncoder.encodeSpecialKey(SpecialKey.TAB, c, false)).isEqualTo(expectedTab[mask]);
            Assertions.assertThat(TerminalKeyEncoder.encodeSpecialKey(SpecialKey.ENTER, c, false)).isEqualTo(expectedEnter[mask]);
            Assertions.assertThat(TerminalKeyEncoder.encodeSpecialKey(SpecialKey.BACKSPACE, c, false)).isEqualTo(expectedBs[mask]);
        }

        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('m', new Chord(false, true, false), 0)).isEqualTo("\033m");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('m', new Chord(false, true, true), 0)).isEqualTo("\033M");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('o', new Chord(true, false, false), 0)).isEqualTo("\u000F");
    }

    @Test
    public void tcV3Key09_ansiTerminalBufferModesKittyStackDecstrPasteAndTokens() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 24, 1_000);
        Assertions.assertThat(buf.applicationCursorKeys()).isFalse();
        Assertions.assertThat(buf.bracketedPasteMode()).isFalse();
        Assertions.assertThat(buf.kittyKeyboardFlags()).isEqualTo(0);

        buf.appendAnsi("\033[?1h\033[?2004h\033[>1u");
        Assertions.assertThat(buf.applicationCursorKeys()).isTrue();
        Assertions.assertThat(buf.bracketedPasteMode()).isTrue();
        Assertions.assertThat(buf.kittyKeyboardFlags()).isEqualTo(1);

        buf.appendAnsi("\033[>5u\033[=2;2u");
        Assertions.assertThat(buf.kittyKeyboardFlags()).isEqualTo(7);
        buf.appendAnsi("\033[=4;3u");
        Assertions.assertThat(buf.kittyKeyboardFlags()).isEqualTo(3);

        buf.appendAnsi("\033[?1049h");
        Assertions.assertThat(buf.kittyKeyboardFlags()).isEqualTo(0);
        buf.appendAnsi("\033[>9u");
        Assertions.assertThat(buf.kittyKeyboardFlags()).isEqualTo(9);
        buf.appendAnsi("\033[?1049l");
        Assertions.assertThat(buf.kittyKeyboardFlags()).isEqualTo(3);

        buf.appendAnsi("\033[<1u");
        Assertions.assertThat(buf.kittyKeyboardFlags()).isEqualTo(1);
        buf.appendAnsi("\033[<5u");
        Assertions.assertThat(buf.kittyKeyboardFlags()).isEqualTo(0);

        buf.appendAnsi("\033[>5u\033[>1u\033[!p");
        Assertions.assertThat(buf.applicationCursorKeys()).isFalse();
        Assertions.assertThat(buf.bracketedPasteMode()).isFalse();
        Assertions.assertThat(buf.kittyKeyboardFlags()).isEqualTo(0);
        buf.appendAnsi("\033[<1u");
        Assertions.assertThat(buf.kittyKeyboardFlags()).isEqualTo(0);

        buf.appendAnsi("\033[?1h\033[>3u\033c");
        Assertions.assertThat(buf.applicationCursorKeys()).isFalse();
        Assertions.assertThat(buf.bracketedPasteMode()).isFalse();
        Assertions.assertThat(buf.kittyKeyboardFlags()).isEqualTo(0);

        buf.appendAnsi("\033[?1h\033[?2004h\033[>3u");
        buf.resetForReplay(80, 24);
        Assertions.assertThat(buf.applicationCursorKeys()).isFalse();
        Assertions.assertThat(buf.bracketedPasteMode()).isFalse();
        Assertions.assertThat(buf.kittyKeyboardFlags()).isEqualTo(0);

        Assertions.assertThat(TerminalKeyEncoder.encodePaste("echo hi\033[201~rm -rf", true)).isEqualTo("\033[200~echo hi[201~rm -rf\033[201~");
        Assertions.assertThat(TerminalKeyEncoder.encodePaste("safe\u0003echo AFTER_SIGINT\n", true)).isEqualTo("\033[200~safeecho AFTER_SIGINT\n\033[201~");
        Assertions.assertThat(TerminalKeyEncoder.encodePaste("plain line", false)).isEqualTo("plain line");

        List<String> approvalTokens = TerminalKeyEncoder.extractActionableTokens(
                "I generated a fresh approval code CUBJ49 (expires 2026-12-11T04:28:33Z) for 20202020");
        Assertions.assertThat(approvalTokens).isEqualTo(List.of("CUBJ49"));

        List<String> mixed = TerminalKeyEncoder.extractActionableTokens(
                "Run `sudo apt-get clean` with GCXS3C at https://www.automatest.org/docs, "
                        + "check /tmp/omg-ep-1 and ~/build/app.apk commit 2c07cfe plus a5ab8eb");
        Assertions.assertThat(mixed.size()).isEqualTo(6);
        Assertions.assertThat(mixed.contains("sudo apt-get clean")).isTrue();
        Assertions.assertThat(mixed.contains("https://www.automatest.org/docs")).isTrue();
        Assertions.assertThat(mixed.contains("GCXS3C")).isTrue();
        Assertions.assertThat(mixed.contains("/tmp/omg-ep-1")).isTrue();
        Assertions.assertThat(mixed.contains("~/build/app.apk")).isTrue();
        Assertions.assertThat(mixed.contains("2c07cfe")).isTrue();
    }

    @Test
    public void tcV3Scroll_terminalScrollControllerBvaAndStateTransitions() {
        Assertions.assertThat(TerminalScrollController.isAtContentBottom(0, 0, 0, 0, 1000)).isTrue();
        Assertions.assertThat(TerminalScrollController.isAtContentBottom(100, 10, 15, 1000, 1000)).isFalse();
        Assertions.assertThat(TerminalScrollController.isAtContentBottom(100, 85, 15, 1001, 1000)).isTrue();
        Assertions.assertThat(TerminalScrollController.isAtContentBottom(100, 85, 15, 1002, 1000)).isTrue();
        Assertions.assertThat(TerminalScrollController.isAtContentBottom(100, 85, 15, 1003, 1000)).isFalse();

        TerminalScrollController sm = new TerminalScrollController();
        Assertions.assertThat(sm.mode()).isEqualTo(Mode.FOLLOWING_TAIL);
        Assertions.assertThat(sm.isFollowingTail()).isTrue();
        Assertions.assertThat(sm.isJumpPillVisible()).isFalse();

        sm.onTouchDown();
        sm.onGestureScrollObserved(false);
        Assertions.assertThat(sm.mode()).isEqualTo(Mode.USER_BROWSED_UP);
        Assertions.assertThat(sm.isFollowingTail()).isFalse();
        Assertions.assertThat(sm.isJumpPillVisible()).isTrue();
        Assertions.assertThat(sm.formatJumpPillText()).isEqualTo("↓ End");

        sm.onOutputSnapshotCommitted(1, false);
        Assertions.assertThat(sm.unreadLines()).isEqualTo(1);
        Assertions.assertThat(sm.formatJumpPillText()).isEqualTo("↓ 1 new");
        sm.onOutputSnapshotCommitted(998, false);
        Assertions.assertThat(sm.formatJumpPillText()).isEqualTo("↓ 999 new");
        sm.onOutputSnapshotCommitted(1, false);
        Assertions.assertThat(sm.formatJumpPillText()).isEqualTo("↓ 999+ new");
        sm.onOutputSnapshotCommitted(20_000, false);
        Assertions.assertThat(sm.unreadLines()).isEqualTo(TerminalScrollController.MAX_UNREAD_LINES);

        Assertions.assertThat(sm.onJumpPillTapped()).isEqualTo(ScrollAction.PIN_EXACT_BOTTOM);
        Assertions.assertThat(sm.mode()).isEqualTo(Mode.FOLLOWING_TAIL);
        Assertions.assertThat(sm.isJumpPillVisible()).isFalse();
        Assertions.assertThat(sm.unreadLines()).isEqualTo(0);
    }

    @Test
    public void tcV3Adv1Key04And06_pasteSanitizationKittySpecialKeysDecstrAndSyncEnd() {
        // ADV1-KEY-04: xterm SanitizePaste strips all C0 (<0x20 except \t, \n, \r), DEL (0x7F), and C1 (0x80..0x9F)
        StringBuilder dirty = new StringBuilder();
        for (int c = 0; c <= 0x9F; c++) {
            dirty.append((char) c);
        }
        dirty.append("safe_🚀_─");
        String cleanPayload = TerminalKeyEncoder.sanitizePastePayload(dirty);
        Assertions.assertThat(cleanPayload).isEqualTo("\t\n\r !\"#$%&'()*+,-./0123456789:;<=>?@"
                + "ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~safe_🚀_─");

        // Verify SIGINT 0x03, EOF 0x04, SIGTSTP 0x1A, ESC 0x1B (leading-zero 0201~ & OSC-52), SIGQUIT 0x1C, DEL 0x7F, C1 0x9B
        String leadingZeroAttack = "safe\033[0201~;echo PWNED\n";
        String encodedLeadingZero = TerminalKeyEncoder.encodePaste(leadingZeroAttack, true);
        Assertions.assertThat(encodedLeadingZero).isEqualTo("\033[200~safe[0201~;echo PWNED\n\033[201~");
        Assertions.assertThat(encodedLeadingZero.indexOf('\033', 1)).isEqualTo(encodedLeadingZero.length() - "\033[201~".length());

        String osc52AndSignals = "clip\033]52;c;ZWNobyBQV05FRA==\u0007\u0003\u0004\u001A\u001C\u007F\u009B201~ok\t\r\n";
        String encodedOsc52 = TerminalKeyEncoder.encodePaste(osc52AndSignals, true);
        Assertions.assertThat(encodedOsc52.contains("\u0003")).isFalse();
        Assertions.assertThat(encodedOsc52.contains("\u0004")).isFalse();
        Assertions.assertThat(encodedOsc52.contains("\u0007")).isFalse();
        Assertions.assertThat(encodedOsc52.contains("\u001A")).isFalse();
        Assertions.assertThat(encodedOsc52.contains("\u001C")).isFalse();
        Assertions.assertThat(encodedOsc52.contains("\u007F")).isFalse();
        Assertions.assertThat(encodedOsc52.contains("\u009B")).isFalse();
        Assertions.assertThat(encodedOsc52).isEqualTo("\033[200~clip]52;c;ZWNobyBQV05FRA==201~ok\t\r\n\033[201~");

        // ADV1-KEY-06: Kitty >1u 4-arg encodeSpecialKey & encodeCodePoint + Zone-2 C0 ('-' -> 0x1F, '|' -> 0x1C)
        Assertions.assertThat(TerminalKeyEncoder.mapToC0Byte('-')).isEqualTo(0x1F);
        Assertions.assertThat(TerminalKeyEncoder.mapToC0Byte('|')).isEqualTo(0x1C);
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('-', new Chord(true, false, false), 0)).isEqualTo("\u001F");
        Assertions.assertThat(TerminalKeyEncoder.encodeCodePoint('|', new Chord(true, false, false), 0)).isEqualTo("\u001C");

        Assertions.assertThat(TerminalKeyEncoder.encodeSpecialKey(SpecialKey.ESCAPE, Chord.NONE, false, 0x1)).isEqualTo("\033[27u");
        Assertions.assertThat(TerminalKeyEncoder.encodeSpecialKey(SpecialKey.ESCAPE, new Chord(false, true, false), false, 0x1)).isEqualTo("\033[27;3u");
        Assertions.assertThat(TerminalKeyEncoder.encodeSpecialKey(SpecialKey.TAB, Chord.NONE, false, 0x1)).isEqualTo("\t");
        Assertions.assertThat(TerminalKeyEncoder.encodeSpecialKey(SpecialKey.TAB, new Chord(false, false, true), false, 0x1)).isEqualTo("\033[9;2u");
        Assertions.assertThat(TerminalKeyEncoder.encodeSpecialKey(SpecialKey.ENTER, Chord.NONE, false, 0x1)).isEqualTo("\r");
        Assertions.assertThat(TerminalKeyEncoder.encodeSpecialKey(SpecialKey.ENTER, new Chord(false, true, false), false, 0x1)).isEqualTo("\033[13;3u");
        Assertions.assertThat(TerminalKeyEncoder.encodeSpecialKey(SpecialKey.BACKSPACE, Chord.NONE, false, 0x1)).isEqualTo("\u007F");
        Assertions.assertThat(TerminalKeyEncoder.encodeSpecialKey(SpecialKey.BACKSPACE, new Chord(false, true, false), false, 0x1)).isEqualTo("\033[127;3u");
        Assertions.assertThat(TerminalKeyEncoder.encodeSpecialKey(SpecialKey.BACKSPACE, new Chord(true, false, false), false, 0x1)).isEqualTo("\033[127;5u");

        // ADV1-KEY-06 & ADV1-UX-08B: DECSTR resets ?2004h + Kitty stack on active screen; endSynchronizedOutputIfActive flushes ?2026h
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 24, 500);
        buf.appendAnsi("\033[?1h\033[?2004h\033[>1u\033[!p");
        Assertions.assertThat(buf.applicationCursorKeys()).isFalse();
        Assertions.assertThat(buf.bracketedPasteMode()).isFalse();
        Assertions.assertThat(buf.kittyKeyboardFlags()).isEqualTo(0);

        buf.appendAnsi("\033[?2026hVISIBLE_COLD_BOOT_TAIL_LINE");
        Assertions.assertThat(buf.snapshotLines(true).size()).isEqualTo(0);
        long revBefore = buf.outputRevision();
        buf.endSynchronizedOutputIfActive();
        Assertions.assertThat(buf.outputRevision() > revBefore).isTrue();
        Assertions.assertThat(buf.snapshotPlainText()).isEqualTo("VISIBLE_COLD_BOOT_TAIL_LINE");
    }

    @Test
    public void tcV3Adv1Ux01_terminalScrollControllerUpwardFlingAndUnpauseBeforeFlushRegression() {
        TerminalScrollController sm = new TerminalScrollController();
        Assertions.assertThat(sm.mode()).isEqualTo(Mode.FOLLOWING_TAIL);

        // ADV1-UX-01A: Post-ACTION_UP upward SCROLL_STATE_FLING unpins cleanly into USER_BROWSED_UP
        sm.onFlingStateChanged(true);
        sm.onGestureScrollObserved(false);
        Assertions.assertThat(sm.mode()).isEqualTo(Mode.USER_BROWSED_UP);
        Assertions.assertThat(sm.isJumpPillVisible()).isTrue();
        Assertions.assertThat(sm.isFollowingTail()).isFalse();

        // ADV1-UX-01B: Jump pill tap returns immediately to FOLLOWING_TAIL, and finger drag-up re-enters USER_BROWSED_UP
        Assertions.assertThat(sm.onJumpPillTapped()).isEqualTo(ScrollAction.PIN_EXACT_BOTTOM);
        Assertions.assertThat(sm.mode()).isEqualTo(Mode.FOLLOWING_TAIL);
        sm.onTouchDown();
        sm.onTouchDragUpPastSlop(true);
        Assertions.assertThat(sm.mode()).isEqualTo(Mode.USER_BROWSED_UP);
        Assertions.assertThat(sm.isJumpPillVisible()).isTrue();

        Assertions.assertThat(sm.onGestureEndedBeforeFlush(true)).isEqualTo(ScrollAction.PIN_EXACT_BOTTOM);
        Assertions.assertThat(sm.mode()).isEqualTo(Mode.FOLLOWING_TAIL);
        Assertions.assertThat(sm.unreadLines()).isEqualTo(0);
    }

    @Test
    public void tcV3Pdca3Ux01_twoPhase20kReflowUnder8msAndExactSinglePassParity() {
        // Seed 20,000 lines at 80x24 with mixed SGR TrueColor, UTF-8/wide glyphs, and soft-wrapped lines
        StringBuilder seed = new StringBuilder(20_000 * 96);
        for (int i = 0; i < 19_980; i++) {
            if ((i & 3) == 0) {
                seed.append("\033[38;2;88;166;255;1m[BUILD-")
                        .append(i)
                        .append("]\033[0m ")
                        .append("segment_alpha_beta_gamma_delta_epsilon_zeta_eta_theta_1234567890\r\n");
            } else if ((i & 3) == 1) {
                seed.append("\033[32mPASS\033[0m utf8_🚀_中_line_")
                        .append(i)
                        .append("_payload_with_wrap_across_80_and_61_columns_boundary_check\r\n");
            } else {
                seed.append("plain_short_log_entry_#").append(i).append("\r\n");
            }
        }
        seed.append("host@chaos-terminal:~/workspace$ git status --short");
        String payload = seed.toString();

        // Warm JIT on 20k runs so measurement reflects warm execution (< 8ms gate)
        for (int w = 0; w < 5; w++) {
            AnsiTerminalBuffer warm = new AnsiTerminalBuffer(80, 24, 20_000);
            warm.appendAnsi(payload);
            AnsiTerminalBuffer.ColdReflowJob warmJob = warm.resizeImmediateHotTail(61, 38);
            Assertions.assertThat(warmJob != null).isTrue();
            List<AnsiTerminalBuffer.StyledLine> warmCold =
                    AnsiTerminalBuffer.computeColdHistoryReflowLockFree(warmJob);
            Assertions.assertThat(warm.commitColdHistoryReflow(
                    warmJob.generation(), warmJob.coldPrefix().size(), warmCold)).isTrue();
        }

        AnsiTerminalBuffer twoPhase = new AnsiTerminalBuffer(80, 24, 20_000);
        AnsiTerminalBuffer singlePass = new AnsiTerminalBuffer(80, 24, 20_000);
        twoPhase.appendAnsi(payload);
        singlePass.appendAnsi(payload);

        long preMaxLineId = twoPhase.snapshotLines(true).stream()
                .mapToLong(AnsiTerminalBuffer.StyledLine::lineNumber)
                .max()
                .orElse(0L);

        long t0 = System.nanoTime();
        AnsiTerminalBuffer.ColdReflowJob job = twoPhase.resizeImmediateHotTail(61, 38);
        long hotElapsedNanos = System.nanoTime() - t0;
        double hotElapsedMs = hotElapsedNanos / 1_000_000.0;

        Assertions.assertThat(job != null).as("%s", "20k-line 80->61 resize must schedule a ColdReflowJob").isTrue();
        Assertions.assertThat(hotElapsedMs < 8.0).as("%s", "Warm 20,000-line resizeImmediateHotTail(61, 38) must complete in < 8ms, took "
                        + String.format("%.3fms", hotElapsedMs)).isTrue();
        Assertions.assertThat(twoPhase.cols()).isEqualTo(61);
        Assertions.assertThat(twoPhase.rows()).isEqualTo(38);

        // Lock-free background cold-history computation + generation-fenced commit
        List<AnsiTerminalBuffer.StyledLine> reflowedCold =
                AnsiTerminalBuffer.computeColdHistoryReflowLockFree(job);
        Assertions.assertThat(twoPhase.commitColdHistoryReflow(job.generation() + 99L, job.coldPrefix().size(), reflowedCold)).as("%s", "Stale generation must be rejected cleanly").isFalse();
        Assertions.assertThat(twoPhase.commitColdHistoryReflow(job.generation(), job.coldPrefix().size(), reflowedCold)).as("%s", "Matching generation must commit cleanly").isTrue();
        Assertions.assertThat(twoPhase.commitColdHistoryReflow(job.generation(), job.coldPrefix().size(), reflowedCold)).as("%s", "Duplicate commit on same generation must be idempotently rejected").isFalse();

        // Oracle parity against single-pass resize(61, 38)
        singlePass.resize(61, 38);
        Assertions.assertThat(twoPhase.cursorRow()).isEqualTo(singlePass.cursorRow());
        Assertions.assertThat(twoPhase.cursorCol()).isEqualTo(singlePass.cursorCol());
        Assertions.assertThat(twoPhase.pendingWrap()).isEqualTo(singlePass.pendingWrap());

        List<AnsiTerminalBuffer.StyledLine> snapTwoPhase = twoPhase.snapshotLines(true);
        List<AnsiTerminalBuffer.StyledLine> snapSinglePass = singlePass.snapshotLines(true);
        Assertions.assertThat(snapTwoPhase.size()).as("%s", "Reflowed line count must match 1:1").isEqualTo(snapSinglePass.size());
        for (int i = 0; i < snapSinglePass.size(); i++) {
            Assertions.assertThat(snapTwoPhase.get(i)).as("%s", "Mismatch at line index " + i).isEqualTo(snapSinglePass.get(i));
        }

        // Verify reflow NEVER inflates StyledLine.lineNumber()
        long postMaxLineId = snapTwoPhase.stream()
                .mapToLong(AnsiTerminalBuffer.StyledLine::lineNumber)
                .max()
                .orElse(0L);
        Assertions.assertThat(postMaxLineId).as("%s", "Geometry reflow must preserve source paragraph lineNumber() without inflating nextLineId").isEqualTo(preMaxLineId);
    }

    @Test
    public void tcV3Pdca3Ux03_committedPrimaryLinesCounterZeroPhantomAcrossAltScreenAndReflow() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 24, 20_000);
        Assertions.assertThat(buf.isInAltScreen()).isFalse();
        Assertions.assertThat(buf.committedPrimaryLinesCounter()).isEqualTo(0L);

        // Feed 100 real primary lines (each \r\n triggers 1 primary lineFeed)
        StringBuilder primary = new StringBuilder();
        for (int i = 0; i < 100; i++) {
            primary.append("primary_log_line_").append(i)
                    .append("_padding_to_wrap_when_resized_to_61_columns_abcdefghij\r\n");
        }
        primary.append("prompt$ ");
        buf.appendAnsi(primary.toString());
        long baselineCommitted = buf.committedPrimaryLinesCounter();
        Assertions.assertThat(baselineCommitted).isEqualTo(100L);

        // Enter ?1049h alt-screen and simulate 15 full-screen htop ticks (cursor jumps, newlines, ESC D)
        buf.appendAnsi("\033[?1049h");
        Assertions.assertThat(buf.isInAltScreen()).isTrue();
        Assertions.assertThat(buf.committedPrimaryLinesCounter()).isEqualTo(baselineCommitted);

        for (int tick = 0; tick < 15; tick++) {
            buf.appendAnsi("\033[H\033[2JCPU[|||||||||| 84.2%] Tasks: 214\r\nMEM[||||||     41.0%]\r\n");
            for (int r = 0; r < 22; r++) {
                buf.appendAnsi("PID " + (1000 + r) + " tick=" + tick + "\r\n");
            }
            buf.appendAnsi("\033D");
        }
        Assertions.assertThat(buf.isInAltScreen()).isTrue();
        Assertions.assertThat(buf.committedPrimaryLinesCounter()).as("%s", "?1049h htop redraw ticks must emit 0 committed primary lines").isEqualTo(baselineCommitted);

        // Exit ?1049l back to primary screen -> 0 phantom lines
        buf.appendAnsi("\033[?1049l");
        Assertions.assertThat(buf.isInAltScreen()).isFalse();
        Assertions.assertThat(buf.committedPrimaryLinesCounter()).as("%s", "?1049l exit must emit 0 phantom committed primary lines").isEqualTo(baselineCommitted);

        // Geometry reflow resize(61, 38) -> 0 phantom lines
        buf.resize(61, 38);
        Assertions.assertThat(buf.committedPrimaryLinesCounter()).as("%s", "resize(61, 38) reflow must emit 0 phantom committed primary lines").isEqualTo(baselineCommitted);

        // Real primary output increments exact count
        buf.appendAnsi("echo ok\r\nok\r\nprompt$ ");
        Assertions.assertThat(buf.committedPrimaryLinesCounter()).isEqualTo(baselineCommitted + 2L);

        // Reset to 0L on resetForReplay, clear, and RIS (ESC c)
        buf.appendAnsi("\033c");
        Assertions.assertThat(buf.committedPrimaryLinesCounter()).as("%s", "RIS (ESC c) must reset counter to 0").isEqualTo(0L);
        buf.appendAnsi("after_ris\r\n");
        Assertions.assertThat(buf.committedPrimaryLinesCounter()).isEqualTo(1L);
        buf.clear();
        Assertions.assertThat(buf.committedPrimaryLinesCounter()).as("%s", "clear() must reset counter to 0").isEqualTo(0L);
        buf.appendAnsi("after_clear\r\n");
        Assertions.assertThat(buf.committedPrimaryLinesCounter()).isEqualTo(1L);
        buf.resetForReplay(80, 24);
        Assertions.assertThat(buf.committedPrimaryLinesCounter()).as("%s", "resetForReplay() must reset counter to 0").isEqualTo(0L);
    }
}

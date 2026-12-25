package io.shafthq.chaosterm.core;
import static org.testng.Assert.*;
import org.testng.annotations.Test;
public class AuthoritativeSnapshotRegressionTest {
@Test public void snapshotAndForceRedraw() {
AnsiTerminalBuffer s=new AnsiTerminalBuffer(80,30,500),bad=new AnsiTerminalBuffer(80,30,500),ok=new AnsiTerminalBuffer(80,30,500);
for(int i=1;i<=45;i++)s.appendAnsi("t"+i+"\r\n");
for(int i=0;i<8;i++)s.appendAnsi("F"+i+(i<7?"\r\n":""));
String tk="\033[7A\r\033[0JF0\r\nF1\r\nF2\r\nF3\r\nF4\r\nF5\r\nF6\r\nF7";
bad.resetForReplay(80,30);bad.appendAnsi(tk);assertEquals(bad.cursorRow(),7);
byte[] sn=s.exportAuthoritativeAnsiSnapshot(65536);assertTrue(sn.length>0&&sn.length<=65536);
ok.resetForReplay(80,30);ok.feedBytes(sn);assertEquals(ok.cursorRow(),s.cursorRow());assertEquals(ok.cursorCol(),s.cursorCol());
ok.appendAnsi(tk);assertEquals(ok.cursorRow(),s.cursorRow());
String j=String.join("\n",ok.snapshotLines(true).stream().map(AnsiTerminalBuffer.StyledLine::plainText).toList());
assertTrue(j.contains("t45")&&j.contains("F7"));
AnsiTerminalBuffer a=new AnsiTerminalBuffer(80,24,200),ac=new AnsiTerminalBuffer(80,24,200);
a.appendAnsi("P\r\n\033[?1049h\033[?1h\033[?2004h\033[?1002h\033[?1006h\033[?1004h\033[?25l\033[5;18r\033[?6h\033[4;10HA");
ac.resetForReplay(80,24);ac.feedBytes(a.exportAuthoritativeAnsiSnapshot(32768));
assertTrue(ac.isInAltScreen()&&ac.applicationCursorKeys()&&ac.bracketedPasteMode()&&ac.sgrMouseEncoding()&&ac.focusReportingEnabled()&&!ac.cursorVisible()&&ac.mouseTrackingMode()==1002);
assertEquals(ac.cursorRow(),a.cursorRow());assertTrue(ac.snapshotPlainText().contains("A")&&!ac.snapshotPlainText().contains("P"));
AnsiTerminalBuffer tc=new AnsiTerminalBuffer(120,40,2000);
for(int r=0;r<120;r++){StringBuilder b=new StringBuilder();for(int c=0;c<60;c++)b.append("\033[38;2;").append(r*7%255).append(';').append(c*11%255).append(";200mX");tc.appendAnsi(b+"\033[0m\r\n");}
assertTrue(tc.exportAuthoritativeAnsiSnapshot(65536).length<=65536&&tc.exportAuthoritativeAnsiSnapshot(1024).length<=1024);
assertEquals(WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(WsEnvelope.sessionResize("r","s",80,24,true))).forceRedraw(),Boolean.TRUE);
assertNull(WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(WsEnvelope.sessionResize("r","s",96,36))).forceRedraw());
}
@Test public void histAnsiClearsGhostedWrappedRowsAndTinyBudgetsNeverSliceMidCsi() {
AnsiTerminalBuffer src=new AnsiTerminalBuffer(20,6,200);
for(int i=1;i<=10;i++) src.appendAnsi("WRAPPED_HIST_LINE_"+i+"_TAIL_GHOST_CHECK_XYZ\r\n");
src.appendAnsi("\033[2J\033[5;1HACTIVE_ROW5");
byte[] snap=src.exportAuthoritativeAnsiSnapshot(8192);
assertTrue(snap.length>0 && snap.length<=8192);
AnsiTerminalBuffer dst=new AnsiTerminalBuffer(20,6,200);
dst.resetForReplay(20,6);
dst.feedBytes(snap);
var lines=dst.snapshotLines(true);
int activeBase=Math.max(0,lines.size()-5);
assertTrue(lines.get(activeBase).plainText().trim().isEmpty(),"Row 0 must not contain ghosted wrapped history: "+lines.get(activeBase).plainText());
assertEquals(lines.get(lines.size()-1).plainText().trim(),"ACTIVE_ROW5");
assertEquals(dst.cursorRow(),src.cursorRow());
assertEquals(dst.cursorCol(),src.cursorCol());
assertEquals(src.exportAuthoritativeAnsiSnapshot(5).length,0,"Budget smaller than trailer must return empty rather than slicing mid-CSI");
for(int b : new int[]{1,8,16,32,64,96}) {
byte[] tiny=src.exportAuthoritativeAnsiSnapshot(b);
assertTrue(tiny.length<=b);
String s=new String(tiny,java.nio.charset.StandardCharsets.UTF_8);
assertFalse(s.endsWith("\033") || s.endsWith("\033["),"Tiny budget "+b+" sliced mid-CSI: "+s);
}
}
    @Test
    public void longHistoryLinesDoNotWrapDuringAuthoritativeSnapshot() {
        AnsiTerminalBuffer src = new AnsiTerminalBuffer(80, 24, 200);
        String wideLine = "H".repeat(72) + "\r\n";
        for (int i = 0; i < 30; i++) {
            src.appendAnsi(wideLine);
        }
        src.resize(50, 24);
        src.appendAnsi("\033[2J\033[1;1HPROMPT> ");
        byte[] snap = src.exportAuthoritativeAnsiSnapshot(65536);
        assertTrue(snap.length > 0);
        AnsiTerminalBuffer dst = new AnsiTerminalBuffer(50, 24, 200);
        dst.resetForReplay(50, 24);
        dst.feedBytes(snap);
        assertEquals(dst.cursorRow(), src.cursorRow());
        assertEquals(dst.cursorCol(), src.cursorCol());
    }

    @Test
    public void histAnsiPreservesSgrFormattingAcrossScrollbackReplay() {
        AnsiTerminalBuffer src = new AnsiTerminalBuffer(80, 6, 200);
        // Push styled lines above the active 6-row viewport into historyLines
        src.appendAnsi("\033[1;38;2;88;166;255;48;2;22;27;34mWS-7\033[0m \033[2mdim\033[0m \033[3mital\033[0m \033[4mdocs.automatest.org/pull/199\033[0m \033[9mstrike\033[0m\r\n");
        src.appendAnsi("\033[38;5;196mCOLOR256\033[0m \033[1;32mPR #199\033[0m \033[48;2;30;35;45mbuild.py\033[0m\r\n");
        src.appendAnsi("UNSTYLED_NEXT_LINE\r\n");
        for (int i = 0; i < 8; i++) {
            src.appendAnsi("FILL_" + i + "\r\n");
        }
        byte[] snap = src.exportAuthoritativeAnsiSnapshot(16384);
        assertTrue(snap.length > 0 && snap.length <= 16384);

        AnsiTerminalBuffer dst = new AnsiTerminalBuffer(80, 6, 200);
        dst.resetForReplay(80, 6);
        dst.feedBytes(snap);

        var lines = dst.snapshotLines(true);
        AnsiTerminalBuffer.StyledLine ws7Line = null;
        AnsiTerminalBuffer.StyledLine prLine = null;
        AnsiTerminalBuffer.StyledLine unstyledLine = null;
        for (AnsiTerminalBuffer.StyledLine ln : lines) {
            String pt = ln.plainText();
            assertFalse(pt.contains("\033["), "Plain text must not leak raw ANSI escape sequences: " + pt);
            if (pt.contains("WS-7")) ws7Line = ln;
            if (pt.contains("PR #199")) prLine = ln;
            if (pt.contains("UNSTYLED_NEXT_LINE")) unstyledLine = ln;
        }
        assertNotNull(ws7Line, "Replayed scrollback must contain WS-7 line");
        assertNotNull(prLine, "Replayed scrollback must contain PR #199 line");
        assertNotNull(unstyledLine, "Replayed scrollback must contain UNSTYLED_NEXT_LINE");

        var ws7Span = ws7Line.spans().stream().filter(s -> s.text().contains("WS-7")).findFirst().orElseThrow();
        assertTrue(ws7Span.bold(), "WS-7 must remain bold in scrollback");
        assertEquals(ws7Span.fgArgb(), 0xFF58A6FF, "WS-7 TrueColor fg must match");
        assertEquals(ws7Span.bgArgb(), 0xFF161B22, "WS-7 TrueColor bg must match");

        var dimSpan = ws7Line.spans().stream().filter(s -> s.text().contains("dim")).findFirst().orElseThrow();
        assertTrue(dimSpan.dim(), "dim span must remain dim in scrollback");

        var italSpan = ws7Line.spans().stream().filter(s -> s.text().contains("ital")).findFirst().orElseThrow();
        assertTrue(italSpan.italic(), "italic span must remain italic in scrollback");

        var urlSpan = ws7Line.spans().stream().filter(s -> s.text().contains("docs.automatest.org/pull/199")).findFirst().orElseThrow();
        assertTrue(urlSpan.underline(), "URL span must remain underlined in scrollback");

        var strikeSpan = ws7Line.spans().stream().filter(s -> s.text().contains("strike")).findFirst().orElseThrow();
        assertTrue(strikeSpan.strikethrough(), "strikethrough span must remain struck through in scrollback");

        var prSpan = prLine.spans().stream().filter(s -> s.text().contains("PR #199")).findFirst().orElseThrow();
        assertTrue(prSpan.bold(), "PR #199 must remain bold in scrollback");
        assertNotEquals(prSpan.fgArgb(), AnsiTerminalBuffer.DEFAULT_FG_ARGB, "PR #199 green fg must survive");

        var codeSpan = prLine.spans().stream().filter(s -> s.text().contains("build.py")).findFirst().orElseThrow();
        assertEquals(codeSpan.bgArgb(), 0xFF1E232D, "inline code bg highlight must survive in scrollback");

        // Verify end-of-line SGR reset prevents bleed into subsequent unstyled history rows
        var unstyledSpan = unstyledLine.spans().stream().filter(s -> s.text().contains("UNSTYLED_NEXT_LINE")).findFirst().orElseThrow();
        assertEquals(unstyledSpan.fgArgb(), AnsiTerminalBuffer.DEFAULT_FG_ARGB, "fg must reset at end of styled history line");
        assertEquals(unstyledSpan.bgArgb(), AnsiTerminalBuffer.DEFAULT_BG_ARGB, "bg must reset at end of styled history line");
        assertEquals(unstyledSpan.flagsMask(), 0, "style flags must reset at end of styled history line");

        // Verify tiny budget safety with styled history (never exceeds budget, never slices mid-CSI)
        java.util.regex.Pattern trailingPartialCsi = java.util.regex.Pattern.compile("\\033(\\[[0-9;:?>]*)?$");
        int styledLineBytes = ("\033[1;38;2;88;166;255;48;2;22;27;34mWS-7\033[0m").length();
        for (int b : new int[]{64, 128, 160, 256, Math.max(64, styledLineBytes + 32)}) {
            byte[] tiny = src.exportAuthoritativeAnsiSnapshot(b);
            assertTrue(tiny.length <= b, "Snapshot exceeded budget " + b);
            String raw = new String(tiny, java.nio.charset.StandardCharsets.UTF_8);
            assertFalse(trailingPartialCsi.matcher(raw).find(), "Budget " + b + " sliced mid-CSI: " + raw);
        }
    }

    @Test
    public void transparentFgAndBgNormalizeWithoutNoOpResetOrBlackEmit() throws Exception {
        AnsiTerminalBuffer src = new AnsiTerminalBuffer(80, 4, 50);
        // Inject a history line carrying alpha==0 fgArgb and bgArgb
        java.lang.reflect.Method pushHist = AnsiTerminalBuffer.class.getDeclaredMethod("pushHistoryLine", AnsiTerminalBuffer.StyledLine.class);
        pushHist.setAccessible(true);
        AnsiTerminalBuffer.StyledLine transHist = new AnsiTerminalBuffer.StyledLine(
                1L,
                java.util.List.of(
                        new AnsiTerminalBuffer.StyledSpan("TRANS_FG_BG", 0x00000000, 0x00000000, true, false, false, false, false),
                        new AnsiTerminalBuffer.StyledSpan("AFTER_DEFAULT", AnsiTerminalBuffer.DEFAULT_FG_ARGB, AnsiTerminalBuffer.DEFAULT_BG_ARGB, true, false, false, false, false)),
                false,
                null);
        pushHist.invoke(src, transHist);

        // Inject an active screen row transitioning from bg=0x00000000 (alpha==0) to DEFAULT_BG_ARGB with bold+fg preserved
        java.lang.reflect.Field screenField = AnsiTerminalBuffer.class.getDeclaredField("screen");
        screenField.setAccessible(true);
        @SuppressWarnings("unchecked")
        java.util.ArrayList<Object> screenRows = (java.util.ArrayList<Object>) screenField.get(src);
        Object row0 = screenRows.get(0);
        Class<?> mlCls = row0.getClass();
        java.lang.reflect.Field touchedF = mlCls.getDeclaredField("touched");
        touchedF.setAccessible(true);
        touchedF.setBoolean(row0, true);
        java.lang.reflect.Field lengthF = mlCls.getDeclaredField("length");
        lengthF.setAccessible(true);
        lengthF.setInt(row0, 2);
        java.lang.reflect.Field cpsF = mlCls.getDeclaredField("codePoints");
        cpsF.setAccessible(true);
        int[] cps = (int[]) cpsF.get(row0);
        java.lang.reflect.Field fgsF = mlCls.getDeclaredField("fgArgb");
        fgsF.setAccessible(true);
        int[] fgs = (int[]) fgsF.get(row0);
        java.lang.reflect.Field bgsF = mlCls.getDeclaredField("bgArgb");
        bgsF.setAccessible(true);
        int[] bgs = (int[]) bgsF.get(row0);
        java.lang.reflect.Field flsF = mlCls.getDeclaredField("flags");
        flsF.setAccessible(true);
        int[] fls = (int[]) flsF.get(row0);
        cps[0] = 'A';
        fgs[0] = 0xFF58A6FF;
        bgs[0] = 0x00000000;
        fls[0] = 1; // FLAG_BOLD
        cps[1] = 'B';
        fgs[1] = 0xFF58A6FF;
        bgs[1] = AnsiTerminalBuffer.DEFAULT_BG_ARGB;
        fls[1] = 1; // FLAG_BOLD

        byte[] snap = src.exportAuthoritativeAnsiSnapshot(8192);
        String raw = new String(snap, java.nio.charset.StandardCharsets.UTF_8);
        assertFalse(raw.contains("48;2;0;0;0"), "Transparent bg must normalize to DEFAULT_BG_ARGB, never 48;2;0;0;0");
        assertFalse(raw.contains("38;2;0;0;0"), "Transparent fg must normalize to DEFAULT_FG_ARGB, never 38;2;0;0;0");

        AnsiTerminalBuffer dst = new AnsiTerminalBuffer(80, 4, 50);
        dst.resetForReplay(80, 4);
        dst.feedBytes(snap);
        var lines = dst.snapshotLines(true);
        var histLine = lines.stream().filter(l -> l.plainText().contains("TRANS_FG_BG")).findFirst().orElseThrow();
        var transSpan = histLine.spans().stream().filter(s -> s.text().contains("TRANS_FG_BG")).findFirst().orElseThrow();
        assertEquals(transSpan.fgArgb(), AnsiTerminalBuffer.DEFAULT_FG_ARGB);
        assertEquals(transSpan.bgArgb(), AnsiTerminalBuffer.DEFAULT_BG_ARGB);
        assertTrue(transSpan.bold());

        var activeLine = lines.stream().filter(l -> l.plainText().contains("AB")).findFirst().orElseThrow();
        var bSpan = activeLine.spans().stream().filter(s -> s.text().contains("B")).findFirst().orElseThrow();
        assertTrue(bSpan.bold(), "screenAnsi bg=0 -> DEFAULT_BG_ARGB transition must not emit spurious \\033[0m wiping bold");
        assertEquals(bSpan.fgArgb(), 0xFF58A6FF, "screenAnsi bg=0 -> DEFAULT_BG_ARGB transition must preserve active fg");
    }
}

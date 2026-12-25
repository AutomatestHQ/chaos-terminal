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
}

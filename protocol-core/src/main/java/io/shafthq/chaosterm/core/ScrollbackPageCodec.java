package io.shafthq.chaosterm.core;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.Deflater;
import java.util.zip.Inflater;

/**
 * Deflate codec for background-tab scrollback pages. Inflate restores styled lines
 * so snapshot/reflow stay bit-identical after a background compress cycle.
 */
public final class ScrollbackPageCodec {

    private ScrollbackPageCodec() {}

    public static byte[] deflate(List<AnsiTerminalBuffer.StyledLine> lines) {
        if (lines == null || lines.isEmpty()) {
            return new byte[0];
        }
        try {
            ByteArrayOutputStream raw = new ByteArrayOutputStream(Math.max(256, lines.size() * 32));
            DataOutputStream out = new DataOutputStream(raw);
            out.writeInt(lines.size());
            for (int i = 0; i < lines.size(); i++) {
                writeLine(out, lines.get(i));
            }
            out.flush();
            byte[] plain = raw.toByteArray();
            Deflater deflater = new Deflater(Deflater.BEST_SPEED);
            try {
                deflater.setInput(plain);
                deflater.finish();
                ByteArrayOutputStream compressed = new ByteArrayOutputStream(plain.length);
                byte[] buf = new byte[4096];
                while (!deflater.finished()) {
                    int n = deflater.deflate(buf);
                    if (n > 0) {
                        compressed.write(buf, 0, n);
                    }
                }
                return compressed.toByteArray();
            } finally {
                deflater.end();
            }
        } catch (IOException e) {
            throw new IllegalStateException("scrollback deflate failed", e);
        }
    }

    public static List<AnsiTerminalBuffer.StyledLine> inflate(byte[] compressed) {
        if (compressed == null || compressed.length == 0) {
            return new ArrayList<>();
        }
        Inflater inflater = new Inflater();
        try {
            inflater.setInput(compressed);
            ByteArrayOutputStream raw = new ByteArrayOutputStream(compressed.length * 2);
            byte[] buf = new byte[4096];
            while (!inflater.finished()) {
                int n = inflater.inflate(buf);
                if (n == 0 && inflater.needsInput()) {
                    break;
                }
                if (n > 0) {
                    raw.write(buf, 0, n);
                }
            }
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(raw.toByteArray()));
            int count = in.readInt();
            if (count < 0 || count > 1_000_000) {
                throw new IllegalStateException("scrollback inflate count out of range");
            }
            List<AnsiTerminalBuffer.StyledLine> lines = new ArrayList<>(count);
            for (int i = 0; i < count; i++) {
                lines.add(readLine(in));
            }
            return lines;
        } catch (Exception e) {
            throw new IllegalStateException("scrollback inflate failed", e);
        } finally {
            inflater.end();
        }
    }

    private static void writeLine(DataOutputStream out, AnsiTerminalBuffer.StyledLine line)
            throws IOException {
        if (line == null) {
            out.writeLong(0L);
            out.writeBoolean(false);
            out.writeBoolean(false);
            writeUtf(out, "");
            out.writeInt(-1);
            out.writeInt(0);
            return;
        }
        out.writeLong(line.lineId());
        out.writeBoolean(line.isCommandBubble());
        out.writeBoolean(line.softWrapped());
        writeUtf(out, line.timestamp());
        out.writeInt(line.cursorCol());
        List<AnsiTerminalBuffer.StyledSpan> spans = line.spans();
        out.writeInt(spans.size());
        for (int i = 0; i < spans.size(); i++) {
            AnsiTerminalBuffer.StyledSpan span = spans.get(i);
            writeUtf(out, span.text());
            out.writeInt(span.fgArgb());
            out.writeInt(span.bgArgb());
            out.writeBoolean(span.bold());
            out.writeBoolean(span.italic());
            out.writeBoolean(span.underline());
            out.writeBoolean(span.strikethrough());
            out.writeBoolean(span.dim());
        }
    }

    private static AnsiTerminalBuffer.StyledLine readLine(DataInputStream in) throws IOException {
        long lineId = in.readLong();
        boolean bubble = in.readBoolean();
        boolean soft = in.readBoolean();
        String timestamp = readUtf(in);
        int cursorCol = in.readInt();
        int spanCount = in.readInt();
        if (spanCount < 0 || spanCount > 4096) {
            throw new IOException("span count out of range");
        }
        List<AnsiTerminalBuffer.StyledSpan> spans = new ArrayList<>(spanCount);
        for (int i = 0; i < spanCount; i++) {
            spans.add(
                    new AnsiTerminalBuffer.StyledSpan(
                            readUtf(in),
                            in.readInt(),
                            in.readInt(),
                            in.readBoolean(),
                            in.readBoolean(),
                            in.readBoolean(),
                            in.readBoolean(),
                            in.readBoolean()));
        }
        return new AnsiTerminalBuffer.StyledLine(lineId, spans, bubble, timestamp, soft, cursorCol);
    }

    private static void writeUtf(DataOutputStream out, String value) throws IOException {
        byte[] bytes = (value == null ? "" : value).getBytes(StandardCharsets.UTF_8);
        out.writeInt(bytes.length);
        out.write(bytes);
    }

    private static String readUtf(DataInputStream in) throws IOException {
        int len = in.readInt();
        if (len < 0 || len > 1_048_576) {
            throw new IOException("utf length out of range");
        }
        byte[] bytes = new byte[len];
        in.readFully(bytes);
        return new String(bytes, StandardCharsets.UTF_8);
    }
}

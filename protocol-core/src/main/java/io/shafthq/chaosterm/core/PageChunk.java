package io.shafthq.chaosterm.core;

import java.util.ArrayDeque;

/**
 * Pooled 256-line scrollback page. Oversized attribute pages are dropped instead of
 * returning to the pool (Ghostty Jan 2026 leak fix). Dual caps are enforced by the
 * owning ring: display rows and {@link #MOBILE_MAX_SCROLLBACK_BYTES} /
 * {@link #SERVER_MAX_SCROLLBACK_BYTES}, first limit wins.
 */
public final class PageChunk {

    public static final int LINES_PER_PAGE = 256;
    public static final int MOBILE_MAX_SCROLLBACK_BYTES = 16 * 1024 * 1024;
    public static final int SERVER_MAX_SCROLLBACK_BYTES = 50 * 1024 * 1024;
    public static final int OVERSIZED_PAGE_BYTES = 512 * 1024;
    private static final int MAX_POOLED_PAGES = 64;

    private static final ArrayDeque<PageChunk> POOL = new ArrayDeque<>(MAX_POOLED_PAGES);

    private AnsiTerminalBuffer.StyledLine[] lines =
            new AnsiTerminalBuffer.StyledLine[LINES_PER_PAGE];
    private int used;
    private int estimatedBytes;
    private boolean oversized;

    private PageChunk() {}

    public static synchronized PageChunk acquire() {
        PageChunk chunk = POOL.pollFirst();
        if (chunk == null) {
            chunk = new PageChunk();
        }
        chunk.reset();
        return chunk;
    }

    public static synchronized void release(PageChunk chunk) {
        if (chunk == null) {
            return;
        }
        // Detach the line array so zero-copy snapshots keep the frozen page after recycle.
        chunk.detachLines();
        if (chunk.oversized || chunk.estimatedBytes > OVERSIZED_PAGE_BYTES) {
            chunk.resetCounters();
            return;
        }
        if (POOL.size() >= MAX_POOLED_PAGES) {
            chunk.resetCounters();
            return;
        }
        chunk.resetCounters();
        POOL.addLast(chunk);
    }

    public static synchronized int pooledCount() {
        return POOL.size();
    }

    public AnsiTerminalBuffer.StyledLine[] pageLines() {
        return lines;
    }

    public int used() {
        return used;
    }

    public int estimatedBytes() {
        return estimatedBytes;
    }

    public boolean oversized() {
        return oversized;
    }

    public boolean add(AnsiTerminalBuffer.StyledLine line) {
        if (used >= LINES_PER_PAGE) {
            return false;
        }
        lines[used++] = line;
        estimatedBytes += estimateLineBytes(line);
        if (estimatedBytes > OVERSIZED_PAGE_BYTES) {
            oversized = true;
        }
        return true;
    }

    public AnsiTerminalBuffer.StyledLine pollFirst(int headOffset) {
        if (headOffset < 0 || headOffset >= used) {
            return null;
        }
        AnsiTerminalBuffer.StyledLine removed = lines[headOffset];
        lines[headOffset] = null;
        estimatedBytes = Math.max(0, estimatedBytes - estimateLineBytes(removed));
        return removed;
    }

    public void reset() {
        detachLines();
        resetCounters();
    }

    private void detachLines() {
        lines = new AnsiTerminalBuffer.StyledLine[LINES_PER_PAGE];
    }

    private void resetCounters() {
        used = 0;
        estimatedBytes = 0;
        oversized = false;
    }

    public static int estimateLineBytes(AnsiTerminalBuffer.StyledLine line) {
        if (line == null) {
            return 0;
        }
        String text = line.plainText();
        int chars = text == null ? 0 : text.length();
        return 64 + (chars * 2);
    }
}

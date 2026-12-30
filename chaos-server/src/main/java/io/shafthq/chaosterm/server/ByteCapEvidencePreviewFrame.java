package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Objects;

/**
 * Clean-room Wave VSK mTLS 1.3 mobile HUD telemetry frame for byte-capped
 * SHAFT failure GIF/MP4 and ChaosCut Short proxy receipts.
 *
 * <p>Invariants: <= 48 KiB UTF-8 frame, zero U+2014 em-dashes, zero legacy
 * sapphire (#005596), linear O(n) ANSI/OSC-52 stripping, zero SIGWINCH.
 */
public final class ByteCapEvidencePreviewFrame {

    public static final String SCHEMA = "byte-cap-preview/v1";
    public static final int MAX_FRAME_UTF8_BYTES = 49_152;
    public static final String STATUS_ALERT_HEX = "#C4162A";
    public static final String STATUS_NAVY_HEX = "#00335C";
    public static final String STATUS_DARK_BG_HEX = "#0F172A";
    public static final String BANNED_LEGACY_SAPPHIRE = "#005596";

    public record Receipt(
            String artifactId,
            long originalBytes,
            long shrunkBytes,
            long capBytes,
            double vmaf,
            double ocrRecall,
            double lufsDriftDb,
            boolean failureWindowPreserved,
            String statusHex
    ) {
    }

    private ByteCapEvidencePreviewFrame() {
    }

    /**
     * Linear O(n) stripper for ANSI CSI/OSC sequences (including OSC-52 clipboard writes),
     * 8-bit C1 controls (including C1 CSI 0x9B and C1 OSC 0x9D), unknown 2-byte ESC sequences,
     * DEL, non-printable C0 control characters, and U+2014 em-dashes.
     */
    public static String stripAnsiAndOsc52(String input) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        StringBuilder out = new StringBuilder(input.length());
        int i = 0;
        int n = input.length();
        while (i < n) {
            char c = input.charAt(i);
            if (c == '\u001B') {
                if (i + 1 >= n) {
                    i++;
                    continue;
                }
                char next = input.charAt(i + 1);
                if (next == ']') {
                    // OSC sequence (e.g., OSC-52) terminated by BEL, 8-bit ST (0x9C), or ESC \
                    i += 2;
                    while (i < n) {
                        char oc = input.charAt(i++);
                        if (oc == '\u0007' || oc == '\u009C') {
                            break;
                        }
                        if (oc == '\u001B' && i < n && input.charAt(i) == '\\') {
                            i++;
                            break;
                        }
                    }
                    continue;
                }
                if (next == '[') {
                    // CSI sequence ending in 0x40..0x7E
                    i += 2;
                    while (i < n) {
                        char cc = input.charAt(i++);
                        if (cc >= 0x40 && cc <= 0x7E) {
                            break;
                        }
                    }
                    continue;
                }
                i += 2;
                continue;
            }
            if (c == '\u009B') {
                i++;
                while (i < n) {
                    char cc = input.charAt(i++);
                    if (cc >= 0x40 && cc <= 0x7E) {
                        break;
                    }
                }
                continue;
            }
            if (c == '\u009D') {
                i++;
                while (i < n) {
                    char oc = input.charAt(i++);
                    if (oc == '\u0007' || oc == '\u009C') {
                        break;
                    }
                    if (oc == '\u001B' && i < n && input.charAt(i) == '\\') {
                        i++;
                        break;
                    }
                }
                continue;
            }
            if (c >= 0x20 && c != 0x7F && (c < 0x80 || c > 0x9F) && c != '\u2014') {
                out.append(c);
            }
            i++;
        }
        return out.toString();
    }

    /**
     * Validates and serializes a {@code byte-cap-preview/v1} HUD frame.
     */
    public static String encodeFrame(Receipt receipt) {
        Objects.requireNonNull(receipt, "receipt");
        if (receipt.originalBytes() < 0L || receipt.shrunkBytes() < 0L || receipt.capBytes() <= 0L) {
            throw new IllegalArgumentException("Byte counts must be valid and capBytes > 0");
        }
        if (!Double.isFinite(receipt.vmaf())
                || !Double.isFinite(receipt.ocrRecall())
                || !Double.isFinite(receipt.lufsDriftDb())) {
            throw new IllegalArgumentException("Numeric receipt metrics must be finite");
        }
        if (BANNED_LEGACY_SAPPHIRE.equalsIgnoreCase(receipt.statusHex())) {
            throw new IllegalArgumentException("Legacy sapphire #005596 is banned");
        }
        String safeHex = normalizeStatusHex(receipt.statusHex());
        String safeId = escapeJson(stripAnsiAndOsc52(receipt.artifactId()));
        String json = String.format(
                Locale.ROOT,
                "{\"schema\":\"%s\",\"artifact_id\":\"%s\",\"original_bytes\":%d,\"shrunk_bytes\":%d,\"cap_bytes\":%d,\"vmaf\":%.2f,\"ocr_recall\":%.4f,\"lufs_drift_db\":%.2f,\"failure_window_preserved\":%s,\"status_hex\":\"%s\",\"sigwinch\":false}",
                SCHEMA,
                safeId,
                receipt.originalBytes(),
                receipt.shrunkBytes(),
                receipt.capBytes(),
                receipt.vmaf(),
                receipt.ocrRecall(),
                receipt.lufsDriftDb(),
                receipt.failureWindowPreserved(),
                safeHex
        );
        byte[] utf8 = json.getBytes(StandardCharsets.UTF_8);
        if (utf8.length > MAX_FRAME_UTF8_BYTES) {
            throw new IllegalStateException("Frame exceeds 48 KiB UTF-8 budget: " + utf8.length);
        }
        return json;
    }

    private static String normalizeStatusHex(String hex) {
        if (hex == null || hex.isBlank()) {
            return STATUS_NAVY_HEX;
        }
        String upper = hex.toUpperCase(Locale.ROOT);
        if (STATUS_ALERT_HEX.equals(upper) || STATUS_NAVY_HEX.equals(upper) || STATUS_DARK_BG_HEX.equals(upper)) {
            return upper;
        }
        throw new IllegalArgumentException("Unsupported Caliber status hex: " + hex);
    }

    private static String escapeJson(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' || c == '\\') {
                sb.append('\\').append(c);
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }
}

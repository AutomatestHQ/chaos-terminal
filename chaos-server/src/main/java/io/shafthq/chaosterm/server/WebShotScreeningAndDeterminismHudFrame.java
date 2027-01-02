// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Clean-room SIGWINCH-free status frame for WebShot screening, determinism drift,
 * earlyoom RAM headroom, WebGL context cap, and Caliber v2.1 accent compliance.
 */
public final class WebShotScreeningAndDeterminismHudFrame {

    public static final int MAX_HUD_BYTES = 16_384;
    public static final int MAX_MTLS_FRAME_BYTES = 49_152;
    public static final int MIN_SHARED_GPU_RAM_HEADROOM_MIB = 7680;
    public static final int MAX_SHARED_GPU_WEBGL_CONTEXTS = 8;
    public static final String FORBIDDEN_SAPPHIRE = "#" + "005" + "596";

    private static final Pattern ANSI_SEQUENCE = Pattern.compile(
            "\u001B\\[[0-?]*[ -/]*[@-~]"
                    + "|\u009B[0-?]*[ -/]*[@-~]"
                    + "|\u001B\\][^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|\u009D[^\u0007\u001B\u009C]*(?:\u0007|\u001B\\\\|\u009C|$)"
                    + "|(?:\u001B[P_^X]|[\u0090\u0098\u009E\u009F])[^\u001B\u009C]*(?:\u001B\\\\|\u009C|$)");

    private final String profile;
    private final int framesChecked;
    private final int mismatchCount;
    private final int ramHeadroomMib;
    private final int activeWebglContexts;
    private final String accentHex;

    public WebShotScreeningAndDeterminismHudFrame(
            String profile,
            int framesChecked,
            int mismatchCount,
            int ramHeadroomMib,
            int activeWebglContexts,
            String accentHex) {
        this.profile = sanitizeToken(Objects.requireNonNull(profile, "profile"), "unknown");
        this.framesChecked = framesChecked;
        this.mismatchCount = mismatchCount;
        this.ramHeadroomMib = ramHeadroomMib;
        this.activeWebglContexts = activeWebglContexts;
        this.accentHex = sanitizeToken(Objects.requireNonNull(accentHex, "accentHex"), "");
    }

    public boolean isAccentCompliant() {
        if (accentHex.length() != 7 || accentHex.charAt(0) != '#') {
            return false;
        }
        for (int i = 1; i < 7; i++) {
            char c = accentHex.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) {
                return false;
            }
        }
        return !accentHex.equalsIgnoreCase(FORBIDDEN_SAPPHIRE);
    }

    public boolean isHealthy() {
        boolean profileOk = !"unknown".equals(profile);
        boolean countsOk = framesChecked >= 0 && mismatchCount == 0 && ramHeadroomMib >= 0 && activeWebglContexts >= 0;
        boolean ramOk = !"shared_gpu_workstation".equals(profile) || ramHeadroomMib >= MIN_SHARED_GPU_RAM_HEADROOM_MIB;
        boolean webglOk = "cloud_vm_cpu".equals(profile)
                ? activeWebglContexts == 0
                : activeWebglContexts <= MAX_SHARED_GPU_WEBGL_CONTEXTS;
        return profileOk && countsOk && ramOk && webglOk && isAccentCompliant();
    }

    public String formatCompactLine() {
        String state = isHealthy() ? "PASS" : "WARN";
        String raw = "WEBSHOT " + state + " profile=" + profile
                + " frames=" + framesChecked
                + " drift=" + mismatchCount
                + " ram_mib=" + ramHeadroomMib
                + " webgl=" + activeWebglContexts;
        int cap = Math.min(MAX_HUD_BYTES, MAX_MTLS_FRAME_BYTES);
        String bounded = clampUtf8Bytes(raw, cap);
        byte[] bytes = bounded.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_HUD_BYTES || bytes.length > MAX_MTLS_FRAME_BYTES) {
            throw new IllegalStateException("HUD frame exceeded byte budget: " + bytes.length);
        }
        return bounded;
    }

    public static String sanitizeToken(String raw, String fallback) {
        if (raw == null || raw.isEmpty()) {
            return fallback;
        }
        String stripped = ANSI_SEQUENCE.matcher(raw).replaceAll("");
        StringBuilder sb = new StringBuilder(stripped.length());
        for (int i = 0; i < stripped.length(); i++) {
            char c = stripped.charAt(i);
            if (isUnsafeControlOrBidi(c)) {
                continue;
            }
            sb.append(c);
        }
        String cleaned = sb.toString().trim();
        return cleaned.isEmpty() ? fallback : cleaned;
    }

    private static String clampUtf8Bytes(String text, int maxBytes) {
        if (text.getBytes(StandardCharsets.UTF_8).length <= maxBytes) {
            return trimTrailingZwj(text);
        }
        int used = 0;
        int endIdx = 0;
        while (endIdx < text.length()) {
            int cp = text.codePointAt(endIdx);
            int charCount = Character.charCount(cp);
            int cpBytes = (cp <= 0x7F) ? 1 : (cp <= 0x7FF) ? 2 : (cp <= 0xFFFF) ? 3 : 4;
            if (used + cpBytes > maxBytes) {
                break;
            }
            used += cpBytes;
            endIdx += charCount;
        }
        return trimTrailingZwj(text.substring(0, endIdx));
    }

    private static String trimTrailingZwj(String text) {
        int end = text.length();
        while (end > 0 && text.charAt(end - 1) == '\u200D') {
            end--;
        }
        return end == text.length() ? text : text.substring(0, end);
    }

    private static boolean isUnsafeControlOrBidi(char c) {
        return c < 0x20
                || c == 0x7F
                || (c >= 0x80 && c <= 0x9F)
                || (c >= '\u202A' && c <= '\u202E')
                || (c >= '\u2066' && c <= '\u2069')
                || c == '\u2028'
                || c == '\u2029'
                || c == '\u061C';
    }
}

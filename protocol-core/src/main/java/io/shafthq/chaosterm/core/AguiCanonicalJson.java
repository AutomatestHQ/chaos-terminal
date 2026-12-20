package io.shafthq.chaosterm.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Deterministic canonical JSON writer for AG-UI interrupt envelopes. Object keys are emitted in
 * lexicographic order with RFC 8259 escaping and no insignificant whitespace.
 */
public final class AguiCanonicalJson {

    private AguiCanonicalJson() {}

    public static String canonicalize(Object value) {
        StringBuilder sb = new StringBuilder(256);
        append(sb, value);
        return sb.toString();
    }

    @SuppressWarnings("unchecked")
    static void append(StringBuilder sb, Object value) {
        if (value == null) {
            sb.append("null");
            return;
        }
        if (value instanceof String s) {
            StrictJson.appendEscapedString(sb, s);
            return;
        }
        if (value instanceof Boolean || value instanceof Number) {
            sb.append(value.toString());
            return;
        }
        if (value instanceof Map<?, ?> map) {
            List<String> keys = new ArrayList<>();
            for (Object key : map.keySet()) {
                if (!(key instanceof String sk) || sk.isEmpty()) {
                    throw new IllegalArgumentException("canonical JSON object keys must be non-empty strings");
                }
                keys.add(sk);
            }
            Collections.sort(keys);
            sb.append('{');
            for (int i = 0; i < keys.size(); i++) {
                if (i > 0) {
                    sb.append(',');
                }
                String key = keys.get(i);
                StrictJson.appendEscapedString(sb, key);
                sb.append(':');
                append(sb, map.get(key));
            }
            sb.append('}');
            return;
        }
        if (value instanceof List<?> list) {
            sb.append('[');
            for (int i = 0; i < list.size(); i++) {
                if (i > 0) {
                    sb.append(',');
                }
                append(sb, list.get(i));
            }
            sb.append(']');
            return;
        }
        throw new IllegalArgumentException("unsupported canonical JSON value: " + value.getClass().getName());
    }

    public static String requireBounded(String raw, int maxChars) {
        Objects.requireNonNull(raw, "json");
        if (maxChars <= 0) {
            throw new IllegalArgumentException("maxChars must be > 0");
        }
        if (raw.length() > maxChars) {
            throw new IllegalArgumentException("JSON payload exceeds " + maxChars + " chars");
        }
        return raw;
    }
}

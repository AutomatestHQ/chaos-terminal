package io.shafthq.chaosterm.core;

import java.util.List;
import java.util.Map;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Unit tests for {@link StrictJson#parseObjectRejectingDuplicateKeys(String, int, int)}
 * and backwards compatibility of {@link StrictJson#parseObject(String, int, int)}.
 */
public final class StrictJsonDuplicateKeyTest {

    @Test
    public void acceptsValidFlatNestedAndSiblingObjects() {
        Map<String, Object> parsed =
                StrictJson.parseObjectRejectingDuplicateKeys(
                        "{\"allowSudo\":true,\"a\":{\"x\":1},\"b\":{\"x\":2},\"arr\":[{\"k\":1},{\"k\":2}]}",
                        4096,
                        8);
        Assertions.assertThat(StrictJson.optBool(parsed, "allowSudo")).isEqualTo(Boolean.TRUE);
        Assertions.assertThat(((List<?>) parsed.get("arr")).size()).isEqualTo(2);
    }

    @Test
    public void rejectsDuplicateKeysAtRootEscapedAndNestedLevels() {
        String[] duplicateInputs = {
                "{\"allowSudo\":true,\"allowSudo\":false}",
                "{\"allowSudo\":false,\"allowSudo\":true}",
                "{\"allowSudo\":true,\"\\u0061llowSudo\":false}",
                "{\"a\":1,\"a\":1}",
                "{\"a\":1,\"b\":2,\"a\":3}",
                "{\"a\":{\"b\":1},\"a\":2}",
                "{\"\":1,\"\":2}",
                "{\"k\":null,\"k\":1}",
                "{\"outer\":{\"k\":1,\"k\":2}}",
                "{\"arr\":[{\"k\":1,\"\\u006b\":2}]}",
                "{\"\\uD83D\\uDE00\":1,\"\uD83D\uDE00\":2}"
        };
        for (String input : duplicateInputs) {
            IllegalArgumentException ex = Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> StrictJson.parseObjectRejectingDuplicateKeys(input, 4096, 8)).actual();
            String msg = ex.getMessage();
            Assertions.assertThat(msg != null && msg.matches("Duplicate JSON object key at offset \\d+")).as("%s", "Expected exact non-echoing duplicate-key message for: " + input + " (got: " + msg + ")").isTrue();
            Assertions.assertThat(msg.contains("allowSudo") || msg.contains("\"k\"") || msg.contains("\uD83D\uDE00")).as("%s", "Duplicate-key error message must not echo key names").isFalse();
        }
        IllegalArgumentException rootEx = Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> StrictJson.parseObjectRejectingDuplicateKeys("[{\"k\":1}]", 4096, 8)).actual();
        Assertions.assertThat(rootEx.getMessage() != null && rootEx.getMessage().contains("object")).isTrue();
        Assertions.assertThat(((List<?>) StrictJson.parseRejectingDuplicateKeys("[1,{\"a\":2}]", 4096, 8)).size()).isEqualTo(2);
        IllegalArgumentException nestedDupEx = Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> StrictJson.parseRejectingDuplicateKeys("[{\"k\":1,\"k\":2}]", 4096, 8)).actual();
        Assertions.assertThat(nestedDupEx.getMessage() != null
                        && nestedDupEx.getMessage().matches("Duplicate JSON object key at offset \\d+")).isTrue();
        IllegalArgumentException trailEx = Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> StrictJson.parseObjectRejectingDuplicateKeys("{\"a\":1}x", 4096, 8)).actual();
        Assertions.assertThat(trailEx.getMessage() != null && trailEx.getMessage().contains("trailing")).isTrue();
        IllegalArgumentException capEx = Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> StrictJson.parseObjectRejectingDuplicateKeys("{\"a\":1}", 4, 8)).actual();
        Assertions.assertThat(capEx.getMessage() != null && capEx.getMessage().contains("exceeds")).isTrue();
        IllegalArgumentException depthEx = Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> StrictJson.parseObjectRejectingDuplicateKeys("{\"a\":{\"b\":1}}", 4096, 1)).actual();
        Assertions.assertThat(depthEx.getMessage() != null && depthEx.getMessage().contains("depth")).isTrue();
    }

    @Test
    public void defaultParseObjectRetainsLastWriteWinsCompatibility() {
        Map<String, Object> parsed =
                StrictJson.parseObject("{\"allowSudo\":true,\"allowSudo\":false}", 4096, 8);
        Assertions.assertThat(StrictJson.optBool(parsed, "allowSudo")).isEqualTo(Boolean.FALSE);
    }

    @Test
    public void loneUtf16SurrogatesMatchPythonJsonLoadsParity() {
        Map<String, Object> high = StrictJson.parseObject("{\"s\":\"\\uD800\"}", 4096, 8);
        Map<String, Object> low = StrictJson.parseObject("{\"s\":\"\\uDC00\"}", 4096, 8);
        Assertions.assertThat(high.get("s")).isEqualTo("\uD800");
        Assertions.assertThat(low.get("s")).isEqualTo("\uDC00");
        // Duplicate-key rejection still treats escaped and literal lone surrogates as equal keys.
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> StrictJson.parseObjectRejectingDuplicateKeys("{\"\\uD800\":1,\"\uD800\":2}", 4096, 8)).actual();
    }
}

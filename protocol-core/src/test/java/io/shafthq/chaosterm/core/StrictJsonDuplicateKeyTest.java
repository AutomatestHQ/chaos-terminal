package io.shafthq.chaosterm.core;

import java.util.List;
import java.util.Map;
import org.testng.Assert;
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
        Assert.assertEquals(StrictJson.optBool(parsed, "allowSudo"), Boolean.TRUE);
        Assert.assertEquals(((List<?>) parsed.get("arr")).size(), 2);
    }

    @Test
    public void rejectsDuplicateKeysAtRootEscapedAndNestedLevels() {
        String[] duplicateInputs = {
                "{\"allowSudo\":true,\"allowSudo\":false}",
                "{\"allowSudo\":false,\"allowSudo\":true}",
                "{\"allowSudo\":true,\"\\u0061llowSudo\":false}",
                "{\"k\":null,\"k\":1}",
                "{\"outer\":{\"k\":1,\"k\":2}}",
                "{\"arr\":[{\"k\":1,\"\\u006b\":2}]}",
                "{\"\\uD83D\\uDE00\":1,\"\uD83D\uDE00\":2}"
        };
        for (String input : duplicateInputs) {
            IllegalArgumentException ex = Assert.expectThrows(
                    IllegalArgumentException.class,
                    () -> StrictJson.parseObjectRejectingDuplicateKeys(input, 4096, 8));
            String msg = ex.getMessage();
            Assert.assertTrue(
                    msg != null && msg.contains("Duplicate JSON object key"),
                    "Expected duplicate-key error message for: " + input);
            Assert.assertFalse(
                    msg.contains("allowSudo"),
                    "Duplicate-key error message must not echo key names");
        }
        IllegalArgumentException rootEx = Assert.expectThrows(
                IllegalArgumentException.class,
                () -> StrictJson.parseObjectRejectingDuplicateKeys("[{\"k\":1}]", 4096, 8));
        Assert.assertTrue(rootEx.getMessage() != null && rootEx.getMessage().contains("object"));
        Assert.assertEquals(((List<?>) StrictJson.parseRejectingDuplicateKeys("[1,{\"a\":2}]", 4096, 8)).size(), 2);
        IllegalArgumentException trailEx = Assert.expectThrows(
                IllegalArgumentException.class,
                () -> StrictJson.parseObjectRejectingDuplicateKeys("{\"a\":1}x", 4096, 8));
        Assert.assertTrue(trailEx.getMessage() != null && trailEx.getMessage().contains("trailing"));
        IllegalArgumentException capEx = Assert.expectThrows(
                IllegalArgumentException.class,
                () -> StrictJson.parseObjectRejectingDuplicateKeys("{\"a\":1}", 4, 8));
        Assert.assertTrue(capEx.getMessage() != null && capEx.getMessage().contains("exceeds"));
        IllegalArgumentException depthEx = Assert.expectThrows(
                IllegalArgumentException.class,
                () -> StrictJson.parseObjectRejectingDuplicateKeys("{\"a\":{\"b\":1}}", 4096, 1));
        Assert.assertTrue(depthEx.getMessage() != null && depthEx.getMessage().contains("depth"));
    }

    @Test
    public void defaultParseObjectRetainsLastWriteWinsCompatibility() {
        Map<String, Object> parsed =
                StrictJson.parseObject("{\"allowSudo\":true,\"allowSudo\":false}", 4096, 8);
        Assert.assertEquals(StrictJson.optBool(parsed, "allowSudo"), Boolean.FALSE);
    }
}

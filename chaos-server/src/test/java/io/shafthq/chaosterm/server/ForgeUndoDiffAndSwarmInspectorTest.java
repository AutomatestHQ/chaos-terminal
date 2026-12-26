package io.shafthq.chaosterm.server;

import io.shafthq.chaosterm.server.ForgeUndoDiffAndSwarmInspector.DiffHunkPreview;
import io.shafthq.chaosterm.server.ForgeUndoDiffAndSwarmInspector.ForgeDrawerSnapshot;
import io.shafthq.chaosterm.server.ForgeUndoDiffAndSwarmInspector.InterruptCheckpointMeta;
import io.shafthq.chaosterm.server.ForgeUndoDiffAndSwarmInspector.SwarmWorkerRow;
import io.shafthq.chaosterm.server.ForgeUndoDiffAndSwarmInspector.UndoCounts;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.testng.Assert;
import org.testng.annotations.Test;

/** Unit tests for {@link ForgeUndoDiffAndSwarmInspector} ([FRG-CT-E1]). */
public final class ForgeUndoDiffAndSwarmInspectorTest {

    @Test
    public void projectsCompactScrubbedDrawerJson() {
        String fakeAnt = "sk-" + "ant-" + "ABCDEFGHIJ123456";
        String fakeJwt = "eyJ" + "a".repeat(14) + "." + "b".repeat(14) + "." + "c".repeat(14);
        String fakeBearer = "abc+def/ghi=12345";
        String fakeBasic = "dXNlcjpwYXNz";
        String fakeAws = "AKIA" + "0123456789ABCDEF";
        String fakeAsia = "ASIA" + "0123456789ABCDEF";
        String fakePem = "-----BEGIN " + "PRIVATE KEY-----\nSECRET_BODY_LINE";
        ForgeDrawerSnapshot snap = new ForgeDrawerSnapshot(
                "abc123def456",
                1,
                new UndoCounts(2, 3, 1, 1),
                new InterruptCheckpointMeta("sess-42", "SIGINT", 9, "snap-09", 1766700000L),
                List.of(new DiffHunkPreview(
                        "core/app.py",
                        4,
                        2,
                        "+token=" + fakeAnt + "\n+jwt=" + fakeJwt
                                + "\nAuthorization:   Bearer  " + fakeBearer
                                + "\nAuthorization: Basic " + fakeBasic
                                + "\nx-api-key:  twoSpaceKey\nx-api-key:noSpaceKey"
                                + "\n{\"x-api-key\":\"jsonKeyVal\"}"
                                + "\n+aws=" + fakeAws + "\n+asia=" + fakeAsia
                                + "\n" + fakePem)),
                List.of(new SwarmWorkerRow("w1", "wt-core", "running", "core/**")));

        String json = ForgeUndoDiffAndSwarmInspector.projectToJson(snap);
        Assert.assertTrue(json.getBytes(StandardCharsets.UTF_8).length <= ForgeUndoDiffAndSwarmInspector.MAX_FRAME_BYTES);
        for (String secret : new String[]{
            fakeAnt, fakeJwt, fakeBearer, "ghi=12345", fakeBasic,
            "twoSpaceKey", "noSpaceKey", "jsonKeyVal", fakeAws, fakeAsia, "SECRET_BODY_LINE"
        }) {
            Assert.assertFalse(json.contains(secret), "secret leaked: " + secret);
        }
        Assert.assertTrue(json.contains("\"created\":2"));
        Assert.assertTrue(json.contains("\"reason\":\"SIGINT\""));
        Assert.assertTrue(json.contains("\"truncated\":false"));
        Assert.assertTrue(json.contains("\"id\":\"w1\""));
    }

    @Test
    public void handlesUnicodeCaseExpansionWithoutIndexDriftOrLeak() {
        String crashInput = "\u0130".repeat(20) + "x-api-key: s";
        String scrubbedCrash = ForgeUndoDiffAndSwarmInspector.scrubSecrets(crashInput);
        Assert.assertTrue(scrubbedCrash.contains("[REDACTED_TOKEN]"));
        Assert.assertFalse(scrubbedCrash.endsWith(": s"));

        String leakInput = "\u0130".repeat(5) + "x-api-key: MYSECRET123456";
        String scrubbedLeak = ForgeUndoDiffAndSwarmInspector.scrubSecrets(leakInput);
        Assert.assertFalse(scrubbedLeak.contains("MYSEC"));
        Assert.assertTrue(scrubbedLeak.contains("[REDACTED_TOKEN]"));

        String escapedJson = "\\\"x-api-key\\\": \\\"escSecret123\\\" \\\"Authorization\\\": \\\"Bearer abc123\\\"";
        String scrubbedEsc = ForgeUndoDiffAndSwarmInspector.scrubSecrets(escapedJson);
        Assert.assertFalse(scrubbedEsc.contains("escSecret123"));
        Assert.assertFalse(scrubbedEsc.contains("abc123"));

        String delimInput = "Authorization: Basic admin:secretPass x-api-key: tok:SECRET123 x-api-key: $ecret123 "
                + "Authorization: Bearer abc~def12345 {\"x-api-key\": \"foo\\\"bar\"}";
        String scrubbedDelim = ForgeUndoDiffAndSwarmInspector.scrubSecrets(delimInput);
        for (String s : new String[]{"admin:secretPass", "secretPass", "SECRET123", "$ecret123", "~def12345", "foo\\\"bar"}) {
            Assert.assertFalse(scrubbedDelim.contains(s), "delimited secret leaked: " + s);
        }

        String jwe5 = "eyJhbGciOiJSU0EifQ.encKey12345.iv12345678.ciphertext1234.authtag1234";
        String jweDir = "eyJhbGciOiJkaXIifQ..iv12345678.ciphertext1234.authtag1234";
        String adj = "eyJfakefake.eyJrealhdr123.eyJrealpayload123.REALSIG12345678";
        String scrubbedJwt = ForgeUndoDiffAndSwarmInspector.scrubSecrets(jwe5 + " " + jweDir + " " + adj);
        for (String s : new String[]{"ciphertext1234", "authtag1234", "REALSIG12345678"}) {
            Assert.assertFalse(scrubbedJwt.contains(s), "JWT/JWE tail leaked: " + s);
        }

        String shortSk = "sk-" + "ant-1234567";
        Assert.assertEquals(ForgeUndoDiffAndSwarmInspector.scrubSecrets(shortSk), "[REDACTED_TOKEN]");
        Assert.assertEquals(
                ForgeUndoDiffAndSwarmInspector.scrubSecrets("bearer authentication bearer credentials"),
                "bearer authentication bearer credentials");

        String pemDos = "-----BEGIN ".repeat(2000) + "A".repeat(20000) + "\n";
        long t0 = System.nanoTime();
        String pemRes = ForgeUndoDiffAndSwarmInspector.scrubSecrets(pemDos);
        long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
        Assert.assertEquals(pemRes.length(), pemDos.length());
        Assert.assertTrue(elapsedMs < 500L, "PEM scanner must be O(n), took " + elapsedMs + " ms");
    }

    @Test
    public void scrubsBeforeTruncatingAndPreservesUtf16SurrogatePairs() {
        String fakeKey = "sk-" + "ant-" + "Z".repeat(80);
        String emojiOverCap = "x" + "\uD83D\uDEE1".repeat(130); // 521 UTF-8 bytes forces mid-pair cut check
        String edgeSecret = "a".repeat(504) + " " + fakeKey;
        ForgeDrawerSnapshot snap = new ForgeDrawerSnapshot(
                "digest-" + fakeKey,
                0,
                new UndoCounts(0, 0, 0, 1),
                new InterruptCheckpointMeta("sess-trunc", "SIGINT", 1, "snap-01", 1766700000L),
                List.of(
                        new DiffHunkPreview("a.py", 1, 0, edgeSecret),
                        new DiffHunkPreview("b.py", 1, 0, emojiOverCap)),
                List.of());

        String json = ForgeUndoDiffAndSwarmInspector.projectToJson(snap);
        Assert.assertTrue(json.contains("\"truncated\":true"), "field truncation must set truncated=true");
        Assert.assertFalse(json.contains("ZZZZZZZZ"), "key prefix must be scrubbed before truncation");
        Assert.assertFalse(json.contains("sk-" + "ant-"), "partial key prefix must not leak at 512B boundary");
        Assert.assertTrue(json.contains("\"path\":\"a.py\",\"added\":1,\"removed\":0,\"snippet\":\""
                + "a".repeat(504) + " [REDACT"));
        Assert.assertEquals(ForgeUndoDiffAndSwarmInspector.scrubSecrets("task-1234567890"), "task-1234567890");
        Assert.assertEquals(ForgeUndoDiffAndSwarmInspector.scrubSecrets("basic concepts"), "basic concepts");
        for (int i = 0; i < json.length(); i++) {
            char c = json.charAt(i);
            if (Character.isHighSurrogate(c)) {
                Assert.assertTrue(i + 1 < json.length() && Character.isLowSurrogate(json.charAt(i + 1)),
                        "unpaired high surrogate in JSON output");
                i++;
            } else {
                Assert.assertFalse(Character.isLowSurrogate(c), "unpaired low surrogate in JSON output");
            }
        }
    }

    @Test
    public void reportsTruncatedTrueWhenSingleSnippetExceedsCap() {
        ForgeDrawerSnapshot snap = new ForgeDrawerSnapshot(
                "deadbeef",
                1,
                new UndoCounts(0, 1, 0, 0),
                new InterruptCheckpointMeta("sess-1", "SIGINT", 1, "snap-1", 1L),
                List.of(new DiffHunkPreview("a.py", 1, 0, "x".repeat(600))),
                List.of());
        String json = ForgeUndoDiffAndSwarmInspector.projectToJson(snap);
        Assert.assertTrue(json.contains("\"truncated\":true"));
    }

    @Test
    public void enforcesHard48KiBFrameCapWithTruncation() {
        List<DiffHunkPreview> huge = new ArrayList<>();
        String line = "+" + "X".repeat(400) + "\n";
        for (int i = 0; i < 200; i++) {
            huge.add(new DiffHunkPreview("src/file_" + i + ".py", 10, 5, line.repeat(4)));
        }
        ForgeDrawerSnapshot snap = new ForgeDrawerSnapshot(
                "deadbeef",
                1,
                new UndoCounts(10, 200, 0, 2),
                new InterruptCheckpointMeta("sess-big", "USER_TAKEOVER_EPOCH_REVOKED", 12, "snap-12", 1766700100L),
                huge,
                List.of(new SwarmWorkerRow("w1", "wt-1", "done", "src/**")));

        String json = ForgeUndoDiffAndSwarmInspector.projectToJson(snap);
        int byteLen = json.getBytes(StandardCharsets.UTF_8).length;
        Assert.assertTrue(byteLen <= ForgeUndoDiffAndSwarmInspector.MAX_FRAME_BYTES,
                "Expected <= 49152 bytes, got " + byteLen);
        Assert.assertTrue(json.contains("\"truncated\":true"));
    }

    @Test
    public void scrubsAuthHeadersInLinearTimeOnRepeatedWhitespace() {
        String emptyKey = "x-api-key: \"\" x-api-key: MYKEY_1";
        String emptyAuth = "authorization: bearer \"\" x-api-key: MYKEY_2";
        String quoteAfterBearer = "authorization: bearer\"x-api-key: MYKEY_3\"";
        String noColonAuth = "authorization   authorization: bearer MYTOK_4";
        String boundaryKeep = "myx-api-key: KEEP_ME";
        String boundaryQuote = "x-api-key\"bearer KEEP_TOK_123";
        String overlapAuth = "authorization:   authorization: bearer OVERLAP_TOK_1";
        String overlapBearer = "bearer   authorization: bearer OVERLAP_TOK_2";
        String tabsAndBasic = "Authorization:\tBasic\tadmin:secretPass123";
        String mixedCase = "X-ApI-KeY:  MixedKey_42";

        Assert.assertEquals(
                ForgeUndoDiffAndSwarmInspector.scrubSecrets(emptyKey),
                "x-api-key: \"\" x-api-key: [REDACTED_TOKEN]");
        Assert.assertEquals(
                ForgeUndoDiffAndSwarmInspector.scrubSecrets(emptyAuth),
                "authorization: bearer \"\" x-api-key: [REDACTED_TOKEN]");
        Assert.assertEquals(
                ForgeUndoDiffAndSwarmInspector.scrubSecrets(quoteAfterBearer),
                "authorization: bearer\"x-api-key: [REDACTED_TOKEN]\"");
        Assert.assertEquals(
                ForgeUndoDiffAndSwarmInspector.scrubSecrets(noColonAuth),
                "authorization   authorization: bearer [REDACTED_TOKEN]");
        Assert.assertEquals(
                ForgeUndoDiffAndSwarmInspector.scrubSecrets(boundaryKeep),
                "myx-api-key: KEEP_ME");
        Assert.assertEquals(
                ForgeUndoDiffAndSwarmInspector.scrubSecrets(boundaryQuote),
                "x-api-key\"bearer [REDACTED_TOKEN]");
        Assert.assertEquals(
                ForgeUndoDiffAndSwarmInspector.scrubSecrets(overlapAuth),
                "authorization:   authorization: bearer [REDACTED_TOKEN]");
        Assert.assertEquals(
                ForgeUndoDiffAndSwarmInspector.scrubSecrets(overlapBearer),
                "bearer   authorization: bearer [REDACTED_TOKEN]");
        Assert.assertEquals(
                ForgeUndoDiffAndSwarmInspector.scrubSecrets(tabsAndBasic),
                "Authorization:\tBasic\t[REDACTED_TOKEN]");
        Assert.assertEquals(
                ForgeUndoDiffAndSwarmInspector.scrubSecrets(mixedCase),
                "X-ApI-KeY:  [REDACTED_TOKEN]");

        // Warm up and verify linear completion on 64 KiB repeated header/whitespace inputs (N vs 4N).
        String small = "authorization:     ".repeat(800) + "authorization: Bearer REALTOK_12345";
        String large = "authorization:     ".repeat(3200) + "authorization: Bearer REALTOK_12345";
        String keyDos = "x-api-key     ".repeat(4200) + "x-api-key: MYKEY_98765";
        String bearerDos = "bearer" + "     ".repeat(12000) + "bearer   REAL_BEARER_12345";
        ForgeUndoDiffAndSwarmInspector.scrubSecrets(small);
        long tSmallStart = System.nanoTime();
        String rSmall = ForgeUndoDiffAndSwarmInspector.scrubSecrets(small);
        long smallNs = Math.max(1L, System.nanoTime() - tSmallStart);
        long tLargeStart = System.nanoTime();
        String rLarge = ForgeUndoDiffAndSwarmInspector.scrubSecrets(large);
        String rKey = ForgeUndoDiffAndSwarmInspector.scrubSecrets(keyDos);
        String rBearer = ForgeUndoDiffAndSwarmInspector.scrubSecrets(bearerDos);
        long largeNs = System.nanoTime() - tLargeStart;

        Assert.assertEquals(rSmall, "authorization:     ".repeat(800) + "authorization: Bearer [REDACTED_TOKEN]");
        Assert.assertEquals(rLarge, "authorization:     ".repeat(3200) + "authorization: Bearer [REDACTED_TOKEN]");
        Assert.assertEquals(rKey, "x-api-key     ".repeat(4200) + "x-api-key: [REDACTED_TOKEN]");
        Assert.assertEquals(rBearer, "bearer" + "     ".repeat(12000) + "bearer   [REDACTED_TOKEN]");
        Assert.assertTrue(largeNs < 500_000_000L, "auth header scrubber must finish in <500ms, took " + largeNs + " ns");
        Assert.assertTrue(smallNs > 0L);
    }

    @Test
    public void rejectsNegativeUndoCountsAndExcessApprovals() {
        IllegalArgumentException neg = Assert.expectThrows(
                IllegalArgumentException.class, () -> new UndoCounts(-1, 0, 0, 0));
        Assert.assertTrue(neg.getMessage().contains(">= 0"));
        IllegalArgumentException excess = Assert.expectThrows(
                IllegalArgumentException.class,
                () -> new ForgeDrawerSnapshot(
                        "deadbeef",
                        2,
                        new UndoCounts(0, 0, 0, 0),
                        new InterruptCheckpointMeta("sess-1", "SIGINT", 0, "snap-0", 1L),
                        List.of(),
                        List.of()));
        Assert.assertTrue(excess.getMessage().contains("approvalsConsumed"));
    }
}

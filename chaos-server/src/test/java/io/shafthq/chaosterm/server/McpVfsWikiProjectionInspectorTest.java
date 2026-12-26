package io.shafthq.chaosterm.server;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;
import org.testng.Assert;
import org.testng.SkipException;
import org.testng.annotations.Test;

public final class McpVfsWikiProjectionInspectorTest {

    @Test
    public void catalogFiltersUnverifiedSkillsAndNeverTriggersExecution() throws Exception {
        Path tmp = Files.createTempDirectory("chaosterm-vfs-");
        try {
            byte[] skillBytes = "# verified skill".getBytes(StandardCharsets.UTF_8);
            String digest = McpVfsWikiProjectionInspector.sha256Prefixed(skillBytes);
            Assert.assertTrue(McpVfsWikiProjectionInspector.verifySkillDigest(digest, skillBytes));
            Assert.assertFalse(McpVfsWikiProjectionInspector.verifySkillDigest(digest, "tampered".getBytes(StandardCharsets.UTF_8)));
            Assert.assertFalse(McpVfsWikiProjectionInspector.verifySkillDigest(digest, null));
            Assert.assertFalse(McpVfsWikiProjectionInspector.verifySkillDigest(
                    McpVfsWikiProjectionInspector.sha256Prefixed(new byte[0]), null));
            Assert.assertFalse(McpVfsWikiProjectionInspector.verifySkillDigest("sha256:" + "A".repeat(64), skillBytes));
            Assert.expectThrows(IllegalArgumentException.class, () -> McpVfsWikiProjectionInspector.sha256Prefixed(null));

            var verified = McpVfsWikiProjectionInspector.verifiedSkill(
                    "io.modelcontextprotocol/skills", "s-ok", "Verified Skill", digest, skillBytes);
            Assert.expectThrows(
                    SecurityException.class,
                    () -> McpVfsWikiProjectionInspector.verifiedSkill(
                            "skill", "s-tamper", "Bad", digest, "tampered".getBytes(StandardCharsets.UTF_8))
            );
            for (String badKind : List.of("skill\u00A0", "skill\u200B", "\uFEFFskill", " skill")) {
                Assert.expectThrows(
                        IllegalArgumentException.class,
                        () -> new McpVfsWikiProjectionInspector.CatalogItem(badKind, "s-bypass", "Bypass", "bad", 1, false)
                );
            }
            Assert.expectThrows(
                    IllegalArgumentException.class,
                    () -> new McpVfsWikiProjectionInspector.CatalogItem("tool", "t-sur", "x\uD83D", "", 0, true)
            );

            McpVfsWikiProjectionInspector inspector = new McpVfsWikiProjectionInspector(
                    tmp,
                    List.of(
                            verified,
                            new McpVfsWikiProjectionInspector.CatalogItem("SKILL", "s-bad", "Bad Skill", "sha256:00", 10, false),
                            new McpVfsWikiProjectionInspector.CatalogItem("io.modelcontextprotocol/skills", "s-unv", "Unverified", "sha256:00", 10, false),
                            new McpVfsWikiProjectionInspector.CatalogItem("tool", "t-ro", "Read Status", "", 0, true)
                    )
            );

            var frame = inspector.catalog();
            Assert.assertEquals(frame.op(), "vfs.catalog");
            Assert.assertFalse(frame.toolExecutionTriggered());
            Assert.assertEquals(frame.items().stream().map(McpVfsWikiProjectionInspector.CatalogItem::id).toList(), List.of("s-ok", "t-ro"));

            var searchUnverified = inspector.search("unverified");
            Assert.assertTrue(searchUnverified.items().isEmpty());

            var search = inspector.search("status");
            Assert.assertEquals(search.items().size(), 1);
            Assert.assertEquals(search.items().get(0).id(), "t-ro");
            Assert.assertFalse(search.toolExecutionTriggered());

            Assert.expectThrows(IllegalArgumentException.class, () -> inspector.search("x".repeat(513)));
        } finally {
            deleteTree(tmp);
        }
    }

    @Test(expectedExceptions = SecurityException.class)
    public void rejectsNonReadOnlyOp() {
        McpVfsWikiProjectionInspector.assertReadOnlyOp("vfs.exec_tool");
    }

    @Test
    public void readNoteEnforcesPillarsAnd48KiBFrameBound() throws Exception {
        Path tmp = Files.createTempDirectory("chaosterm-wiki-");
        try {
            Path p1 = tmp.resolve("01_business-domain");
            Path p2 = tmp.resolve("02_product");
            Path p4 = tmp.resolve("04_decisions");
            Files.createDirectories(p1);
            Files.createDirectories(p2);
            Files.createDirectories(p4);
            Files.createDirectory(p4.resolve("dir.md"));
            Files.writeString(p1.resolve("domain.md"), "domain", StandardCharsets.UTF_8);
            Files.writeString(p2.resolve("product.md"), "product", StandardCharsets.UTF_8);
            int maxContent = McpVfsWikiProjectionInspector.MAX_FRAME_BYTES - 128;
            Files.writeString(p4.resolve("exact.md"), "E".repeat(maxContent), StandardCharsets.UTF_8);
            Files.writeString(p4.resolve("over1.md"), "E".repeat(maxContent + 1), StandardCharsets.UTF_8);
            Files.writeString(p4.resolve("adr-001.md"), "A".repeat(McpVfsWikiProjectionInspector.MAX_FRAME_BYTES + 2048), StandardCharsets.UTF_8);
            Files.writeString(p4.resolve("quotes.md"), "\"".repeat(McpVfsWikiProjectionInspector.MAX_FRAME_BYTES), StandardCharsets.UTF_8);
            Files.writeString(p4.resolve("nuls.md"), "\u0000".repeat(maxContent), StandardCharsets.UTF_8);

            McpVfsWikiProjectionInspector inspector = new McpVfsWikiProjectionInspector(tmp, List.of());
            Assert.assertEquals(inspector.readNote("01_business-domain", "domain.md").content(), "domain");
            Assert.assertEquals(inspector.readNote("02_product", "product.md").content(), "product");

            var exactFrame = inspector.readNote("04_decisions", "exact.md");
            Assert.assertFalse(exactFrame.truncated());
            Assert.assertEquals(exactFrame.payloadBytes(), maxContent);

            var over1Frame = inspector.readNote("04_decisions", "over1.md");
            Assert.assertTrue(over1Frame.truncated());
            Assert.assertEquals(over1Frame.payloadBytes(), maxContent);

            var frame = inspector.readNote("04_decisions", "adr-001.md");
            Assert.assertTrue(frame.truncated());
            Assert.assertTrue(frame.payloadBytes() <= McpVfsWikiProjectionInspector.MAX_FRAME_BYTES);
            Assert.assertEquals(frame.content().getBytes(StandardCharsets.UTF_8).length, frame.payloadBytes());
            Assert.assertFalse(frame.toolExecutionTriggered());

            var qFrame = inspector.readNote("04_decisions", "quotes.md");
            Assert.assertTrue(qFrame.truncated());
            Assert.assertTrue(qFrame.content().length() * 2 + 128 <= McpVfsWikiProjectionInspector.MAX_FRAME_BYTES);

            var nulFrame = inspector.readNote("04_decisions", "nuls.md");
            Assert.assertTrue(nulFrame.truncated());
            Assert.assertTrue(nulFrame.content().length() * 6 + 128 <= McpVfsWikiProjectionInspector.MAX_FRAME_BYTES);

            Assert.expectThrows(SecurityException.class, () -> inspector.readNote("04_decisions", "dir.md"));
            Assert.expectThrows(SecurityException.class, () -> inspector.readNote("99_other", "adr-001.md"));
            Assert.expectThrows(SecurityException.class, () -> inspector.readNote("04_decisions", "../secret.md"));
            Assert.expectThrows(SecurityException.class, () -> inspector.readNote("04_decisions", "..\\secret.md"));
            Assert.expectThrows(SecurityException.class, () -> inspector.readNote("04_decisions", "CON.md"));
            Assert.expectThrows(SecurityException.class, () -> inspector.readNote("04_decisions", "sub/a.md"));
            Assert.expectThrows(SecurityException.class, () -> inspector.readNote("04_decisions", "a.txt"));
            Assert.expectThrows(SecurityException.class, () -> inspector.readNote("04_decisions", "a.MD"));
            Assert.expectThrows(IOException.class, () -> inspector.readNote("04_decisions", "missing.md"));
        } finally {
            deleteTree(tmp);
        }
    }

    @Test
    public void enforcesLeaseParityUtf8TruncationAndFrameInvariants() throws Exception {
        Assert.assertEquals(McpVfsWikiProjectionInspector.MAX_FRAME_BYTES, 49152);
        Assert.assertEquals(
                McpVfsWikiProjectionInspector.WIKI_PILLARS,
                List.of("01_business-domain", "02_product", "03_technical", "04_decisions")
        );
        Assert.assertEquals(
                McpVfsWikiProjectionInspector.LEASE_JSON_FIELDS,
                List.of(
                        "lease_id",
                        "approvals_granted",
                        "mid_run_approvals",
                        "post_run_approvals",
                        "catalog_budget_bytes",
                        "projected_node_cap",
                        "read_only_mount",
                        "allowed_mutating_tools",
                        "per_server_timeout_seconds",
                        "tool_timeout_seconds"
                )
        );
        Assert.expectThrows(
                SecurityException.class,
                () -> new McpVfsWikiProjectionInspector.WikiLeaseContract(
                        "bad", 2, 0, 0, 1024, 10, true, Set.of(), 5.0, 5.0)
        );
        Assert.expectThrows(
                SecurityException.class,
                () -> new McpVfsWikiProjectionInspector.WikiLeaseContract(
                        "mid", 1, 1, 0, 1024, 10, true, Set.of(), 5.0, 5.0)
        );
        Assert.expectThrows(
                SecurityException.class,
                () -> new McpVfsWikiProjectionInspector.WikiLeaseContract(
                        "post", 1, 0, 1, 1024, 10, true, Set.of(), 5.0, 5.0)
        );
        Assert.expectThrows(
                SecurityException.class,
                () -> new McpVfsWikiProjectionInspector.WikiLeaseContract(
                        "rw", 1, 0, 0, 1024, 10, false, Set.of(), 5.0, 5.0)
        );
        Assert.expectThrows(
                SecurityException.class,
                () -> new McpVfsWikiProjectionInspector.WikiLeaseContract(
                        "mut", 1, 0, 0, 1024, 10, true, Set.of("write_file"), 5.0, 5.0)
        );
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> new McpVfsWikiProjectionInspector.WikiLeaseContract(
                        "nan", 1, 0, 0, 1024, 10, true, Set.of(), Double.NaN, 5.0)
        );
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> new McpVfsWikiProjectionInspector.WikiLeaseContract(
                        "neg", 1, 0, 0, 1024, 10, true, Set.of(), 5.0, -1.0)
        );
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> new McpVfsWikiProjectionInspector.CatalogItem(
                        "io.modelcontextprotocol/skills", "s-spoof", "Spoof", "sha256:00", 1, true)
        );
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> new McpVfsWikiProjectionInspector.CatalogItem("tool", "t-neg", "Neg", "", -1, true)
        );
        Assert.expectThrows(
                IllegalStateException.class,
                () -> new McpVfsWikiProjectionInspector.InspectionFrame("vfs.catalog", true, false, 0, "", List.of())
        );
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> new McpVfsWikiProjectionInspector.InspectionFrame("vfs.catalog", false, false, -1, "", List.of())
        );
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> new McpVfsWikiProjectionInspector.InspectionFrame(
                        "vfs.catalog", false, false, 0, "sneaky", List.of())
        );
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> new McpVfsWikiProjectionInspector.InspectionFrame(
                        "vfs.read_note", false, false, 0, "abc", List.of())
        );
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> new McpVfsWikiProjectionInspector.InspectionFrame(
                        "vfs.read_note", false, false, 10, "x\uD800", List.of())
        );
        Assert.expectThrows(
                IllegalArgumentException.class,
                () -> new McpVfsWikiProjectionInspector.InspectionFrame(
                        "vfs.read_note", false, false, 10, "",
                        List.of(new McpVfsWikiProjectionInspector.CatalogItem("tool", "t1", "T", "", 0, true)))
        );
        Assert.expectThrows(
                SecurityException.class,
                () -> new McpVfsWikiProjectionInspector.InspectionFrame(
                        "vfs.catalog", false, false, 400, "",
                        List.of(new McpVfsWikiProjectionInspector.CatalogItem("skill", "s1", "Unv", "", 0, false)))
        );
        Assert.expectThrows(
                SecurityException.class,
                () -> new McpVfsWikiProjectionInspector.InspectionFrame("vfs.exec_tool", false, false, 0, "", List.of())
        );

        Path tmp = Files.createTempDirectory("chaosterm-wiki-edge-");
        try {
            Assert.expectThrows(
                    IllegalArgumentException.class,
                    () -> new McpVfsWikiProjectionInspector(
                            tmp,
                            List.of(
                                    new McpVfsWikiProjectionInspector.CatalogItem("tool", "t-a", "A", "", Long.MAX_VALUE, true),
                                    new McpVfsWikiProjectionInspector.CatalogItem("tool", "t-b", "B", "", Long.MAX_VALUE, true)
                            )
                    )
            );

            Path pillar = tmp.resolve("03_technical");
            Files.createDirectories(pillar);
            int maxContent = McpVfsWikiProjectionInspector.MAX_FRAME_BYTES - 128;
            String emojiStraddle = "A".repeat(maxContent - 1) + "\uD83D\uDE80";
            Files.writeString(pillar.resolve("utf8.md"), emojiStraddle, StandardCharsets.UTF_8);

            List<McpVfsWikiProjectionInspector.CatalogItem> many = new ArrayList<>();
            for (int i = 0; i < 400; i++) {
                many.add(new McpVfsWikiProjectionInspector.CatalogItem("tool", "t-" + i, "X".repeat(120), "", 1, true));
            }
            McpVfsWikiProjectionInspector inspector = new McpVfsWikiProjectionInspector(tmp, many);
            var catFrame = inspector.catalog();
            Assert.assertTrue(catFrame.truncated());
            Assert.assertTrue(catFrame.items().size() > 0 && catFrame.items().size() < 400);
            Assert.assertTrue(catFrame.payloadBytes() + 128 <= McpVfsWikiProjectionInspector.MAX_FRAME_BYTES);

            var frame = inspector.readNote("03_technical", "utf8.md");
            Assert.assertTrue(frame.truncated());
            Assert.assertEquals(frame.payloadBytes(), maxContent - 1);
            Assert.assertFalse(frame.content().contains("\uFFFD"));

            byte[] strayContinuation = new byte[maxContent + 64];
            java.util.Arrays.fill(strayContinuation, (byte) 0x80);
            Files.write(pillar.resolve("corrupt.md"), strayContinuation);
            Assert.expectThrows(IOException.class, () -> inspector.readNote("03_technical", "corrupt.md"));

            Assert.expectThrows(
                    SecurityException.class,
                    () -> new McpVfsWikiProjectionInspector(tmp.resolve("..").resolve(tmp.getFileName()), List.of())
            );
        } finally {
            deleteTree(tmp);
        }
    }

    @Test
    public void rejectsSymlinksAndHardlinksOnPosix() throws Exception {
        Path tmp = Files.createTempDirectory("chaosterm-wiki-link-");
        try {
            Path pillar = tmp.resolve("03_technical");
            Files.createDirectories(pillar);
            Path secret = tmp.resolve("outside.md");
            Files.writeString(secret, "secret", StandardCharsets.UTF_8);

            Path link = pillar.resolve("link.md");
            try {
                Files.createSymbolicLink(link, secret);
            } catch (UnsupportedOperationException | IOException e) {
                throw new SkipException("Symlinks unavailable on this OS: " + e.getMessage());
            }

            McpVfsWikiProjectionInspector inspector = new McpVfsWikiProjectionInspector(tmp, List.of());
            Assert.assertTrue(Files.isSymbolicLink(link));
            Assert.assertNotNull(Assert.expectThrows(
                    SecurityException.class, () -> inspector.readNote("03_technical", "link.md")));

            Path outsideDir = tmp.resolve("outside-dir");
            Files.createDirectories(outsideDir);
            Files.writeString(outsideDir.resolve("note.md"), "escaped", StandardCharsets.UTF_8);
            Files.createSymbolicLink(tmp.resolve("04_decisions"), outsideDir);
            Assert.assertNotNull(Assert.expectThrows(
                    SecurityException.class, () -> inspector.readNote("04_decisions", "note.md")));

            if (FileSystems.getDefault().supportedFileAttributeViews().contains("unix")) {
                Path hard = pillar.resolve("hard.md");
                try {
                    Files.createLink(hard, secret);
                    Assert.assertNotNull(Assert.expectThrows(
                            SecurityException.class, () -> inspector.readNote("03_technical", "hard.md")));
                } catch (UnsupportedOperationException | IOException ignored) {
                    // Hardlinks may be restricted by filesystem policy.
                }
            }

            Path rootLink = tmp.resolve("root-link");
            Files.createSymbolicLink(rootLink, tmp.resolve("03_technical"));
            Assert.assertNotNull(Assert.expectThrows(
                    SecurityException.class, () -> new McpVfsWikiProjectionInspector(rootLink, List.of())));

            // Simulate macOS ancestor symlink (/var -> /private/var) where wikiRoot itself is real
            Path realParent = tmp.resolve("private-var");
            Path symlinkParent = tmp.resolve("var-link");
            Path realWiki = realParent.resolve("wiki");
            Files.createDirectories(realWiki.resolve("03_technical"));
            Files.writeString(realWiki.resolve("03_technical").resolve("utf8.md"), "ok-via-ancestor", StandardCharsets.UTF_8);
            Files.createSymbolicLink(symlinkParent, realParent);
            Path ancestorAliasedRoot = symlinkParent.resolve("wiki");
            Assert.assertFalse(Files.isSymbolicLink(ancestorAliasedRoot));
            McpVfsWikiProjectionInspector aliasedInspector =
                    new McpVfsWikiProjectionInspector(ancestorAliasedRoot, List.of());
            Assert.assertEquals(
                    aliasedInspector.readNote("03_technical", "utf8.md").content(), "ok-via-ancestor");
            Files.createSymbolicLink(realWiki.resolve("03_technical").resolve("esc.md"), secret);
            Assert.assertNotNull(Assert.expectThrows(
                    SecurityException.class, () -> aliasedInspector.readNote("03_technical", "esc.md")));
        } finally {
            deleteTree(tmp);
        }
    }

    private static void deleteTree(Path root) throws IOException {
        if (!Files.exists(root, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(root)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(root)) {
            walk.sorted(Comparator.reverseOrder()).forEach(path -> {
                try {
                    Files.deleteIfExists(path);
                } catch (IOException e) {
                    throw new RuntimeException("Temp cleanup failed: " + path, e);
                }
            });
        }
    }
}

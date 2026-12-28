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
import org.assertj.core.api.Assertions;
import org.testng.SkipException;
import org.testng.annotations.Test;

public final class McpVfsWikiProjectionInspectorTest {

    @Test
    public void catalogFiltersUnverifiedSkillsAndNeverTriggersExecution() throws Exception {
        Path tmp = Files.createTempDirectory("chaosterm-vfs-");
        try {
            byte[] skillBytes = "# verified skill".getBytes(StandardCharsets.UTF_8);
            String digest = McpVfsWikiProjectionInspector.sha256Prefixed(skillBytes);
            Assertions.assertThat(McpVfsWikiProjectionInspector.verifySkillDigest(digest, skillBytes)).isTrue();
            Assertions.assertThat(McpVfsWikiProjectionInspector.verifySkillDigest(digest, "tampered".getBytes(StandardCharsets.UTF_8))).isFalse();
            Assertions.assertThat(McpVfsWikiProjectionInspector.verifySkillDigest(digest, null)).isFalse();
            Assertions.assertThat(McpVfsWikiProjectionInspector.verifySkillDigest(
                    McpVfsWikiProjectionInspector.sha256Prefixed(new byte[0]), null)).isFalse();
            Assertions.assertThat(McpVfsWikiProjectionInspector.verifySkillDigest("sha256:" + "A".repeat(64), skillBytes)).isFalse();
            Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> McpVfsWikiProjectionInspector.sha256Prefixed(null)).actual();

            var verified = McpVfsWikiProjectionInspector.verifiedSkill(
                    "io.modelcontextprotocol/skills", "s-ok", "Verified Skill", digest, skillBytes);
            Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> McpVfsWikiProjectionInspector.verifiedSkill(
                            "skill", "s-tamper", "Bad", digest, "tampered".getBytes(StandardCharsets.UTF_8))).actual();
            for (String badKind : List.of("skill\u00A0", "skill\u200B", "\uFEFFskill", " skill")) {
                Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new McpVfsWikiProjectionInspector.CatalogItem(badKind, "s-bypass", "Bypass", "bad", 1, false)).actual();
            }
            Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new McpVfsWikiProjectionInspector.CatalogItem("tool", "t-sur", "x\uD83D", "", 0, true)).actual();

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
            Assertions.assertThat(frame.op()).isEqualTo("vfs.catalog");
            Assertions.assertThat(frame.toolExecutionTriggered()).isFalse();
            Assertions.assertThat(frame.items().stream().map(McpVfsWikiProjectionInspector.CatalogItem::id).toList()).isEqualTo(List.of("s-ok", "t-ro"));

            var searchUnverified = inspector.search("unverified");
            Assertions.assertThat(searchUnverified.items().isEmpty()).isTrue();

            var search = inspector.search("status");
            Assertions.assertThat(search.items().size()).isEqualTo(1);
            Assertions.assertThat(search.items().get(0).id()).isEqualTo("t-ro");
            Assertions.assertThat(search.toolExecutionTriggered()).isFalse();

            Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> inspector.search("x".repeat(513))).actual();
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
            Assertions.assertThat(inspector.readNote("01_business-domain", "domain.md").content()).isEqualTo("domain");
            Assertions.assertThat(inspector.readNote("02_product", "product.md").content()).isEqualTo("product");

            var exactFrame = inspector.readNote("04_decisions", "exact.md");
            Assertions.assertThat(exactFrame.truncated()).isFalse();
            Assertions.assertThat(exactFrame.payloadBytes()).isEqualTo(maxContent);

            var over1Frame = inspector.readNote("04_decisions", "over1.md");
            Assertions.assertThat(over1Frame.truncated()).isTrue();
            Assertions.assertThat(over1Frame.payloadBytes()).isEqualTo(maxContent);

            var frame = inspector.readNote("04_decisions", "adr-001.md");
            Assertions.assertThat(frame.truncated()).isTrue();
            Assertions.assertThat(frame.payloadBytes() <= McpVfsWikiProjectionInspector.MAX_FRAME_BYTES).isTrue();
            Assertions.assertThat(frame.content().getBytes(StandardCharsets.UTF_8).length).isEqualTo(frame.payloadBytes());
            Assertions.assertThat(frame.toolExecutionTriggered()).isFalse();

            var qFrame = inspector.readNote("04_decisions", "quotes.md");
            Assertions.assertThat(qFrame.truncated()).isTrue();
            Assertions.assertThat(qFrame.content().length() * 2 + 128 <= McpVfsWikiProjectionInspector.MAX_FRAME_BYTES).isTrue();

            var nulFrame = inspector.readNote("04_decisions", "nuls.md");
            Assertions.assertThat(nulFrame.truncated()).isTrue();
            Assertions.assertThat(nulFrame.content().length() * 6 + 128 <= McpVfsWikiProjectionInspector.MAX_FRAME_BYTES).isTrue();

            Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> inspector.readNote("04_decisions", "dir.md")).actual();
            Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> inspector.readNote("99_other", "adr-001.md")).actual();
            Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> inspector.readNote("04_decisions", "../secret.md")).actual();
            Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> inspector.readNote("04_decisions", "..\\secret.md")).actual();
            Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> inspector.readNote("04_decisions", "CON.md")).actual();
            Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> inspector.readNote("04_decisions", "sub/a.md")).actual();
            Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> inspector.readNote("04_decisions", "a.txt")).actual();
            Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> inspector.readNote("04_decisions", "a.MD")).actual();
            Assertions.assertThatExceptionOfType(IOException.class).isThrownBy(() -> inspector.readNote("04_decisions", "missing.md")).actual();
        } finally {
            deleteTree(tmp);
        }
    }

    @Test
    public void enforcesLeaseParityUtf8TruncationAndFrameInvariants() throws Exception {
        Assertions.assertThat(McpVfsWikiProjectionInspector.MAX_FRAME_BYTES).isEqualTo(49152);
        Assertions.assertThat(McpVfsWikiProjectionInspector.WIKI_PILLARS).isEqualTo(List.of("01_business-domain", "02_product", "03_technical", "04_decisions"));
        Assertions.assertThat(McpVfsWikiProjectionInspector.LEASE_JSON_FIELDS).isEqualTo(List.of(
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
                ));
        Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> new McpVfsWikiProjectionInspector.WikiLeaseContract(
                        "bad", 2, 0, 0, 1024, 10, true, Set.of(), 5.0, 5.0)).actual();
        Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> new McpVfsWikiProjectionInspector.WikiLeaseContract(
                        "mid", 1, 1, 0, 1024, 10, true, Set.of(), 5.0, 5.0)).actual();
        Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> new McpVfsWikiProjectionInspector.WikiLeaseContract(
                        "post", 1, 0, 1, 1024, 10, true, Set.of(), 5.0, 5.0)).actual();
        Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> new McpVfsWikiProjectionInspector.WikiLeaseContract(
                        "rw", 1, 0, 0, 1024, 10, false, Set.of(), 5.0, 5.0)).actual();
        Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> new McpVfsWikiProjectionInspector.WikiLeaseContract(
                        "mut", 1, 0, 0, 1024, 10, true, Set.of("write_file"), 5.0, 5.0)).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new McpVfsWikiProjectionInspector.WikiLeaseContract(
                        "nan", 1, 0, 0, 1024, 10, true, Set.of(), Double.NaN, 5.0)).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new McpVfsWikiProjectionInspector.WikiLeaseContract(
                        "neg", 1, 0, 0, 1024, 10, true, Set.of(), 5.0, -1.0)).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new McpVfsWikiProjectionInspector.CatalogItem(
                        "io.modelcontextprotocol/skills", "s-spoof", "Spoof", "sha256:00", 1, true)).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new McpVfsWikiProjectionInspector.CatalogItem("tool", "t-neg", "Neg", "", -1, true)).actual();
        Assertions.assertThatExceptionOfType(IllegalStateException.class).isThrownBy(() -> new McpVfsWikiProjectionInspector.InspectionFrame("vfs.catalog", true, false, 0, "", List.of())).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new McpVfsWikiProjectionInspector.InspectionFrame("vfs.catalog", false, false, -1, "", List.of())).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new McpVfsWikiProjectionInspector.InspectionFrame(
                        "vfs.catalog", false, false, 0, "sneaky", List.of())).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new McpVfsWikiProjectionInspector.InspectionFrame(
                        "vfs.read_note", false, false, 0, "abc", List.of())).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new McpVfsWikiProjectionInspector.InspectionFrame(
                        "vfs.read_note", false, false, 10, "x\uD800", List.of())).actual();
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new McpVfsWikiProjectionInspector.InspectionFrame(
                        "vfs.read_note", false, false, 10, "",
                        List.of(new McpVfsWikiProjectionInspector.CatalogItem("tool", "t1", "T", "", 0, true)))).actual();
        Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> new McpVfsWikiProjectionInspector.InspectionFrame(
                        "vfs.catalog", false, false, 400, "",
                        List.of(new McpVfsWikiProjectionInspector.CatalogItem("skill", "s1", "Unv", "", 0, false)))).actual();
        Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> new McpVfsWikiProjectionInspector.InspectionFrame("vfs.exec_tool", false, false, 0, "", List.of())).actual();

        Path tmp = Files.createTempDirectory("chaosterm-wiki-edge-");
        try {
            Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> new McpVfsWikiProjectionInspector(
                            tmp,
                            List.of(
                                    new McpVfsWikiProjectionInspector.CatalogItem("tool", "t-a", "A", "", Long.MAX_VALUE, true),
                                    new McpVfsWikiProjectionInspector.CatalogItem("tool", "t-b", "B", "", Long.MAX_VALUE, true)
                            )
                    )).actual();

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
            Assertions.assertThat(catFrame.truncated()).isTrue();
            Assertions.assertThat(catFrame.items().size() > 0 && catFrame.items().size() < 400).isTrue();
            Assertions.assertThat(catFrame.payloadBytes() + 128 <= McpVfsWikiProjectionInspector.MAX_FRAME_BYTES).isTrue();

            var frame = inspector.readNote("03_technical", "utf8.md");
            Assertions.assertThat(frame.truncated()).isTrue();
            Assertions.assertThat(frame.payloadBytes()).isEqualTo(maxContent - 1);
            Assertions.assertThat(frame.content().contains("\uFFFD")).isFalse();

            byte[] strayContinuation = new byte[maxContent + 64];
            java.util.Arrays.fill(strayContinuation, (byte) 0x80);
            Files.write(pillar.resolve("corrupt.md"), strayContinuation);
            Assertions.assertThatExceptionOfType(IOException.class).isThrownBy(() -> inspector.readNote("03_technical", "corrupt.md")).actual();

            Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> new McpVfsWikiProjectionInspector(tmp.resolve("..").resolve(tmp.getFileName()), List.of())).actual();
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
            Assertions.assertThat(Files.isSymbolicLink(link)).isTrue();
            Assertions.assertThat(Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> inspector.readNote("03_technical", "link.md")).actual()).isNotNull();

            Path outsideDir = tmp.resolve("outside-dir");
            Files.createDirectories(outsideDir);
            Files.writeString(outsideDir.resolve("note.md"), "escaped", StandardCharsets.UTF_8);
            Files.createSymbolicLink(tmp.resolve("04_decisions"), outsideDir);
            Assertions.assertThat(Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> inspector.readNote("04_decisions", "note.md")).actual()).isNotNull();

            if (FileSystems.getDefault().supportedFileAttributeViews().contains("unix")) {
                Path hard = pillar.resolve("hard.md");
                try {
                    Files.createLink(hard, secret);
                    Assertions.assertThat(Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> inspector.readNote("03_technical", "hard.md")).actual()).isNotNull();
                } catch (UnsupportedOperationException | IOException ignored) {
                    // Hardlinks may be restricted by filesystem policy.
                }
            }

            Path rootLink = tmp.resolve("root-link");
            Files.createSymbolicLink(rootLink, tmp.resolve("03_technical"));
            Assertions.assertThat(Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> new McpVfsWikiProjectionInspector(rootLink, List.of())).actual()).isNotNull();

            // Simulate macOS ancestor symlink (/var -> /private/var) where wikiRoot itself is real
            Path realParent = tmp.resolve("private-var");
            Path symlinkParent = tmp.resolve("var-link");
            Path realWiki = realParent.resolve("wiki");
            Files.createDirectories(realWiki.resolve("03_technical"));
            Files.writeString(realWiki.resolve("03_technical").resolve("utf8.md"), "ok-via-ancestor", StandardCharsets.UTF_8);
            Files.createSymbolicLink(symlinkParent, realParent);
            Path ancestorAliasedRoot = symlinkParent.resolve("wiki");
            Assertions.assertThat(Files.isSymbolicLink(ancestorAliasedRoot)).isFalse();
            McpVfsWikiProjectionInspector aliasedInspector =
                    new McpVfsWikiProjectionInspector(ancestorAliasedRoot, List.of());
            Assertions.assertThat(aliasedInspector.readNote("03_technical", "utf8.md").content()).isEqualTo("ok-via-ancestor");
            Files.createSymbolicLink(realWiki.resolve("03_technical").resolve("esc.md"), secret);
            Assertions.assertThat(Assertions.assertThatExceptionOfType(SecurityException.class).isThrownBy(() -> aliasedInspector.readNote("03_technical", "esc.md")).actual()).isNotNull();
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

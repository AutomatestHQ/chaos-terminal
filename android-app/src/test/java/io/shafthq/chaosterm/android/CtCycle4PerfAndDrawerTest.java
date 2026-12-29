package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledLine;
import io.shafthq.chaosterm.core.AnsiTerminalBuffer.StyledSpan;
import io.shafthq.chaosterm.core.TerminalScrollController;
import io.shafthq.chaosterm.core.TerminalScrollController.ScrollAnchor;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.RandomAccess;
import java.util.concurrent.atomic.AtomicInteger;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Cycle 4 (#294) pure-JVM regression suite covering zero-copy adapter line views,
 * cached jump-pill / banner updates, and VerticalTabDrawerView allocation guards.
 */
public final class CtCycle4PerfAndDrawerTest {

    private static StyledLine line(long id, String text) {
        return new StyledLine(
                id,
                Collections.singletonList(
                        new StyledSpan(
                                text, 0xFFFFFFFF, 0xFF000000, false, false, false, false, false)),
                false,
                "");
    }

    private static String readAndroidSource(String rel) throws Exception {
        Path p = Path.of("android-app").resolve(rel);
        if (!Files.isRegularFile(p)) {
            p = Path.of(rel);
        }
        return Files.readString(p);
    }

    @Test
    public void testReadOnlyAdapterListViewIsZeroCopyAndAnchorCompatible() {
        AtomicInteger sizeRef = new AtomicInteger(1000);
        AtomicInteger getCalls = new AtomicInteger(0);
        List<StyledLine> view =
                ViewportScrollAndZoomController.createReadOnlyListView(
                        sizeRef::get,
                        idx -> {
                            getCalls.incrementAndGet();
                            return line(idx + 10L, "ROW-" + idx);
                        });

        Assertions.assertThat(view).isInstanceOf(RandomAccess.class);
        Assertions.assertThat(view.size()).isEqualTo(1000);
        Assertions.assertThat(getCalls.get()).isEqualTo(0);

        ScrollAnchor anchor = TerminalScrollController.captureAnchor(view, 500, -6);
        Assertions.assertThat(anchor).isNotNull();
        Assertions.assertThat(anchor.anchorLineId()).isEqualTo(510L);
        Assertions.assertThat(anchor.oldMaxLineId()).isEqualTo(1009L);
        Assertions.assertThat(anchor.topOffsetPx()).isEqualTo(-6);
        // Only the anchor neighborhood (cur, prev, next) and tail max-id line should be accessed.
        Assertions.assertThat(getCalls.get()).isLessThanOrEqualTo(8);

        int resolved = TerminalScrollController.resolveAnchoredIndex(view, anchor);
        Assertions.assertThat(resolved).isEqualTo(500);

        Assertions.assertThatThrownBy(
                        () -> ViewportScrollAndZoomController.createReadOnlyListView(null, idx -> null))
                .isInstanceOf(NullPointerException.class);
        Assertions.assertThatThrownBy(
                        () -> ViewportScrollAndZoomController.createReadOnlyListView(() -> 0, null))
                .isInstanceOf(NullPointerException.class);
        Assertions.assertThatThrownBy(() -> view.add(line(999L, "X")))
                .isInstanceOf(UnsupportedOperationException.class);

        sizeRef.set(2);
        Assertions.assertThatThrownBy(() -> view.get(-1))
                .isInstanceOf(IndexOutOfBoundsException.class);
        Assertions.assertThatThrownBy(() -> view.get(2))
                .isInstanceOf(IndexOutOfBoundsException.class);

        sizeRef.set(-3);
        Assertions.assertThat(view.size()).isEqualTo(0);
        Assertions.assertThat(view.isEmpty()).isTrue();
    }

    @Test
    public void testJumpPillContentDescriptionFormatting() {
        Assertions.assertThat(ViewportScrollAndZoomController.formatJumpPillContentDescription(true, 0))
                .isEqualTo("Jump to bottom of screen");
        Assertions.assertThat(ViewportScrollAndZoomController.formatJumpPillContentDescription(true, 12))
                .isEqualTo("Jump to bottom of screen");
        Assertions.assertThat(ViewportScrollAndZoomController.formatJumpPillContentDescription(false, 0))
                .isEqualTo("Jump to bottom of terminal");
        Assertions.assertThat(ViewportScrollAndZoomController.formatJumpPillContentDescription(false, 5))
                .isEqualTo("Jump to bottom of terminal, 5 new lines");
    }

    @Test
    public void testDrawerDefaultTitleRecomputeHelper() {
        Assertions.assertThat(
                        VerticalTabDrawerView.shouldRecomputeDefaultTitle(
                                false, "shell", "shell-12345678", "shell-12345678"))
                .isTrue();
        Assertions.assertThat(
                        VerticalTabDrawerView.shouldRecomputeDefaultTitle(
                                true, null, "shell-12345678", "shell-12345678"))
                .isTrue();
        Assertions.assertThat(
                        VerticalTabDrawerView.shouldRecomputeDefaultTitle(
                                true, "shell", "shell-12345678", "shell-12345678"))
                .isFalse();
        Assertions.assertThat(
                        VerticalTabDrawerView.shouldRecomputeDefaultTitle(
                                true, "shell", "shell-12345678", "build-abcdef01"))
                .isTrue();
        Assertions.assertThat(
                        VerticalTabDrawerView.shouldRecomputeDefaultTitle(
                                true, "shell", null, null))
                .isFalse();
        Assertions.assertThat(
                        VerticalTabDrawerView.shouldRecomputeDefaultTitle(
                                true, "shell", null, "shell-12345678"))
                .isTrue();
    }

    @Test
    public void testSameGroupedHostEntriesPreservesOrder() {
        ServerProfileStore.HostProfile linux =
                new ServerProfileStore.HostProfile(
                        "linux-1", "Linux Box", ServerProfileStore.OS_LINUX, "", 9443, "", "aa".repeat(32), "", 1L);
        ServerProfileStore.HostProfile mac =
                new ServerProfileStore.HostProfile(
                        "mac-1", "Mac Box", ServerProfileStore.OS_MACOS, "", 9443, "", "bb".repeat(32), "", 2L);
        Map<String, List<ServerProfileStore.HostProfile>> a = new LinkedHashMap<>();
        a.put("Linux", Collections.singletonList(linux));
        a.put("macOS", Collections.singletonList(mac));
        Map<String, List<ServerProfileStore.HostProfile>> same = new LinkedHashMap<>();
        same.put("Linux", Collections.singletonList(linux));
        same.put("macOS", Collections.singletonList(mac));
        Map<String, List<ServerProfileStore.HostProfile>> diffVal = new LinkedHashMap<>();
        diffVal.put("Linux", Collections.singletonList(mac));
        diffVal.put("macOS", Collections.singletonList(mac));
        Map<String, List<ServerProfileStore.HostProfile>> withNulls = new LinkedHashMap<>();
        withNulls.put(null, null);
        Map<String, List<ServerProfileStore.HostProfile>> reordered = new LinkedHashMap<>();
        reordered.put("macOS", Collections.singletonList(mac));
        reordered.put("Linux", Collections.singletonList(linux));

        Assertions.assertThat(VerticalTabDrawerView.sameGroupedHostEntries(a, same)).isTrue();
        Assertions.assertThat(VerticalTabDrawerView.sameGroupedHostEntries(a, diffVal)).isFalse();
        Assertions.assertThat(VerticalTabDrawerView.sameGroupedHostEntries(withNulls, Collections.singletonMap(null, null))).isTrue();
        Assertions.assertThat(VerticalTabDrawerView.sameGroupedHostEntries(a, reordered)).isFalse();
        Assertions.assertThat(VerticalTabDrawerView.sameGroupedHostEntries(a, Collections.emptyMap())).isFalse();
        Assertions.assertThat(VerticalTabDrawerView.sameGroupedHostEntries(a, null)).isFalse();
    }

    @Test
    public void testCycle4ViewportAndDrawerOptimizationWiringGuards() throws Exception {
        String vszSrc =
                readAndroidSource(
                        "src/main/java/io/shafthq/chaosterm/android/ViewportScrollAndZoomController.java");
        Assertions.assertThat(vszSrc.contains("snapshotAdapterLines(")).isFalse();
        Assertions.assertThat(vszSrc.contains("adapterLinesView")).isTrue();
        Assertions.assertThat(vszSrc.contains("lastJumpPillText")).isTrue();
        Assertions.assertThat(vszSrc.contains("lastJumpPillContentDesc")).isTrue();
        Assertions.assertThat(vszSrc.contains("syncJumpPillUi(ctrl,")).isTrue();
        Assertions.assertThat(vszSrc.contains("jumpLatestButton.getText().toString()")).isFalse();
        Assertions.assertThat(vszSrc.contains("setVisibilityIfChanged(")).isTrue();
        Assertions.assertThat(vszSrc.contains("lastUltrawideSyncText")).isTrue();

        String drawerSrc =
                readAndroidSource(
                        "src/main/java/io/shafthq/chaosterm/android/VerticalTabDrawerView.java");
        Assertions.assertThat(drawerSrc.contains("reusableLiveIds")).isTrue();
        Assertions.assertThat(drawerSrc.contains("new HashSet<>(visibleSessions.size()")).isFalse();
        Assertions.assertThat(drawerSrc.contains("lastNeedsInputCount")).isTrue();
        Assertions.assertThat(drawerSrc.contains("needsInputJumpChip.getText().toString()")).isFalse();
        Assertions.assertThat(drawerSrc.contains("shouldRecomputeDefaultTitle(")).isTrue();
        Assertions.assertThat(drawerSrc.contains("stateLabelInputsChanged")).isTrue();
        Assertions.assertThat(drawerSrc.contains("hostsExpandedList.getChildCount() > 0")).isTrue();
        Assertions.assertThat(drawerSrc.contains("sameGroupedHostEntries(")).isTrue();
        int partialStart = vszSrc.indexOf("void setPartialReplayInlineIndicator(");
        int partialEnd = vszSrc.indexOf("View buildUltrawideSyncBanner()", partialStart);
        Assertions.assertThat(partialStart).isGreaterThan(0);
        Assertions.assertThat(partialEnd).isGreaterThan(partialStart);
        String partialBody = vszSrc.substring(partialStart, partialEnd);
        Assertions.assertThat(partialBody.contains("formatGeometrySyncLabelText(")).isTrue();
        Assertions.assertThat(partialBody.contains("formatUltrawideSyncLabelText(")).isFalse();
        Assertions.assertThat(
                        ViewportScrollAndZoomController.formatGeometrySyncLabelText(80, 40, 80, true))
                .isEqualTo("\uD83D\uDDA5 80x40 PTY \u00B7 \u26A1 Tail replay");
        Assertions.assertThat(
                        ViewportScrollAndZoomController.formatGeometrySyncLabelText(80, 40, 80, false))
                .isEqualTo("\uD83D\uDDA5 80x40 PTY");
        Assertions.assertThat(vszSrc.contains("syncJumpPillUi(ctrl, isActiveInAltScreen())")).isFalse();
        Assertions.assertThat(vszSrc.contains("syncJumpPillUi(ctrl, ctrl.inAltScreen())")).isTrue();
    }
}

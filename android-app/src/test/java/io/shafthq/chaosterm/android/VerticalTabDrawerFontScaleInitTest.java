package io.shafthq.chaosterm.android;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Pure-JDK startup & fontScale regression test for {@link VerticalTabDrawerView} (#378).
 *
 * <p>Verifies that calling {@code applyHeaderChromeForFontScale} during constructor startup while
 * {@code fleetSyncTrigger} or {@code headerRefreshTrigger} is still {@code null} never throws
 * {@link NullPointerException}, and that fontScale is re-applied once trigger holders initialize.
 */
public final class VerticalTabDrawerFontScaleInitTest {

    private static Path resolveRepoRoot() {
        Path p = Paths.get("").toAbsolutePath();
        while (p != null && !Files.isDirectory(p.resolve("android-app"))) {
            p = p.getParent();
        }
        if (p == null) {
            throw new IllegalStateException("Could not locate repo root containing android-app/");
        }
        return p;
    }

    @Test
    public void testDispatchHeaderChromeFontScaleToleratesNullTriggersAndReappliesOnInit() {
        // Phase 1: Both triggers null (earliest startup / pre-init).
        float capEarly = VerticalTabDrawerView.dispatchHeaderChromeFontScale(1.35f, null, null);
        Assertions.assertThat(capEarly).isEqualTo(11.5f);

        // Phase 2: Exact OP13 crash order (#378) -- headerRefreshTrigger initialized, fleetSyncTrigger still null.
        AtomicInteger headerCalls = new AtomicInteger();
        AtomicReference<Float> lastHeaderScale = new AtomicReference<>();
        AtomicReference<Float> lastHeaderCap = new AtomicReference<>();
        float capMid =
                VerticalTabDrawerView.dispatchHeaderChromeFontScale(
                        1.5f,
                        (scale, capDp) -> {
                            headerCalls.incrementAndGet();
                            lastHeaderScale.set(scale);
                            lastHeaderCap.set(capDp);
                        },
                        null);
        Assertions.assertThat(headerCalls.get()).isEqualTo(1);
        Assertions.assertThat(lastHeaderScale.get()).isEqualTo(1.5f);
        Assertions.assertThat(lastHeaderCap.get()).isEqualTo(capMid).isEqualTo(11.5f);

        // Phase 3: Re-apply once fleetSyncTrigger finishes initialization.
        AtomicInteger fleetCalls = new AtomicInteger();
        AtomicReference<Float> lastFleetScale = new AtomicReference<>();
        float capPost =
                VerticalTabDrawerView.dispatchHeaderChromeFontScale(
                        1.5f,
                        (scale, capDp) -> {
                            headerCalls.incrementAndGet();
                            lastHeaderScale.set(scale);
                            lastHeaderCap.set(capDp);
                        },
                        scale -> {
                            fleetCalls.incrementAndGet();
                            lastFleetScale.set(scale);
                        });
        Assertions.assertThat(headerCalls.get()).isEqualTo(2);
        Assertions.assertThat(fleetCalls.get()).isEqualTo(1);
        Assertions.assertThat(lastFleetScale.get()).isEqualTo(1.5f);
        Assertions.assertThat(capPost).isEqualTo(11.5f);

        // Phase 4: Invalid / zero / NaN fontScale normalizes safely to 1.0f.
        Assertions.assertThat(VerticalTabDrawerView.normalizeFontScale(0f)).isEqualTo(1.0f);
        Assertions.assertThat(VerticalTabDrawerView.normalizeFontScale(-1.2f)).isEqualTo(1.0f);
        Assertions.assertThat(VerticalTabDrawerView.normalizeFontScale(Float.NaN)).isEqualTo(1.0f);
        Assertions.assertThat(VerticalTabDrawerView.normalizeFontScale(Float.POSITIVE_INFINITY))
                .isEqualTo(1.0f);
        float capDefault =
                VerticalTabDrawerView.dispatchHeaderChromeFontScale(
                        0f,
                        (scale, capDp) -> lastHeaderScale.set(scale),
                        scale -> lastFleetScale.set(scale));
        Assertions.assertThat(lastHeaderScale.get()).isEqualTo(1.0f);
        Assertions.assertThat(lastFleetScale.get()).isEqualTo(1.0f);
        Assertions.assertThat(capDefault).isEqualTo(11.0f);
    }

    @Test
    public void testVerticalTabDrawerConstructorReappliesFontScaleAfterFleetTriggerInit()
            throws Exception {
        String src =
                Files.readString(
                        resolveRepoRoot()
                                .resolve(
                                        "android-app/src/main/java/io/shafthq/chaosterm/android/VerticalTabDrawerView.java"),
                        StandardCharsets.UTF_8);

        int fleetInitIdx = src.indexOf("fleetSyncTrigger =");
        int addFleetIdx = src.indexOf("hostsToggleRow.addView(", fleetInitIdx);
        int reapplyIdx = src.indexOf("applyHeaderChromeForFontScale(null);", addFleetIdx);
        Assertions.assertThat(fleetInitIdx).isGreaterThan(0);
        Assertions.assertThat(addFleetIdx).isGreaterThan(fleetInitIdx);
        Assertions.assertThat(reapplyIdx)
                .as("Constructor must re-apply font scale after fleetSyncTrigger initialization")
                .isGreaterThan(addFleetIdx)
                .isLessThan(addFleetIdx + 300);

        int applyMethodIdx = src.indexOf("void applyHeaderChromeForFontScale(Configuration cfg)");
        Assertions.assertThat(applyMethodIdx).isGreaterThan(0);
        int applyMethodEnd = src.indexOf("private void renderSyncSnapshot(", applyMethodIdx);
        String applyBlock = src.substring(applyMethodIdx, applyMethodEnd);
        Assertions.assertThat(applyBlock).contains("headerRefreshTrigger != null");
        Assertions.assertThat(applyBlock).contains("fleetSyncTrigger != null");
        Assertions.assertThat(applyBlock).contains("headerTitleView != null");
        Assertions.assertThat(applyBlock).contains("needsInputJumpChip != null");

        int detachIdx = src.indexOf("protected void onDetachedFromWindow()");
        Assertions.assertThat(detachIdx).isGreaterThan(0);
        String detachBlock = src.substring(detachIdx);
        Assertions.assertThat(detachBlock).contains("if (headerRefreshTrigger != null)");
        Assertions.assertThat(detachBlock).contains("if (fleetSyncTrigger != null)");
    }
}

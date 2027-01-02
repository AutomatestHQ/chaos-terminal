package io.shafthq.chaosterm.core;

import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public class TerminalScrollReopenRegressionTest {

    @Test
    public void lazyHistoryExpansionPreservesBrowsedUpModeAndDisarmsPostReplayPin() {
        TerminalScrollController ctrl = new TerminalScrollController();
        ctrl.onColdLaunch(true);
        ctrl.onTouchDown();
        ctrl.onTouchDragUpPastSlop(true);
        TerminalScrollController.ScrollAnchor readingAnchor =
                new TerminalScrollController.ScrollAnchor(5, -12, 99L, 111L, 222L, 333L, 444L);
        ctrl.setScrollAnchor(readingAnchor);
        ctrl.onGestureEndedBeforeFlush(false);

        ctrl.onLazyHistoryExpansionStarted();

        Assertions.assertThat(ctrl.pendingPostReplayPin()).isFalse();
        Assertions.assertThat(ctrl.mode())
                .isEqualTo(TerminalScrollController.Mode.USER_BROWSED_UP);
        Assertions.assertThat(ctrl.scrollAnchor()).isEqualTo(readingAnchor);
        Assertions.assertThat(ctrl.onReplaySettled())
                .isEqualTo(TerminalScrollController.ScrollAction.NONE);
    }

    @Test
    public void lazyHistoryExpansionDisarmsOneShotPromptPinWithoutDroppingAnchor() {
        TerminalScrollController ctrl = new TerminalScrollController();
        ctrl.onGlobalAutoFollowChanged(false, true);
        ctrl.onColdLaunch(true);
        ctrl.onUserPromptSubmitted();
        ctrl.onTouchDown();
        ctrl.onTouchDragUpPastSlop(true);
        TerminalScrollController.ScrollAnchor readingAnchor =
                new TerminalScrollController.ScrollAnchor(14, -6, 200L, 10L, 20L, 30L, 40L);
        ctrl.setScrollAnchor(readingAnchor);
        ctrl.onGestureEndedBeforeFlush(false);

        ctrl.onLazyHistoryExpansionStarted();

        Assertions.assertThat(ctrl.mode())
                .isEqualTo(TerminalScrollController.Mode.USER_BROWSED_UP);
        Assertions.assertThat(ctrl.scrollAnchor()).isEqualTo(readingAnchor);
        Assertions.assertThat(ctrl.onOutputSnapshotCommitted(0, false))
                .isEqualTo(TerminalScrollController.ScrollAction.RESTORE_ANCHOR);
    }

    @Test
    public void coldLaunchReplayPinStillWorksWhenUserDidNotScrollUp() {
        TerminalScrollController ctrl = new TerminalScrollController();
        ctrl.onColdLaunch(true);
        Assertions.assertThat(ctrl.pendingPostReplayPin()).isTrue();
        Assertions.assertThat(ctrl.onReplaySettled())
                .isEqualTo(TerminalScrollController.ScrollAction.PIN_EXACT_BOTTOM);
        Assertions.assertThat(ctrl.pendingPostReplayPin()).isFalse();
    }

    @Test
    public void deferredOutputWhilePausedTracksUnreadWithoutChangingModeOrAnchor() {
        TerminalScrollController ctrl = new TerminalScrollController();
        ctrl.onColdLaunch(true);
        ctrl.onDeferredOutputWhilePaused(7);
        Assertions.assertThat(ctrl.unreadLines()).isEqualTo(0);

        ctrl.onTouchDown();
        ctrl.onTouchDragUpPastSlop(true);
        TerminalScrollController.ScrollAnchor anchor =
                new TerminalScrollController.ScrollAnchor(8, -4, 55L, 1L, 2L, 3L, 4L);
        ctrl.setScrollAnchor(anchor);
        ctrl.onGestureEndedBeforeFlush(false);

        ctrl.onDeferredOutputWhilePaused(0);
        Assertions.assertThat(ctrl.unreadLines()).isEqualTo(0);

        ctrl.onDeferredOutputWhilePaused(5);
        ctrl.onDeferredOutputWhilePaused(3);
        Assertions.assertThat(ctrl.unreadLines()).isEqualTo(8);
        Assertions.assertThat(ctrl.mode())
                .isEqualTo(TerminalScrollController.Mode.USER_BROWSED_UP);
        Assertions.assertThat(ctrl.scrollAnchor()).isEqualTo(anchor);

        ctrl.onDeferredOutputWhilePaused(TerminalScrollController.MAX_UNREAD_LINES * 2);
        Assertions.assertThat(ctrl.unreadLines())
                .isEqualTo(TerminalScrollController.MAX_UNREAD_LINES);
    }

    @Test
    public void committedZeroLineSnapshotStillRestoresAnchorInBrowsedUpMode() {
        TerminalScrollController ctrl = new TerminalScrollController();
        ctrl.onTouchDown();
        ctrl.onTouchDragUpPastSlop(true);
        ctrl.onGestureEndedBeforeFlush(false);

        Assertions.assertThat(ctrl.onOutputSnapshotCommitted(0, false))
                .isEqualTo(TerminalScrollController.ScrollAction.RESTORE_ANCHOR);
        Assertions.assertThat(ctrl.unreadLines()).isEqualTo(0);
    }
}

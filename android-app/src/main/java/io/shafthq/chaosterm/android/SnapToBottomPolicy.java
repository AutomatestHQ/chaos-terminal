package io.shafthq.chaosterm.android;

/**
 * Deterministic 2-trigger snap-to-bottom policy for terminal viewport navigation.
 *
 * <p>Automatic bottom snapping fires strictly and exclusively on:
 * <ol>
 *   <li>Switching active session tabs ({@link #onTabSwitched}) or initial cold-launch display, and
 *   <li>Returning the application to the foreground after having been closed or backgrounded
 *       ({@link #onActivityStopped} followed by {@link #onActivityForegrounded}).
 * </ol>
 *
 * <p>Never snaps on live {@code SESSION_OUTPUT}, prompt submission, soft keyboard ({@code IME})
 * open/close, configuration changes, in-app dialogs, or pinch-zoom / font resizes.
 */
final class SnapToBottomPolicy {

    private boolean coldOrBackgroundPending = false;
    private boolean wasAppInBackground = false;
    private boolean requirePostConnectSettleOnPending = false;
    private String immediateSnapSessionId = null;
    private String postConnectSettleSessionId = null;

    void onActivityCreated(boolean isColdLaunch) {
        if (isColdLaunch) {
            this.coldOrBackgroundPending = true;
            this.requirePostConnectSettleOnPending = true;
        }
    }

    void onActivityStopped(boolean isChangingConfigurations) {
        if (!isChangingConfigurations) {
            this.wasAppInBackground = true;
        }
    }

    boolean onActivityForegrounded(boolean wsCurrentlyAuthenticated) {
        if (this.wasAppInBackground) {
            this.wasAppInBackground = false;
            this.coldOrBackgroundPending = true;
            this.requirePostConnectSettleOnPending = !wsCurrentlyAuthenticated;
            return true;
        }
        return false;
    }

    boolean onTabSwitched(
            String previousSessionId,
            String nextSessionId,
            boolean wsAuthenticated,
            boolean replayOrAttachInFlight) {
        if (nextSessionId == null
                || nextSessionId.isEmpty()
                || nextSessionId.equals(previousSessionId)) {
            return false;
        }
        this.coldOrBackgroundPending = false;
        this.requirePostConnectSettleOnPending = false;
        this.immediateSnapSessionId = nextSessionId;
        this.postConnectSettleSessionId =
                (!wsAuthenticated || replayOrAttachInFlight) ? nextSessionId : null;
        return true;
    }

    void onUserScrollGestureStarted() {
        this.immediateSnapSessionId = null;
        this.postConnectSettleSessionId = null;
    }

    boolean hasPendingSnap() {
        return this.coldOrBackgroundPending
                || this.immediateSnapSessionId != null
                || this.postConnectSettleSessionId != null;
    }

    boolean consumePendingSnapForRender(
            String activeSessionId,
            boolean wsAuthenticated,
            boolean replaySettledForCurrentConnection,
            boolean hasLiveNonReplayOutput) {
        if (activeSessionId == null || activeSessionId.isEmpty()) {
            return false;
        }
        if (this.coldOrBackgroundPending) {
            this.coldOrBackgroundPending = false;
            this.immediateSnapSessionId = null;
            boolean needsSettle =
                    (this.requirePostConnectSettleOnPending && !wsAuthenticated)
                            || !replaySettledForCurrentConnection;
            this.requirePostConnectSettleOnPending = false;
            this.postConnectSettleSessionId = needsSettle ? activeSessionId : null;
            return true;
        }
        if (activeSessionId.equals(this.immediateSnapSessionId)) {
            this.immediateSnapSessionId = null;
            if (wsAuthenticated && replaySettledForCurrentConnection) {
                this.postConnectSettleSessionId = null;
            }
            return true;
        }
        if (activeSessionId.equals(this.postConnectSettleSessionId)) {
            if (hasLiveNonReplayOutput && !replaySettledForCurrentConnection) {
                this.postConnectSettleSessionId = null;
                return false;
            }
            if (wsAuthenticated && replaySettledForCurrentConnection) {
                this.postConnectSettleSessionId = null;
                return true;
            }
        }
        return false;
    }
}

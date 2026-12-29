package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.android.caliber.CaliberTerminalComponents;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Pure-JVM behavioral model and Caliber v2.1 visual contract for the unified single-sheet
 * Session Actions Menu (#325).
 *
 * <p>Eliminates the legacy two-step nested stock {@code AlertDialog} flow by exposing one flat
 * 1-level action sheet ({@code Rename}, {@code Detach}, {@code Terminate}, {@code Cancel} for
 * running sessions; {@code Rename}, {@code Remove exited session}, {@code Cancel} for exited
 * sessions) with in-place two-tap Cyber Garnet ({@code #C4162A}) destructive arming and 4-second
 * auto-reset.
 */
final class SessionActionsSheetModel {

    static final long TERMINATE_ARM_TIMEOUT_MS = 4_000L;
    static final int MIN_FITTS_TARGET_DP = 48;

    // Caliber v2.1 sheet surface, border, divider, scrim & Cyber Garnet destructive tokens
    static final int DARK_SURFACE_ARGB = CaliberTerminalComponents.DARK_L1_SURFACE; // #162033
    static final int DARK_SCRIM_RGB = CaliberTerminalComponents.DARK_L0_CANVAS; // #0F172A
    static final int DARK_BORDER_ARGB = CaliberTerminalComponents.DARK_BORDER; // #64748B (3.75:1)
    static final int DARK_DIVIDER_ARGB = 0xFF334155;
    static final int LIGHT_SURFACE_ARGB = CaliberTerminalComponents.LIGHT_L0_CANVAS; // #FFFFFF
    static final int LIGHT_BORDER_ARGB = CaliberTerminalComponents.LIGHT_BORDER; // #CBD5E1
    static final int LIGHT_DIVIDER_ARGB = CaliberTerminalComponents.LIGHT_BORDER; // #CBD5E1
    static final int DESTRUCTIVE_ARM_FILL_ARGB = 0xFFC4162A; // Cyber Garnet (#C4162A)
    static final int DESTRUCTIVE_ARM_TEXT_ARGB = 0xFFFFFFFF; // #FFFFFF (6.01:1 on #C4162A)
    static final int DESTRUCTIVE_ARM_DARK_BORDER_ARGB = CaliberTerminalComponents.STATUS_ERROR_DARK_TEXT; // #F87171 (6.88:1 on #162033)
    static final int DESTRUCTIVE_ARM_LIGHT_BORDER_ARGB = 0xFFC4162A; // #C4162A (6.01:1 on #FFFFFF)
    static final int DESTRUCTIVE_DARK_TEXT_ARGB = CaliberTerminalComponents.STATUS_ERROR_DARK_TEXT; // #F87171
    static final int DESTRUCTIVE_LIGHT_TEXT_ARGB = CaliberTerminalComponents.STATUS_ERROR_LIGHT; // #C4162A
    static final int DESTRUCTIVE_DARK_ACCENT_BAR_ARGB = CaliberTerminalComponents.DARK_CTA; // #E11D48 (3.12:1 on #1E293B, 3.50:1 on #162033)
    static final int DESTRUCTIVE_LIGHT_ACCENT_BAR_ARGB = 0xFFC4162A; // #C4162A (5.75:1 on #F8FAFC)

    enum ActionKind {
        RENAME,
        DETACH,
        TERMINATE,
        REMOVE_EXITED,
        CANCEL
    }

    enum TerminateTapOutcome {
        ARMED,
        CONFIRMED,
        IGNORED_NOT_RUNNING
    }

    static final class ActionSpec {
        final ActionKind kind;
        final String title;
        final String subtitle;
        final boolean destructive;
        final int minHeightDp;

        ActionSpec(
                ActionKind kind,
                String title,
                String subtitle,
                boolean destructive,
                int minHeightDp) {
            this.kind = kind;
            this.title = title;
            this.subtitle = subtitle;
            this.destructive = destructive;
            this.minHeightDp = Math.max(MIN_FITTS_TARGET_DP, minHeightDp);
        }
    }

    interface ActionSink {
        void onRename(TerminalSessionModel session);

        void onDetach(String sessionId);

        void onTerminate(String sessionId);

        void onRemoveExited(String sessionId);

        void onCancel();

        default void onTerminateArmed() {}
    }

    private final TerminalSessionModel session;
    private final String headerTitle;
    private final String metadataLine;
    private final boolean running;
    private final boolean localSession;
    private final List<ActionSpec> actions;
    private final int destructiveDividerIndex;

    private boolean terminateArmed = false;
    private long terminateArmedAtMs = 0L;

    private SessionActionsSheetModel(
            TerminalSessionModel session,
            String headerTitle,
            String metadataLine,
            boolean running,
            boolean localSession,
            List<ActionSpec> actions,
            int destructiveDividerIndex) {
        this.session = session;
        this.headerTitle = headerTitle;
        this.metadataLine = metadataLine;
        this.running = running;
        this.localSession = localSession;
        this.actions = Collections.unmodifiableList(actions);
        this.destructiveDividerIndex = destructiveDividerIndex;
    }

    static SessionActionsSheetModel forSession(TerminalSessionModel session, String customName) {
        if (session == null) {
            throw new IllegalArgumentException("session must not be null");
        }
        String defaultTitle =
                VerticalTabDrawerView.stripRedundantUuidSuffix(session.displayTitle());
        String cleanCustom = customName != null ? customName.trim() : "";
        String title = !cleanCustom.isEmpty() ? cleanCustom : defaultTitle;
        boolean isRunning = session.running();
        boolean isLocal = LocalDeviceShellSession.isLocalSessionId(session.sessionId());
        String metadata = buildMetadataLine(session, isRunning);

        List<ActionSpec> list = new ArrayList<>(4);
        list.add(
                new ActionSpec(
                        ActionKind.RENAME,
                        "Rename",
                        isLocal
                                ? "Change session title on this device"
                                : "Change session title across devices",
                        false,
                        MIN_FITTS_TARGET_DP));
        int dividerIdx;
        if (isRunning) {
            if (!isLocal) {
                list.add(
                        new ActionSpec(
                                ActionKind.DETACH,
                                "Detach",
                                "Hide from phone; keep running on workstation",
                                false,
                                MIN_FITTS_TARGET_DP));
            }
            dividerIdx = list.size();
            list.add(
                    new ActionSpec(
                            ActionKind.TERMINATE,
                            "Terminate",
                            isLocal
                                    ? "Stop local shell on this device"
                                    : "Stop process on workstation",
                            true,
                            MIN_FITTS_TARGET_DP));
        } else {
            dividerIdx = list.size();
            list.add(
                    new ActionSpec(
                            ActionKind.REMOVE_EXITED,
                            "Remove exited session",
                            "Clear finished session from drawer",
                            true,
                            MIN_FITTS_TARGET_DP));
        }
        list.add(new ActionSpec(ActionKind.CANCEL, "Cancel", "", false, MIN_FITTS_TARGET_DP));
        return new SessionActionsSheetModel(
                session, title, metadata, isRunning, isLocal, list, dividerIdx);
    }

    static String buildMetadataLine(TerminalSessionModel session, boolean isRunning) {
        String backend = session.backend() != null ? session.backend().trim() : "";
        String cwd = session.cwd() != null ? session.cwd().trim() : "";
        if (isRunning) {
            StringBuilder sb = new StringBuilder("Running");
            if (!backend.isEmpty()) {
                sb.append(" \u00B7 ").append(backend);
            }
            if (!cwd.isEmpty()) {
                sb.append(" \u00B7 ").append(cwd);
            }
            return sb.toString();
        }
        return cwd.isEmpty() ? "Exited" : ("Exited \u00B7 " + cwd);
    }

    TerminalSessionModel session() {
        return session;
    }

    String sessionId() {
        return session.sessionId();
    }

    String headerTitle() {
        return headerTitle;
    }

    String metadataLine() {
        return metadataLine;
    }

    boolean isRunning() {
        return running;
    }

    boolean isLocalSession() {
        return localSession;
    }

    List<ActionSpec> actions() {
        return actions;
    }

    /** Index in {@link #actions()} before which the 1dp safe/destructive divider renders. */
    int destructiveDividerIndex() {
        return destructiveDividerIndex;
    }

    boolean dismissesImeOnOpen() {
        return true;
    }

    boolean launchesNestedDialog() {
        return false;
    }

    static int surfaceColor(boolean isLight) {
        return isLight ? LIGHT_SURFACE_ARGB : DARK_SURFACE_ARGB;
    }

    static int borderColor(boolean isLight) {
        return isLight ? LIGHT_BORDER_ARGB : DARK_BORDER_ARGB;
    }

    static int dividerColor(boolean isLight) {
        return isLight ? LIGHT_DIVIDER_ARGB : DARK_DIVIDER_ARGB;
    }

    static int destructiveTextColor(boolean isLight, boolean armed) {
        if (armed) {
            return DESTRUCTIVE_ARM_TEXT_ARGB;
        }
        return isLight ? DESTRUCTIVE_LIGHT_TEXT_ARGB : DESTRUCTIVE_DARK_TEXT_ARGB;
    }

    static int destructiveFillColor(boolean isLight, boolean armed) {
        if (armed) {
            return DESTRUCTIVE_ARM_FILL_ARGB;
        }
        return isLight
                ? CaliberTerminalComponents.LIGHT_L1_SURFACE
                : CaliberTerminalComponents.DARK_L2_ELEVATED;
    }

    static int destructiveBorderColor(boolean isLight, boolean armed) {
        if (armed) {
            return isLight ? DESTRUCTIVE_ARM_LIGHT_BORDER_ARGB : DESTRUCTIVE_ARM_DARK_BORDER_ARGB;
        }
        return borderColor(isLight);
    }

    static int destructiveAccentBarColor(boolean isLight) {
        return isLight ? DESTRUCTIVE_LIGHT_ACCENT_BAR_ARGB : DESTRUCTIVE_DARK_ACCENT_BAR_ARGB;
    }

    static String terminateTitle(boolean armed) {
        return armed ? "Tap again to terminate" : "Terminate";
    }

    static String terminateSubtitle(boolean armed) {
        return terminateSubtitle(armed, false);
    }

    static String terminateSubtitle(boolean armed, boolean isLocal) {
        if (isLocal) {
            return armed
                    ? "Confirms stopping local shell on this device"
                    : "Stop local shell on this device";
        }
        return armed
                ? "Confirms stopping process on workstation"
                : "Stop process on workstation";
    }

    boolean isTerminateArmed(long nowMs) {
        if (!terminateArmed) {
            return false;
        }
        long elapsed = nowMs - terminateArmedAtMs;
        if (elapsed < 0L || elapsed >= TERMINATE_ARM_TIMEOUT_MS) {
            terminateArmed = false;
            terminateArmedAtMs = 0L;
            return false;
        }
        return true;
    }

    boolean resetArmIfExpired(long nowMs) {
        if (!terminateArmed) {
            return false;
        }
        long elapsed = nowMs - terminateArmedAtMs;
        if (elapsed < 0L || elapsed >= TERMINATE_ARM_TIMEOUT_MS) {
            terminateArmed = false;
            terminateArmedAtMs = 0L;
            return true;
        }
        return false;
    }

    void resetArm() {
        terminateArmed = false;
        terminateArmedAtMs = 0L;
    }

    TerminateTapOutcome onTerminateTap(long nowMs) {
        if (!running) {
            return TerminateTapOutcome.IGNORED_NOT_RUNNING;
        }
        if (isTerminateArmed(nowMs)) {
            resetArm();
            return TerminateTapOutcome.CONFIRMED;
        }
        terminateArmed = true;
        terminateArmedAtMs = nowMs;
        return TerminateTapOutcome.ARMED;
    }

    /**
     * Dispatches a single user tap through the unified single-sheet action contract.
     *
     * @return {@code true} if the action completes and should dismiss the sheet, or {@code false}
     *     if the sheet stays open (e.g. tap 1 of two-tap Terminate arm).
     */
    boolean dispatch(ActionKind kind, long nowMs, ActionSink sink) {
        if (kind == null || sink == null) {
            return false;
        }
        switch (kind) {
            case RENAME:
                resetArm();
                sink.onRename(session);
                return true;
            case DETACH:
                if (!running || localSession) {
                    return false;
                }
                resetArm();
                sink.onDetach(session.sessionId());
                return true;
            case TERMINATE:
                TerminateTapOutcome outcome = onTerminateTap(nowMs);
                if (outcome == TerminateTapOutcome.CONFIRMED) {
                    sink.onTerminate(session.sessionId());
                    return true;
                }
                if (outcome == TerminateTapOutcome.ARMED) {
                    sink.onTerminateArmed();
                }
                return false;
            case REMOVE_EXITED:
                if (running) {
                    return false;
                }
                resetArm();
                sink.onRemoveExited(session.sessionId());
                return true;
            case CANCEL:
                resetArm();
                sink.onCancel();
                return true;
            default:
                return false;
        }
    }
}

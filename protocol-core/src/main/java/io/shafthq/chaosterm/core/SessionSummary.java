package io.shafthq.chaosterm.core;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Immutable summary of a live PTY or tmux-attached terminal session on the workstation.
 */
public final class SessionSummary {
    public static final String STATE_IDLE = "IDLE";
    public static final String STATE_WORKING = "WORKING";
    public static final String STATE_NEEDS_INPUT = "NEEDS_INPUT";
    public static final String STATE_TASK_FINISHED = "TASK_FINISHED";

    private final String sessionId;
    private final String title;
    private final String cwd;
    private final int cols;
    private final int rows;
    private final String backend;
    private final boolean alive;
    private final int exitCode;
    private final String lastLine;
    private final long createdEpochMillis;
    private final String activityState;
    private final String activeCommand;
    private final long outputWatermark;
    private final long exitedAtMs;
    private final boolean customTitleLocked;
    private final int activeSubagentCount;
    private final int hiddenSubagentCount;
    private final List<TerminalAgentStateDetector.SubagentInfo> subagents;
    private final TerminalAgentStateDetector.AgentQuestionPrompt questionPrompt;
    private final String agentKind;

    public SessionSummary(
            String sessionId,
            String title,
            String cwd,
            int cols,
            int rows,
            String backend,
            boolean alive,
            long createdEpochMillis
    ) {
        this(sessionId, title, cwd, cols, rows, backend, alive, 0, "", createdEpochMillis, STATE_IDLE, "",
                0L, 0L, false, 0, 0, Collections.emptyList(), null);
    }

    public SessionSummary(
            String sessionId,
            String title,
            String cwd,
            int cols,
            int rows,
            String backend,
            boolean alive,
            int exitCode,
            String lastLine,
            long createdEpochMillis
    ) {
        this(sessionId, title, cwd, cols, rows, backend, alive, exitCode, lastLine, createdEpochMillis,
                STATE_IDLE, "", 0L, 0L, false, 0, 0, Collections.emptyList(), null);
    }

    public SessionSummary(
            String sessionId,
            String title,
            String cwd,
            int cols,
            int rows,
            String backend,
            boolean alive,
            int exitCode,
            String lastLine,
            long createdEpochMillis,
            String activityState,
            String activeCommand
    ) {
        this(sessionId, title, cwd, cols, rows, backend, alive, exitCode, lastLine, createdEpochMillis,
                activityState, activeCommand, 0L, 0L, false, 0, 0, Collections.emptyList(), null);
    }

    public SessionSummary(
            String sessionId,
            String title,
            String cwd,
            int cols,
            int rows,
            String backend,
            boolean alive,
            int exitCode,
            String lastLine,
            long createdEpochMillis,
            String activityState,
            String activeCommand,
            long outputWatermark,
            long exitedAtMs,
            boolean customTitleLocked
    ) {
        this(sessionId, title, cwd, cols, rows, backend, alive, exitCode, lastLine, createdEpochMillis,
                activityState, activeCommand, outputWatermark, exitedAtMs, customTitleLocked,
                0, 0, Collections.emptyList(), null);
    }

    public SessionSummary(
            String sessionId,
            String title,
            String cwd,
            int cols,
            int rows,
            String backend,
            boolean alive,
            int exitCode,
            String lastLine,
            long createdEpochMillis,
            String activityState,
            String activeCommand,
            long outputWatermark,
            long exitedAtMs,
            boolean customTitleLocked,
            int activeSubagentCount,
            int hiddenSubagentCount,
            List<TerminalAgentStateDetector.SubagentInfo> subagents,
            TerminalAgentStateDetector.AgentQuestionPrompt questionPrompt
    ) {
        this(sessionId, title, cwd, cols, rows, backend, alive, exitCode, lastLine, createdEpochMillis,
                activityState, activeCommand, outputWatermark, exitedAtMs, customTitleLocked,
                activeSubagentCount, hiddenSubagentCount, subagents, questionPrompt, "");
    }

    public SessionSummary(
            String sessionId,
            String title,
            String cwd,
            int cols,
            int rows,
            String backend,
            boolean alive,
            int exitCode,
            String lastLine,
            long createdEpochMillis,
            String activityState,
            String activeCommand,
            long outputWatermark,
            long exitedAtMs,
            boolean customTitleLocked,
            int activeSubagentCount,
            int hiddenSubagentCount,
            List<TerminalAgentStateDetector.SubagentInfo> subagents,
            TerminalAgentStateDetector.AgentQuestionPrompt questionPrompt,
            String agentKind
    ) {
        if (sessionId == null || sessionId.trim().isEmpty()) {
            throw new IllegalArgumentException("SessionSummary id must not be null or blank");
        }
        this.sessionId = sessionId;
        this.title = title == null ? "" : title;
        this.cwd = cwd == null ? "" : cwd;
        this.cols = cols > 0 ? cols : 80;
        this.rows = rows > 0 ? rows : 24;
        this.backend = (backend == null || backend.isEmpty()) ? "PTY" : backend;
        this.alive = alive;
        this.exitCode = exitCode;
        this.lastLine = lastLine == null ? "" : lastLine;
        this.createdEpochMillis = createdEpochMillis;
        this.activityState = (activityState == null || activityState.trim().isEmpty())
                ? STATE_IDLE
                : activityState.trim();
        this.activeCommand = activeCommand == null ? "" : activeCommand;
        this.outputWatermark = Math.max(0L, outputWatermark);
        this.exitedAtMs = Math.max(0L, exitedAtMs);
        this.customTitleLocked = customTitleLocked;
        this.activeSubagentCount = Math.max(0, activeSubagentCount);
        this.hiddenSubagentCount = Math.max(0, hiddenSubagentCount);
        if (subagents == null || subagents.isEmpty()) {
            this.subagents = Collections.emptyList();
        } else {
            List<TerminalAgentStateDetector.SubagentInfo> cleaned = new ArrayList<>(subagents.size());
            for (TerminalAgentStateDetector.SubagentInfo info : subagents) {
                if (info != null) {
                    cleaned.add(info);
                }
            }
            this.subagents = cleaned.isEmpty() ? Collections.emptyList() : Collections.unmodifiableList(new ArrayList<>(cleaned));
        }
        this.questionPrompt = questionPrompt;
        this.agentKind = TerminalAgentStateDetector.AgentKind.fromWireName(agentKind).wireName();
    }

    public String sessionId() { return sessionId; }
    public String id() { return sessionId; }
    public String title() { return title; }
    public String cwd() { return cwd; }
    public int cols() { return cols; }
    public int rows() { return rows; }
    public String backend() { return backend; }
    public boolean alive() { return alive; }
    public boolean running() { return alive; }
    public int exitCode() { return exitCode; }
    public String lastLine() { return lastLine; }
    public long createdEpochMillis() { return createdEpochMillis; }
    public long startedAtMs() { return createdEpochMillis; }
    public String activityState() { return activityState; }
    public String activeCommand() { return activeCommand; }
    public long outputWatermark() { return outputWatermark; }
    public long exitedAtMs() { return exitedAtMs; }
    public boolean customTitleLocked() { return customTitleLocked; }
    public int activeSubagentCount() { return activeSubagentCount; }
    public int hiddenSubagentCount() { return hiddenSubagentCount; }
    public List<TerminalAgentStateDetector.SubagentInfo> subagents() { return subagents; }
    public TerminalAgentStateDetector.AgentQuestionPrompt questionPrompt() { return questionPrompt; }
    public String agentKind() { return agentKind; }

    /** One-line stacked-pane header: title, exit badge, and NEEDS_INPUT when waiting. */
    public String stackedHeader() {
        String name = (title == null || title.trim().isEmpty()) ? sessionId : title.trim();
        String badge;
        if (STATE_NEEDS_INPUT.equals(activityState)) {
            badge = "NEEDS_INPUT";
        } else if (!alive && exitCode != 0) {
            badge = "EXIT " + exitCode;
        } else if (STATE_WORKING.equals(activityState)) {
            badge = "WORKING";
        } else {
            badge = activityState == null ? STATE_IDLE : activityState;
        }
        return name + " · " + badge;
    }

    public WireFrame.SessionSummary toWireSessionSummary() {
        return new WireFrame.SessionSummary(
                sessionId, title, cwd, backend, alive, exitCode, lastLine, createdEpochMillis);
    }

    public static SessionSummary fromWireSessionSummary(WireFrame.SessionSummary wire) {
        Objects.requireNonNull(wire, "wire SessionSummary must not be null");
        return new SessionSummary(
                wire.id(),
                wire.title(),
                wire.cwd(),
                80,
                24,
                wire.backend(),
                wire.running(),
                wire.exitCode(),
                wire.lastLine(),
                wire.startedAtMs());
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof SessionSummary that)) return false;
        return cols == that.cols && rows == that.rows && alive == that.alive
                && exitCode == that.exitCode && createdEpochMillis == that.createdEpochMillis
                && outputWatermark == that.outputWatermark
                && exitedAtMs == that.exitedAtMs
                && customTitleLocked == that.customTitleLocked
                && activeSubagentCount == that.activeSubagentCount
                && hiddenSubagentCount == that.hiddenSubagentCount
                && Objects.equals(sessionId, that.sessionId)
                && Objects.equals(title, that.title)
                && Objects.equals(cwd, that.cwd)
                && Objects.equals(backend, that.backend)
                && Objects.equals(lastLine, that.lastLine)
                && Objects.equals(activityState, that.activityState)
                && Objects.equals(activeCommand, that.activeCommand)
                && Objects.equals(subagents, that.subagents)
                && Objects.equals(questionPrompt, that.questionPrompt)
                && Objects.equals(agentKind, that.agentKind);
    }

    @Override
    public int hashCode() {
        return Objects.hash(
                sessionId, title, cwd, cols, rows, backend, alive, exitCode,
                lastLine, createdEpochMillis, activityState, activeCommand,
                outputWatermark, exitedAtMs, customTitleLocked,
                activeSubagentCount, hiddenSubagentCount, subagents, questionPrompt, agentKind);
    }

    @Override
    public String toString() {
        return "SessionSummary[id=" + sessionId
                + ", title=" + title
                + ", backend=" + backend
                + ", alive=" + alive
                + ", activityState=" + activityState
                + ", activeCommand=" + activeCommand
                + ", agentKind=" + agentKind
                + ", outputWatermark=" + outputWatermark
                + ", exitedAtMs=" + exitedAtMs
                + ", customTitleLocked=" + customTitleLocked
                + ", activeSubagentCount=" + activeSubagentCount
                + ", hiddenSubagentCount=" + hiddenSubagentCount + "]";
    }
}

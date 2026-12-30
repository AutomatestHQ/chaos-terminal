package io.shafthq.chaosterm.android;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Pure JVM-testable synchronized per-session model for ChaosTerminal Line Composer pending
 * attachments. Keeps zero Android framework dependencies so lifecycle transitions and draft
 * composition are verified directly under TestNG.
 */
final class PendingAttachmentTrayState {

    static final int LOCAL_BUFFERED_PROGRESS_CAP_PCT = 90;
    static final int DAEMON_PROGRESS_CAP_PCT = 99;
    static final int VERIFYING_PROGRESS_PCT = 99;

    enum Status {
        UPLOADING,
        READY,
        FAILED
    }

    record PendingAttachment(
            String id,
            String transferId,
            String sessionId,
            String displayName,
            String mimeType,
            long sizeBytes,
            String localUriString,
            Status status,
            int progressPct,
            String remotePath,
            String formattedShellArg,
            boolean fellBackFromCwd,
            boolean stageOnly,
            String errorCode,
            boolean verifying) {

        boolean isSendable() {
            return status == Status.READY
                    && !stageOnly
                    && formattedShellArg != null
                    && !formattedShellArg.trim().isEmpty();
        }
    }

    record SendBatch(
            String composedDraft,
            List<PendingAttachment> consumedItems,
            int skippedStageOnlyCount) {

        boolean hasPayload() {
            return composedDraft != null && !composedDraft.isEmpty();
        }
    }

    private final Map<String, List<PendingAttachment>> bySession = new LinkedHashMap<>();
    private final Map<String, String> idByTransferId = new HashMap<>();
    private final Map<String, String> sessionById = new HashMap<>();
    private long nextIdSeq = 0L;

    synchronized PendingAttachment addUploading(
            String transferId,
            String sessionId,
            String displayName,
            String mimeType,
            long sizeBytes,
            String localUriString,
            boolean stageOnly) {
        if (transferId == null || transferId.trim().isEmpty()) {
            throw new IllegalArgumentException("transferId must be non-empty");
        }
        if (sessionId == null || sessionId.trim().isEmpty()) {
            throw new IllegalArgumentException("sessionId must be non-empty");
        }
        String tid = transferId.trim();
        String sid = sessionId.trim();
        String existingId = idByTransferId.get(tid);
        if (existingId != null) {
            removeById(existingId);
        }
        String id = "att_" + (++nextIdSeq);
        String safeName =
                (displayName == null || displayName.trim().isEmpty())
                        ? "attachment"
                        : displayName.trim();
        String safeMime = normalizeMime(mimeType);
        if (safeMime.isEmpty()) {
            safeMime = "application/octet-stream";
        }
        PendingAttachment item =
                new PendingAttachment(
                        id,
                        tid,
                        sid,
                        safeName,
                        safeMime,
                        sizeBytes >= 0L ? sizeBytes : -1L,
                        localUriString == null ? "" : localUriString,
                        Status.UPLOADING,
                        0,
                        "",
                        "",
                        false,
                        stageOnly,
                        "",
                        false);
        bySession.computeIfAbsent(sid, k -> new ArrayList<>()).add(item);
        idByTransferId.put(tid, id);
        sessionById.put(id, sid);
        return item;
    }

    synchronized boolean updateUploadMetadata(
            String transferId, String displayName, String mimeType, long sizeBytes) {
        if (transferId == null) {
            return false;
        }
        String id = idByTransferId.get(transferId);
        if (id == null) {
            return false;
        }
        String safeName =
                (displayName == null || displayName.trim().isEmpty())
                        ? null
                        : displayName.trim();
        String safeMime = normalizeMime(mimeType);
        return replaceById(
                id,
                cur -> {
                    if (cur.status() != Status.UPLOADING) {
                        return null;
                    }
                    String nextName = safeName != null ? safeName : cur.displayName();
                    String nextMime = !safeMime.isEmpty() ? safeMime : cur.mimeType();
                    long nextBytes = sizeBytes >= 0L ? sizeBytes : cur.sizeBytes();
                    if (nextName.equals(cur.displayName())
                            && nextMime.equals(cur.mimeType())
                            && nextBytes == cur.sizeBytes()) {
                        return null;
                    }
                    return new PendingAttachment(
                            cur.id(),
                            cur.transferId(),
                            cur.sessionId(),
                            nextName,
                            nextMime,
                            nextBytes,
                            cur.localUriString(),
                            cur.status(),
                            cur.progressPct(),
                            cur.remotePath(),
                            cur.formattedShellArg(),
                            cur.fellBackFromCwd(),
                            cur.stageOnly(),
                            cur.errorCode(),
                            cur.verifying());
                });
    }

    synchronized boolean updateProgress(String transferId, int pct) {
        if (transferId == null) {
            return false;
        }
        String id = idByTransferId.get(transferId);
        if (id == null) {
            return false;
        }
        int clamped = Math.max(0, Math.min(100, pct));
        return replaceById(
                id,
                cur -> {
                    if (cur.status() != Status.UPLOADING || cur.progressPct() == clamped) {
                        return null;
                    }
                    return new PendingAttachment(
                            cur.id(),
                            cur.transferId(),
                            cur.sessionId(),
                            cur.displayName(),
                            cur.mimeType(),
                            cur.sizeBytes(),
                            cur.localUriString(),
                            Status.UPLOADING,
                            clamped,
                            cur.remotePath(),
                            cur.formattedShellArg(),
                            cur.fellBackFromCwd(),
                            cur.stageOnly(),
                            cur.errorCode(),
                            cur.verifying());
                });
    }

    synchronized boolean advanceProgressMonotonic(String transferId, int pct) {
        if (transferId == null) {
            return false;
        }
        String id = idByTransferId.get(transferId);
        if (id == null) {
            return false;
        }
        int clamped = Math.max(0, Math.min(DAEMON_PROGRESS_CAP_PCT, pct));
        return replaceById(
                id,
                cur -> {
                    if (cur.status() != Status.UPLOADING || cur.verifying()) {
                        return null;
                    }
                    if (clamped <= cur.progressPct()) {
                        return null;
                    }
                    return new PendingAttachment(
                            cur.id(),
                            cur.transferId(),
                            cur.sessionId(),
                            cur.displayName(),
                            cur.mimeType(),
                            cur.sizeBytes(),
                            cur.localUriString(),
                            Status.UPLOADING,
                            clamped,
                            cur.remotePath(),
                            cur.formattedShellArg(),
                            cur.fellBackFromCwd(),
                            cur.stageOnly(),
                            cur.errorCode(),
                            false);
                });
    }

    synchronized boolean markVerifying(String transferId) {
        if (transferId == null) {
            return false;
        }
        String id = idByTransferId.get(transferId);
        if (id == null) {
            return false;
        }
        return replaceById(
                id,
                cur -> {
                    if (cur.status() != Status.UPLOADING) {
                        return null;
                    }
                    int nextPct = Math.max(cur.progressPct(), VERIFYING_PROGRESS_PCT);
                    if (cur.verifying() && cur.progressPct() == nextPct) {
                        return null;
                    }
                    return new PendingAttachment(
                            cur.id(),
                            cur.transferId(),
                            cur.sessionId(),
                            cur.displayName(),
                            cur.mimeType(),
                            cur.sizeBytes(),
                            cur.localUriString(),
                            Status.UPLOADING,
                            nextPct,
                            cur.remotePath(),
                            cur.formattedShellArg(),
                            cur.fellBackFromCwd(),
                            cur.stageOnly(),
                            cur.errorCode(),
                            true);
                });
    }

    synchronized boolean markCommitted(
            String transferId,
            String remotePath,
            String formattedShellArg,
            boolean fellBackFromCwd,
            boolean stageOnly) {
        if (transferId == null) {
            return false;
        }
        String id = idByTransferId.get(transferId);
        if (id == null) {
            return false;
        }
        String safeRemote = remotePath == null ? "" : remotePath;
        String safeArg = formattedShellArg == null ? "" : formattedShellArg;
        if (!stageOnly && safeArg.trim().isEmpty()) {
            return markFailed(transferId, "MISSING_SHELL_ARG");
        }
        return replaceById(
                id,
                cur -> {
                    if (cur.status() != Status.UPLOADING) {
                        return null;
                    }
                    return new PendingAttachment(
                            cur.id(),
                            cur.transferId(),
                            cur.sessionId(),
                            cur.displayName(),
                            cur.mimeType(),
                            cur.sizeBytes(),
                            cur.localUriString(),
                            Status.READY,
                            100,
                            safeRemote,
                            safeArg,
                            fellBackFromCwd,
                            stageOnly,
                            "",
                            false);
                });
    }

    synchronized PendingAttachment rescueTimedOutCommit(
            String transferId,
            String expectedSessionId,
            String remotePath,
            String formattedShellArg,
            boolean fellBackFromCwd) {
        if (transferId == null
                || expectedSessionId == null
                || expectedSessionId.isEmpty()) {
            return null;
        }
        String id = idByTransferId.get(transferId);
        if (id == null) {
            return null;
        }
        String safeRemote = remotePath == null ? "" : remotePath;
        String safeArg = formattedShellArg == null ? "" : formattedShellArg;
        final PendingAttachment[] rescuedOut = new PendingAttachment[1];
        boolean changed =
                replaceById(
                        id,
                        cur -> {
                            if (cur.status() != Status.FAILED
                                    || !"TIMEOUT".equals(cur.errorCode())
                                    || !expectedSessionId.equals(cur.sessionId())) {
                                return null;
                            }
                            if (!cur.stageOnly() && safeArg.trim().isEmpty()) {
                                return null;
                            }
                            PendingAttachment next =
                                    new PendingAttachment(
                                            cur.id(),
                                            cur.transferId(),
                                            cur.sessionId(),
                                            cur.displayName(),
                                            cur.mimeType(),
                                            cur.sizeBytes(),
                                            cur.localUriString(),
                                            Status.READY,
                                            100,
                                            safeRemote,
                                            safeArg,
                                            fellBackFromCwd,
                                            cur.stageOnly(),
                                            "",
                                            false);
                            rescuedOut[0] = next;
                            return next;
                        });
        return changed ? rescuedOut[0] : null;
    }

    synchronized boolean markFailed(String transferId, String errorCode) {
        if (transferId == null) {
            return false;
        }
        String id = idByTransferId.get(transferId);
        if (id == null) {
            return false;
        }
        String safeErr =
                (errorCode == null || errorCode.trim().isEmpty()) ? "FAILED" : errorCode.trim();
        return replaceById(
                id,
                cur -> {
                    if (cur.status() != Status.UPLOADING) {
                        return null;
                    }
                    return new PendingAttachment(
                            cur.id(),
                            cur.transferId(),
                            cur.sessionId(),
                            cur.displayName(),
                            cur.mimeType(),
                            cur.sizeBytes(),
                            cur.localUriString(),
                            Status.FAILED,
                            cur.progressPct(),
                            cur.remotePath(),
                            cur.formattedShellArg(),
                            cur.fellBackFromCwd(),
                            cur.stageOnly(),
                            safeErr,
                            false);
                });
    }

    synchronized int markAllUploadingFailed(String sessionId, String errorCode) {
        String safeErr =
                (errorCode == null || errorCode.trim().isEmpty())
                        ? "DISCONNECTED"
                        : errorCode.trim();
        int changed = 0;
        if (sessionId == null || sessionId.isEmpty()) {
            for (List<PendingAttachment> list : bySession.values()) {
                changed += failUploadingInList(list, safeErr);
            }
            return changed;
        }
        List<PendingAttachment> list = bySession.get(sessionId);
        return list == null ? 0 : failUploadingInList(list, safeErr);
    }

    synchronized int invalidateTimedOutRescue() {
        int changed = 0;
        for (List<PendingAttachment> list : bySession.values()) {
            for (int i = 0; i < list.size(); i++) {
                PendingAttachment cur = list.get(i);
                if (cur.status() == Status.FAILED && "TIMEOUT".equals(cur.errorCode())) {
                    list.set(
                            i,
                            new PendingAttachment(
                                    cur.id(),
                                    cur.transferId(),
                                    cur.sessionId(),
                                    cur.displayName(),
                                    cur.mimeType(),
                                    cur.sizeBytes(),
                                    cur.localUriString(),
                                    Status.FAILED,
                                    cur.progressPct(),
                                    cur.remotePath(),
                                    cur.formattedShellArg(),
                                    cur.fellBackFromCwd(),
                                    cur.stageOnly(),
                                    "DISCONNECTED",
                                    false));
                    changed++;
                }
            }
        }
        return changed;
    }

    private static int failUploadingInList(List<PendingAttachment> list, String errorCode) {
        int changed = 0;
        for (int i = 0; i < list.size(); i++) {
            PendingAttachment cur = list.get(i);
            if (cur.status() == Status.UPLOADING) {
                list.set(
                        i,
                        new PendingAttachment(
                                cur.id(),
                                cur.transferId(),
                                cur.sessionId(),
                                cur.displayName(),
                                cur.mimeType(),
                                cur.sizeBytes(),
                                cur.localUriString(),
                                Status.FAILED,
                                cur.progressPct(),
                                cur.remotePath(),
                                cur.formattedShellArg(),
                                cur.fellBackFromCwd(),
                                cur.stageOnly(),
                                errorCode,
                                false));
                changed++;
            }
        }
        return changed;
    }

    synchronized PendingAttachment requeueFailedForRetry(
            String id,
            String newTransferId,
            String newDisplayName,
            long newSizeBytes,
            String newMimeType,
            boolean stageOnly) {
        if (id == null) {
            return null;
        }
        if (newTransferId == null || newTransferId.trim().isEmpty()) {
            throw new IllegalArgumentException("newTransferId must be non-empty");
        }
        String sid = sessionById.get(id);
        if (sid == null) {
            return null;
        }
        List<PendingAttachment> list = bySession.get(sid);
        if (list == null) {
            return null;
        }
        String tid = newTransferId.trim();
        String existingForTid = idByTransferId.get(tid);
        if (existingForTid != null && !existingForTid.equals(id)) {
            throw new IllegalArgumentException("newTransferId already bound to another attachment");
        }
        String safeName =
                (newDisplayName == null || newDisplayName.trim().isEmpty())
                        ? null
                        : newDisplayName.trim();
        String safeMime = normalizeMime(newMimeType);
        if (safeMime.isEmpty()) {
            safeMime = "application/octet-stream";
        }
        for (int i = 0; i < list.size(); i++) {
            PendingAttachment cur = list.get(i);
            if (!id.equals(cur.id())) {
                continue;
            }
            if (cur.status() != Status.FAILED) {
                return null;
            }
            idByTransferId.remove(cur.transferId());
            PendingAttachment updated =
                    new PendingAttachment(
                            cur.id(),
                            tid,
                            cur.sessionId(),
                            safeName != null ? safeName : cur.displayName(),
                            safeMime,
                            newSizeBytes >= 0L ? newSizeBytes : -1L,
                            cur.localUriString(),
                            Status.UPLOADING,
                            0,
                            "",
                            "",
                            false,
                            stageOnly,
                            "",
                            false);
            list.set(i, updated);
            idByTransferId.put(tid, id);
            return updated;
        }
        return null;
    }

    synchronized PendingAttachment removeById(String id) {
        if (id == null) {
            return null;
        }
        String sid = sessionById.remove(id);
        if (sid == null) {
            return null;
        }
        List<PendingAttachment> list = bySession.get(sid);
        if (list == null) {
            return null;
        }
        for (int i = 0; i < list.size(); i++) {
            PendingAttachment cur = list.get(i);
            if (id.equals(cur.id())) {
                list.remove(i);
                idByTransferId.remove(cur.transferId());
                if (list.isEmpty()) {
                    bySession.remove(sid);
                }
                return cur;
            }
        }
        return null;
    }

    synchronized List<PendingAttachment> clearSession(String sessionId) {
        if (sessionId == null) {
            return Collections.emptyList();
        }
        List<PendingAttachment> removed = bySession.remove(sessionId);
        if (removed == null || removed.isEmpty()) {
            return Collections.emptyList();
        }
        for (PendingAttachment item : removed) {
            idByTransferId.remove(item.transferId());
            sessionById.remove(item.id());
        }
        return Collections.unmodifiableList(removed);
    }

    synchronized List<PendingAttachment> clearAll() {
        if (bySession.isEmpty()) {
            return Collections.emptyList();
        }
        List<PendingAttachment> removed = new ArrayList<>();
        for (List<PendingAttachment> list : bySession.values()) {
            removed.addAll(list);
        }
        bySession.clear();
        idByTransferId.clear();
        sessionById.clear();
        return Collections.unmodifiableList(removed);
    }

    synchronized PendingAttachment findById(String id) {
        if (id == null) {
            return null;
        }
        String sid = sessionById.get(id);
        if (sid == null) {
            return null;
        }
        List<PendingAttachment> list = bySession.get(sid);
        if (list == null) {
            return null;
        }
        for (PendingAttachment item : list) {
            if (id.equals(item.id())) {
                return item;
            }
        }
        return null;
    }

    synchronized PendingAttachment findByTransferId(String transferId) {
        if (transferId == null) {
            return null;
        }
        String id = idByTransferId.get(transferId);
        return id == null ? null : findById(id);
    }

    synchronized boolean containsTransferId(String transferId) {
        return transferId != null && idByTransferId.containsKey(transferId);
    }

    synchronized List<PendingAttachment> itemsForSession(String sessionId) {
        if (sessionId == null || sessionId.isEmpty()) {
            return Collections.emptyList();
        }
        List<PendingAttachment> list = bySession.get(sessionId);
        if (list == null || list.isEmpty()) {
            return Collections.emptyList();
        }
        return Collections.unmodifiableList(new ArrayList<>(list));
    }

    synchronized int totalCountForSession(String sessionId) {
        if (sessionId == null || sessionId.isEmpty()) {
            return 0;
        }
        List<PendingAttachment> list = bySession.get(sessionId);
        return list == null ? 0 : list.size();
    }

    synchronized int readyCountForSession(String sessionId) {
        if (sessionId == null || sessionId.isEmpty()) {
            return 0;
        }
        List<PendingAttachment> list = bySession.get(sessionId);
        if (list == null) {
            return 0;
        }
        int count = 0;
        for (PendingAttachment item : list) {
            if (item.status() == Status.READY) {
                count++;
            }
        }
        return count;
    }

    synchronized boolean hasUploadingForSession(String sessionId) {
        if (sessionId == null || sessionId.isEmpty()) {
            return false;
        }
        List<PendingAttachment> list = bySession.get(sessionId);
        if (list == null) {
            return false;
        }
        for (PendingAttachment item : list) {
            if (item.status() == Status.UPLOADING) {
                return true;
            }
        }
        return false;
    }

    synchronized String composeSubmissionDraft(String sessionId, String rawDraft) {
        String safeRaw = rawDraft == null ? "" : rawDraft;
        if (sessionId == null || sessionId.isEmpty()) {
            return safeRaw;
        }
        List<PendingAttachment> list = bySession.get(sessionId);
        if (list == null || list.isEmpty()) {
            return safeRaw;
        }
        return combineTokensAndDraft(joinSendableTokens(list), safeRaw);
    }

    synchronized SendBatch consumeReadyAttachmentsForSend(String sessionId, String rawDraft) {
        String safeRaw = rawDraft == null ? "" : rawDraft;
        if (sessionId == null || sessionId.isEmpty()) {
            return new SendBatch(safeRaw, Collections.emptyList(), 0);
        }
        List<PendingAttachment> list = bySession.get(sessionId);
        if (list == null || list.isEmpty()) {
            return new SendBatch(safeRaw, Collections.emptyList(), 0);
        }
        StringBuilder tokens = new StringBuilder();
        List<PendingAttachment> consumed = new ArrayList<>();
        int skippedStageOnly = 0;
        Iterator<PendingAttachment> it = list.iterator();
        while (it.hasNext()) {
            PendingAttachment item = it.next();
            if (item.status() == Status.READY && item.stageOnly()) {
                skippedStageOnly++;
                continue;
            }
            if (!item.isSendable()) {
                continue;
            }
            if (tokens.length() > 0) {
                tokens.append(' ');
            }
            tokens.append(item.formattedShellArg().trim());
            consumed.add(item);
            idByTransferId.remove(item.transferId());
            sessionById.remove(item.id());
            it.remove();
        }
        if (list.isEmpty()) {
            bySession.remove(sessionId);
        }
        String composed = combineTokensAndDraft(tokens.toString(), safeRaw);
        List<PendingAttachment> frozen =
                consumed.isEmpty() ? Collections.emptyList() : Collections.unmodifiableList(consumed);
        return new SendBatch(composed, frozen, skippedStageOnly);
    }

    static String formatBytes(long bytes) {
        if (bytes < 0L) {
            return "Unknown size";
        }
        if (bytes < 1024L) {
            return bytes + " B";
        }
        if (bytes < 1048576L) {
            return String.format(Locale.US, "%.1f KB", bytes / 1024.0);
        }
        if (bytes < 1073741824L) {
            return String.format(Locale.US, "%.1f MB", bytes / 1048576.0);
        }
        return String.format(Locale.US, "%.2f GB", bytes / 1073741824.0);
    }

    static String badgeLabelFor(String mimeType, String displayName) {
        String mime = normalizeMime(mimeType);
        String ext = extensionOf(displayName);
        if (mime.startsWith("image/")
                || ext.equals("png")
                || ext.equals("jpg")
                || ext.equals("jpeg")
                || ext.equals("webp")
                || ext.equals("gif")
                || ext.equals("heic")
                || ext.equals("heif")
                || ext.equals("svg")
                || ext.equals("bmp")) {
            return "IMG";
        }
        if (mime.equals("application/pdf") || ext.equals("pdf")) {
            return "PDF";
        }
        if (mime.equals("application/zip")
                || mime.equals("application/x-zip-compressed")
                || mime.equals("application/gzip")
                || mime.equals("application/x-gzip")
                || mime.equals("application/x-tar")
                || mime.equals("application/x-7z-compressed")
                || mime.equals("application/x-rar-compressed")
                || ext.equals("zip")
                || ext.equals("gz")
                || ext.equals("tgz")
                || ext.equals("tar")
                || ext.equals("7z")
                || ext.equals("rar")
                || ext.equals("bz2")
                || ext.equals("xz")) {
            return "ZIP";
        }
        if (mime.equals("application/json") || mime.equals("text/json") || ext.equals("json")) {
            return "JSON";
        }
        if (mime.startsWith("text/") || TEXT_EXTENSIONS.contains(ext)) {
            return "TXT";
        }
        return "FILE";
    }

    private static final Set<String> TEXT_EXTENSIONS =
            Collections.unmodifiableSet(
                    new HashSet<>(
                            Arrays.asList(
                                    "txt", "md", "log", "csv", "tsv", "xml", "yaml", "yml", "toml",
                                    "ini", "sh", "py", "js", "ts", "java", "kt", "c", "cpp", "h",
                                    "rs", "go")));

    static boolean isImageAttachment(String mimeType, String displayName) {
        String mime = normalizeMime(mimeType);
        if (mime.startsWith("image/") && !mime.equals("image/svg+xml")) {
            return true;
        }
        if (!mime.isEmpty() && !mime.equals("application/octet-stream")) {
            return false;
        }
        String ext = extensionOf(displayName);
        return ext.equals("png")
                || ext.equals("jpg")
                || ext.equals("jpeg")
                || ext.equals("webp")
                || ext.equals("gif")
                || ext.equals("bmp")
                || ext.equals("heic")
                || ext.equals("heif");
    }

    static boolean isTextPreviewable(String mimeType, String displayName) {
        String mime = normalizeMime(mimeType);
        if (mime.startsWith("text/") || mime.equals("application/json") || mime.equals("text/json")) {
            return true;
        }
        if (!mime.isEmpty() && !mime.equals("application/octet-stream")) {
            return false;
        }
        String ext = extensionOf(displayName);
        return ext.equals("json") || TEXT_EXTENSIONS.contains(ext);
    }

    private static String joinSendableTokens(List<PendingAttachment> list) {
        StringBuilder tokens = new StringBuilder();
        for (PendingAttachment item : list) {
            if (!item.isSendable()) {
                continue;
            }
            if (tokens.length() > 0) {
                tokens.append(' ');
            }
            tokens.append(item.formattedShellArg().trim());
        }
        return tokens.toString();
    }

    private static String combineTokensAndDraft(String tokens, String rawDraft) {
        if (tokens.isEmpty()) {
            return rawDraft;
        }
        if (rawDraft.trim().isEmpty()) {
            return tokens;
        }
        return Character.isWhitespace(rawDraft.charAt(0))
                ? (tokens + rawDraft)
                : (tokens + " " + rawDraft);
    }

    private boolean replaceById(String id, Updater updater) {
        String sid = sessionById.get(id);
        if (sid == null) {
            return false;
        }
        List<PendingAttachment> list = bySession.get(sid);
        if (list == null) {
            return false;
        }
        for (int i = 0; i < list.size(); i++) {
            if (!id.equals(list.get(i).id())) {
                continue;
            }
            PendingAttachment next = updater.apply(list.get(i));
            if (next == null) {
                return false;
            }
            list.set(i, next);
            return true;
        }
        return false;
    }

    private static String normalizeMime(String mimeType) {
        if (mimeType == null) {
            return "";
        }
        String norm = mimeType.trim().toLowerCase(Locale.ROOT);
        int sc = norm.indexOf(';');
        return sc >= 0 ? norm.substring(0, sc).trim() : norm;
    }

    private static String extensionOf(String displayName) {
        if (displayName == null) {
            return "";
        }
        String name = displayName.trim();
        int slash = Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\'));
        if (slash >= 0) {
            name = name.substring(slash + 1);
        }
        int dot = name.lastIndexOf('.');
        if (dot <= 0 || dot == name.length() - 1) {
            return "";
        }
        return name.substring(dot + 1).toLowerCase(Locale.ROOT);
    }

    @FunctionalInterface
    private interface Updater {
        PendingAttachment apply(PendingAttachment cur);
    }
}

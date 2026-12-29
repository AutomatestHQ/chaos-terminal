package io.shafthq.chaosterm.android;

import android.app.Activity;
import android.app.Dialog;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import io.shafthq.chaosterm.core.MobileOverlayInspectors;

/**
 * SIGWINCH-free bottom sheet for overlay inspectors and action chips.
 * Hidden when every overlay field is omitted. Never resizes the PTY grid.
 * Chips dispatch over pinned mTLS when a sender is present, otherwise stay local.
 * HUD ticks refresh a showing sheet in place so the daemon overlay-op result stays visible.
 */
public final class OverlayInspectorSheet {

    public interface OverlayOpSender {
        boolean sendOverlayOp(String requestJson);
    }

    private static Activity liveActivity;
    private static ThemePalette livePalette;
    private static OverlayOpSender liveSender;
    private static Dialog liveSheet;
    private static TextView livePreview;
    private static LinearLayout liveChipHost;
    private static TextView liveActionNote;

    private OverlayInspectorSheet() {}

    public static Dialog show(
            Activity activity, ThemePalette palette, MobileOverlayInspectors.Snapshot snapshot) {
        return show(activity, palette, snapshot, null);
    }

    public static Dialog show(
            Activity activity,
            ThemePalette palette,
            MobileOverlayInspectors.Snapshot snapshot,
            OverlayOpSender sender) {
        String body = MobileOverlayInspectors.formatInspectorSheet(snapshot);
        if (activity == null || body.isEmpty()) {
            return null;
        }
        ThemePalette pal = palette == null ? ThemePalette.DARK : palette;
        Dialog sheet = new Dialog(activity);
        LinearLayout card = new LinearLayout(activity);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackgroundColor(pal.bgElevated);
        card.setPadding(32, 32, 32, 32);
        LinearLayout header =
                TerminalUiKit.createModalHeaderRow(
                        activity,
                        pal,
                        "Overlay",
                        pal.textPrimary,
                        "Close overlay inspector",
                        v -> sheet.dismiss());
        TextView preview = new TextView(activity);
        preview.setText(body);
        preview.setTextColor(pal.textMuted);
        preview.setTextIsSelectable(false);
        LinearLayout chipHost = new LinearLayout(activity);
        chipHost.setOrientation(LinearLayout.VERTICAL);
        TextView actionNote = new TextView(activity);
        actionNote.setTextColor(pal.textMuted);
        actionNote.setTextIsSelectable(false);
        card.addView(header);
        card.addView(preview);
        card.addView(chipHost);
        card.addView(actionNote);
        Button close = new Button(activity);
        close.setText("Close");
        close.setOnClickListener(v -> sheet.dismiss());
        card.addView(close);
        sheet.setContentView(TerminalUiKit.wrapBottomSheetCardInScrollView(activity, card));
        TerminalUiKit.styleBottomSheetWindow(sheet);
        if (sheet.getWindow() != null) {
            sheet.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        }
        liveActivity = activity;
        livePalette = pal;
        liveSender = sender;
        liveSheet = sheet;
        livePreview = preview;
        liveChipHost = chipHost;
        liveActionNote = actionNote;
        bindChips(snapshot);
        // Direct callers clear live state on dismiss; MainActivity.showTrackedDialog also chains clearLive.
        sheet.setOnDismissListener(dialog -> clearLive(sheet));
        return sheet;
    }

    public static boolean refresh(
            Dialog sheet, MobileOverlayInspectors.Snapshot snapshot, OverlayOpSender sender) {
        if (sheet == null || sheet != liveSheet || !sheet.isShowing()) {
            return false;
        }
        String body = MobileOverlayInspectors.formatInspectorSheet(snapshot);
        if (body.isEmpty()) {
            sheet.dismiss();
            return false;
        }
        if (livePreview != null) {
            livePreview.setText(body);
        }
        liveSender = sender;
        bindChips(snapshot);
        return true;
    }

    public static boolean emitsSigwinch() {
        return false;
    }

    public static void applyOpResult(String resultJson) {
        TextView note = liveActionNote;
        if (note == null) {
            return;
        }
        note.setText(MobileOverlayInspectors.overlayOpResultNote(resultJson));
    }

    private static void bindChips(MobileOverlayInspectors.Snapshot snapshot) {
        LinearLayout chipHost = liveChipHost;
        Activity activity = liveActivity;
        ThemePalette pal = livePalette == null ? ThemePalette.DARK : livePalette;
        TextView actionNote = liveActionNote;
        if (chipHost == null || activity == null || actionNote == null) {
            return;
        }
        chipHost.removeAllViews();
        addAction(
                activity, chipHost, pal, actionNote, "CHILD-STOP",
                MobileOverlayInspectors.childCancelRequest(snapshot),
                MobileOverlayInspectors.OP_CHILD_CANCEL);
        addAction(
                activity, chipHost, pal, actionNote, "SHADOW-RESTORE",
                MobileOverlayInspectors.shadowRestoreRequest(snapshot),
                MobileOverlayInspectors.OP_SHADOW_RESTORE);
        addAction(
                activity, chipHost, pal, actionNote, "RECOMPILE",
                MobileOverlayInspectors.memfsRecompileRequest(snapshot),
                MobileOverlayInspectors.OP_MEMFS_RECOMPILE);
        addAction(
                activity, chipHost, pal, actionNote, "LOOP-HALT",
                MobileOverlayInspectors.loopHaltRequest(snapshot),
                MobileOverlayInspectors.OP_LOOP_HALT);
    }

    private static void addAction(
            Activity activity,
            LinearLayout card,
            ThemePalette pal,
            TextView actionNote,
            String label,
            String request,
            String op) {
        if (request == null || request.isEmpty()) {
            return;
        }
        Button chip = new Button(activity);
        chip.setText(label);
        chip.setTextColor(pal.textPrimary);
        chip.setOnClickListener(
                v -> {
                    OverlayOpSender sender = liveSender;
                    if (MobileOverlayInspectors.overlayActionsDispatch()
                            && sender != null
                            && sender.sendOverlayOp(request)) {
                        actionNote.setText(MobileOverlayInspectors.overlayOpSentNote(op));
                        return;
                    }
                    actionNote.setText(MobileOverlayInspectors.failClosedActionNote(op));
                });
        card.addView(chip);
    }

    static void clearLive(Dialog sheet) {
        if (liveSheet != sheet) {
            return;
        }
        liveActivity = null;
        livePalette = null;
        liveSender = null;
        liveSheet = null;
        livePreview = null;
        liveChipHost = null;
        liveActionNote = null;
    }
}

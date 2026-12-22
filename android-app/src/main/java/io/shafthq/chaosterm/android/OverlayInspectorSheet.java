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
 */
public final class OverlayInspectorSheet {

    public interface OverlayOpSender {
        boolean sendOverlayOp(String requestJson);
    }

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
        TextView title = new TextView(activity);
        title.setText("Overlay");
        title.setTextColor(pal.textPrimary);
        TextView preview = new TextView(activity);
        preview.setText(body);
        preview.setTextColor(pal.textMuted);
        preview.setTextIsSelectable(true);
        TextView actionNote = new TextView(activity);
        actionNote.setTextColor(pal.textMuted);
        actionNote.setTextIsSelectable(true);
        card.addView(title);
        card.addView(preview);
        addAction(
                activity, card, pal, actionNote, sender, "CHILD-STOP",
                MobileOverlayInspectors.childCancelRequest(snapshot),
                MobileOverlayInspectors.OP_CHILD_CANCEL);
        addAction(
                activity, card, pal, actionNote, sender, "SHADOW-RESTORE",
                MobileOverlayInspectors.shadowRestoreRequest(snapshot),
                MobileOverlayInspectors.OP_SHADOW_RESTORE);
        addAction(
                activity, card, pal, actionNote, sender, "RECOMPILE",
                MobileOverlayInspectors.memfsRecompileRequest(snapshot),
                MobileOverlayInspectors.OP_MEMFS_RECOMPILE);
        addAction(
                activity, card, pal, actionNote, sender, "LOOP-HALT",
                MobileOverlayInspectors.loopHaltRequest(snapshot),
                MobileOverlayInspectors.OP_LOOP_HALT);
        card.addView(actionNote);
        liveActionNote = actionNote;
        Button close = new Button(activity);
        close.setText("Close");
        close.setOnClickListener(v -> sheet.dismiss());
        card.addView(close);
        sheet.setContentView(TerminalUiKit.wrapBottomSheetCardInScrollView(activity, card));
        TerminalUiKit.styleBottomSheetWindow(sheet);
        if (sheet.getWindow() != null) {
            sheet.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        }
        return sheet;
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

    private static void addAction(
            Activity activity,
            LinearLayout card,
            ThemePalette pal,
            TextView actionNote,
            OverlayOpSender sender,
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
}

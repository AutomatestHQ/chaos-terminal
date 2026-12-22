package io.shafthq.chaosterm.android;

import android.app.Activity;
import android.app.Dialog;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import io.shafthq.chaosterm.core.MobileOverlayInspectors;

/**
 * SIGWINCH-free bottom sheet for overlay inspectors and fail-closed action chips.
 * Hidden when every overlay field is omitted. Never resizes the PTY grid.
 * Action chips stay local until a live handler is published.
 */
public final class OverlayInspectorSheet {

    private OverlayInspectorSheet() {}

    public static Dialog show(
            Activity activity, ThemePalette palette, MobileOverlayInspectors.Snapshot snapshot) {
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
        addFailClosedAction(
                activity, card, pal, actionNote, "CHILD-STOP",
                MobileOverlayInspectors.childCancelRequest(snapshot),
                MobileOverlayInspectors.OP_CHILD_CANCEL);
        addFailClosedAction(
                activity, card, pal, actionNote, "SHADOW-RESTORE",
                MobileOverlayInspectors.shadowRestoreRequest(snapshot),
                MobileOverlayInspectors.OP_SHADOW_RESTORE);
        addFailClosedAction(
                activity, card, pal, actionNote, "RECOMPILE",
                MobileOverlayInspectors.memfsRecompileRequest(snapshot),
                MobileOverlayInspectors.OP_MEMFS_RECOMPILE);
        addFailClosedAction(
                activity, card, pal, actionNote, "LOOP-HALT",
                MobileOverlayInspectors.loopHaltRequest(snapshot),
                MobileOverlayInspectors.OP_LOOP_HALT);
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
        return sheet;
    }

    public static boolean emitsSigwinch() {
        return false;
    }

    private static void addFailClosedAction(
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
                    if (MobileOverlayInspectors.overlayActionsDispatch()) {
                        actionNote.setText("");
                        return;
                    }
                    actionNote.setText(MobileOverlayInspectors.failClosedActionNote(op));
                });
        card.addView(chip);
    }
}

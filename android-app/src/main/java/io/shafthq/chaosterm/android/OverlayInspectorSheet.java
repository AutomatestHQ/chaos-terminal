package io.shafthq.chaosterm.android;

import android.app.Activity;
import android.app.Dialog;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import io.shafthq.chaosterm.core.MobileOverlayInspectors;

/**
 * SIGWINCH-free bottom sheet for the already-capped 2000-char overlay preview.
 * Hidden when {@code diff_state} is omitted. Never resizes the PTY grid.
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
        title.setText("Step diff");
        title.setTextColor(pal.textPrimary);
        TextView preview = new TextView(activity);
        preview.setText(body);
        preview.setTextColor(pal.textMuted);
        preview.setTextIsSelectable(true);
        Button close = new Button(activity);
        close.setText("Close");
        close.setOnClickListener(v -> sheet.dismiss());
        card.addView(title);
        card.addView(preview);
        card.addView(close);
        sheet.setContentView(TerminalUiKit.wrapBottomSheetCardInScrollView(activity, card));
        TerminalUiKit.styleBottomSheetWindow(sheet);
        if (sheet.getWindow() != null) {
            sheet.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        }
        sheet.show();
        return sheet;
    }

    public static boolean emitsSigwinch() {
        return false;
    }
}

package io.shafthq.chaosterm.android;

import android.app.Activity;
import android.app.Dialog;
import android.graphics.drawable.GradientDrawable;
import android.util.TypedValue;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import io.shafthq.chaosterm.core.CompanionHudAlerts;
import io.shafthq.chaosterm.core.MobileOverlayInspectors;

/**
 * SIGWINCH-free bottom sheet for overlay inspectors, MCP policy details, and action chips.
 * Hidden when every overlay field and MCP policy inspector is omitted. Never resizes the PTY grid.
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
    private static CompanionHudAlerts.Snapshot liveCompanionSnapshot;
    private static Runnable liveOnDismissMcpUnpinned;
    private static Dialog liveSheet;
    private static TextView livePreview;
    private static TextView liveMcpSection;
    private static LinearLayout liveMcpHost;
    private static LinearLayout liveChipHost;
    private static TextView liveActionNote;

    private OverlayInspectorSheet() {}

    public static Dialog show(
            Activity activity, ThemePalette palette, MobileOverlayInspectors.Snapshot snapshot) {
        return show(activity, palette, snapshot, null, null, null);
    }

    public static Dialog show(
            Activity activity,
            ThemePalette palette,
            MobileOverlayInspectors.Snapshot snapshot,
            OverlayOpSender sender) {
        return show(activity, palette, snapshot, null, sender, null);
    }

    public static Dialog show(
            Activity activity,
            ThemePalette palette,
            MobileOverlayInspectors.Snapshot snapshot,
            CompanionHudAlerts.Snapshot companionSnapshot,
            OverlayOpSender sender,
            Runnable onDismissMcpUnpinned) {
        String body = MobileOverlayInspectors.formatInspectorSheet(snapshot);
        String mcpBody = CompanionHudAlerts.formatMcpUnpinnedInspector(companionSnapshot);
        if (activity == null || (body.isEmpty() && mcpBody.isEmpty())) {
            return null;
        }
        ThemePalette pal = palette == null ? ThemePalette.DARK : palette;
        Dialog sheet = new Dialog(activity);
        LinearLayout card = new LinearLayout(activity);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackgroundColor(pal.bgElevated);
        int pad = TerminalUiKit.dp(activity, 16);
        card.setPadding(pad, pad, pad, pad);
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
        preview.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        preview.setTextIsSelectable(false);
        preview.setVisibility(body.isEmpty() ? View.GONE : View.VISIBLE);
        LinearLayout mcpHost = new LinearLayout(activity);
        mcpHost.setOrientation(LinearLayout.VERTICAL);
        TextView mcpSection = new TextView(activity);
        mcpSection.setTextColor(pal.textMuted);
        mcpSection.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        mcpSection.setTextIsSelectable(false);
        LinearLayout chipHost = new LinearLayout(activity);
        chipHost.setOrientation(LinearLayout.VERTICAL);
        TextView actionNote = new TextView(activity);
        actionNote.setTextColor(pal.textMuted);
        actionNote.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        actionNote.setTextIsSelectable(false);
        card.addView(header);
        card.addView(preview);
        card.addView(mcpHost);
        card.addView(chipHost);
        card.addView(actionNote);
        Button close = new Button(activity);
        close.setText("Close");
        close.setTextColor(pal.textPrimary);
        close.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        int minTouch = TerminalUiKit.dp(activity, TerminalUiKit.MIN_TOUCH_TARGET_DP);
        close.setMinHeight(minTouch);
        close.setMinimumHeight(minTouch);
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
        liveCompanionSnapshot = companionSnapshot;
        liveOnDismissMcpUnpinned = onDismissMcpUnpinned;
        liveSheet = sheet;
        livePreview = preview;
        liveMcpSection = mcpSection;
        liveMcpHost = mcpHost;
        liveChipHost = chipHost;
        liveActionNote = actionNote;
        bindMcpSection(companionSnapshot);
        bindChips(snapshot);
        // Direct callers clear live state on dismiss; MainActivity.showTrackedDialog also chains clearLive.
        sheet.setOnDismissListener(dialog -> clearLive(sheet));
        return sheet;
    }

    public static boolean refresh(
            Dialog sheet, MobileOverlayInspectors.Snapshot snapshot, OverlayOpSender sender) {
        return refresh(sheet, snapshot, liveCompanionSnapshot, sender, liveOnDismissMcpUnpinned);
    }

    public static boolean refresh(
            Dialog sheet,
            MobileOverlayInspectors.Snapshot snapshot,
            CompanionHudAlerts.Snapshot companionSnapshot,
            OverlayOpSender sender,
            Runnable onDismissMcpUnpinned) {
        if (sheet == null || sheet != liveSheet || !sheet.isShowing()) {
            return false;
        }
        String body = MobileOverlayInspectors.formatInspectorSheet(snapshot);
        String mcpBody = CompanionHudAlerts.formatMcpUnpinnedInspector(companionSnapshot);
        if (body.isEmpty() && mcpBody.isEmpty()) {
            sheet.dismiss();
            return false;
        }
        if (livePreview != null) {
            livePreview.setText(body);
            livePreview.setVisibility(body.isEmpty() ? View.GONE : View.VISIBLE);
        }
        liveSender = sender;
        liveCompanionSnapshot = companionSnapshot;
        liveOnDismissMcpUnpinned = onDismissMcpUnpinned;
        bindMcpSection(companionSnapshot);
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

    private static void bindMcpSection(CompanionHudAlerts.Snapshot companionSnapshot) {
        LinearLayout mcpHost = liveMcpHost;
        TextView mcpSection = liveMcpSection;
        Activity activity = liveActivity;
        ThemePalette pal = livePalette == null ? ThemePalette.DARK : livePalette;
        if (mcpHost == null || mcpSection == null || activity == null) {
            return;
        }
        mcpHost.removeAllViews();
        String mcpBody = CompanionHudAlerts.formatMcpUnpinnedInspector(companionSnapshot);
        if (mcpBody.isEmpty()) {
            return;
        }
        LinearLayout box = new LinearLayout(activity);
        box.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable bg = new GradientDrawable();
        bg.setShape(GradientDrawable.RECTANGLE);
        bg.setCornerRadius(TerminalUiKit.dp(activity, 10));
        bg.setColor(pal.amberTint);
        bg.setStroke(Math.max(1, TerminalUiKit.dp(activity, 1)), pal.amber);
        box.setBackground(bg);
        int pad = TerminalUiKit.dp(activity, 12);
        box.setPadding(pad, pad, pad, pad);
        TextView title = new TextView(activity);
        title.setText(CompanionHudAlerts.PILL_MCP_UNPINNED);
        title.setTextColor(pal.amber);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        title.setTextIsSelectable(false);
        box.addView(title);
        String detailsBody = CompanionHudAlerts.formatMcpUnpinnedDetails(companionSnapshot);
        mcpSection.setText(detailsBody.isEmpty() ? mcpBody : detailsBody);
        mcpSection.setTextColor(pal.textPrimary);
        mcpSection.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        int topGap = TerminalUiKit.dp(activity, 4);
        mcpSection.setPadding(0, topGap, 0, topGap);
        if (mcpSection.getParent() instanceof android.view.ViewGroup parent) {
            parent.removeView(mcpSection);
        }
        box.addView(mcpSection);
        Button dismissMcp = new Button(activity);
        boolean isHostScope =
                CompanionHudAlerts.SCOPE_HOST.equals(
                        companionSnapshot == null ? "" : companionSnapshot.mcpPolicyScope());
        dismissMcp.setText(isHostScope ? "Dismiss" : "Dismiss (this session)");
        dismissMcp.setAllCaps(false);
        dismissMcp.setTextColor(pal.textPrimary);
        dismissMcp.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        GradientDrawable btnBg = new GradientDrawable();
        btnBg.setShape(GradientDrawable.RECTANGLE);
        btnBg.setCornerRadius(TerminalUiKit.dp(activity, 8));
        btnBg.setColor(pal.rawCyanTint);
        btnBg.setStroke(Math.max(1, TerminalUiKit.dp(activity, 1)), pal.border);
        dismissMcp.setBackground(btnBg);
        int minTouch = TerminalUiKit.dp(activity, TerminalUiKit.MIN_TOUCH_TARGET_DP);
        dismissMcp.setMinHeight(minTouch);
        dismissMcp.setMinimumHeight(minTouch);
        final Runnable capturedDismiss = liveOnDismissMcpUnpinned;
        final Dialog capturedSheet = liveSheet;
        dismissMcp.setOnClickListener(
                v -> {
                    if (capturedDismiss != null) {
                        capturedDismiss.run();
                    } else if (capturedSheet != null && capturedSheet.isShowing()) {
                        capturedSheet.dismiss();
                    }
                });
        LinearLayout.LayoutParams btnLp =
                new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT);
        btnLp.topMargin = TerminalUiKit.dp(activity, 8);
        box.addView(dismissMcp, btnLp);
        LinearLayout.LayoutParams boxLp =
                new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT);
        boxLp.bottomMargin = TerminalUiKit.dp(activity, 8);
        mcpHost.addView(box, boxLp);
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
        liveCompanionSnapshot = null;
        liveOnDismissMcpUnpinned = null;
        liveSheet = null;
        livePreview = null;
        liveMcpSection = null;
        liveMcpHost = null;
        liveChipHost = null;
        liveActionNote = null;
    }
}

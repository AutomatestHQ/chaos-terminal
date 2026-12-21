package io.shafthq.chaosterm.android;

import android.app.Activity;
import android.app.Dialog;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import io.shafthq.chaosterm.core.AguiInterruptEnvelope;
import io.shafthq.chaosterm.core.LeaseStepSummaryFormatter;

/**
 * AG-UI interrupt Approve/Reject sheet. Reuses TerminalUiKit bottom-sheet framing, FLAG_SECURE, and
 * {@link PhysicalTouchApprovalGuard}.
 */
public final class AguiInterruptApprovalSheet {

    public interface DecisionSink {
        void onDecision(AguiInterruptEnvelope.Interrupt interrupt, String decision);
    }

    private AguiInterruptApprovalSheet() {}

    public static ThemePalette paletteFor(boolean light) {
        return light ? ThemePalette.LIGHT : ThemePalette.DARK;
    }

    public static boolean usesSecureFlag() {
        return true;
    }

    private static Dialog openSheet;

    public static void dismissOpen() {
        Dialog sheet = openSheet;
        openSheet = null;
        if (sheet != null && sheet.isShowing()) {
            sheet.dismiss();
        }
    }

    public static Dialog show(
            Activity activity,
            ThemePalette palette,
            AguiInterruptEnvelope.Interrupt interrupt,
            DecisionSink sink) {
        ThemePalette pal = palette == null ? ThemePalette.DARK : palette;
        Dialog sheet = new Dialog(activity);
        LinearLayout card = new LinearLayout(activity);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackgroundColor(pal.bgElevated);
        card.setPadding(32, 32, 32, 32);
        TextView title = new TextView(activity);
        title.setText("Approval required");
        title.setTextColor(pal.textPrimary);
        final LeaseStepSummaryFormatter.Summary summary =
                LeaseStepSummaryFormatter.fromInterrupt(interrupt);
        TextView body = new TextView(activity);
        body.setText(
                interrupt.runId()
                        + " / "
                        + interrupt.interruptId()
                        + "\n"
                        + summary.preview());
        body.setTextColor(pal.textMuted);
        final TextView fullArgv = new TextView(activity);
        fullArgv.setText(summary.fullArgv());
        fullArgv.setTextColor(pal.textPrimary);
        fullArgv.setVisibility(TextView.GONE);
        Button expand = new Button(activity);
        expand.setText("Show full argv");
        expand.setOnClickListener(
                v -> fullArgv.setVisibility(
                        fullArgv.getVisibility() == TextView.VISIBLE
                                ? TextView.GONE
                                : TextView.VISIBLE));
        Button approve = new Button(activity);
        approve.setText("Approve");
        Button reject = new Button(activity);
        reject.setText("Reject");
        PhysicalTouchApprovalGuard.apply(approve);
        PhysicalTouchApprovalGuard.apply(reject);
        approve.setOnTouchListener((v, e) -> !PhysicalTouchApprovalGuard.accept(e));
        reject.setOnTouchListener((v, e) -> !PhysicalTouchApprovalGuard.accept(e));
        approve.setOnClickListener(
                v -> {
                    if (sink != null) {
                        sink.onDecision(interrupt, AguiInterruptEnvelope.DECISION_APPROVE);
                    }
                    sheet.dismiss();
                });
        reject.setOnClickListener(
                v -> {
                    if (sink != null) {
                        sink.onDecision(interrupt, AguiInterruptEnvelope.DECISION_REJECT);
                    }
                    sheet.dismiss();
                });
        card.addView(title);
        card.addView(body);
        card.addView(expand);
        card.addView(fullArgv);
        card.addView(approve);
        card.addView(reject);
        sheet.setContentView(TerminalUiKit.wrapBottomSheetCardInScrollView(activity, card));
        TerminalUiKit.styleBottomSheetWindow(sheet);
        if (sheet.getWindow() != null) {
            sheet.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        }
        openSheet = sheet;
        sheet.setOnDismissListener(d -> {
            if (openSheet == sheet) {
                openSheet = null;
            }
        });
        sheet.show();
        return sheet;
    }
}

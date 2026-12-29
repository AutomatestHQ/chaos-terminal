package io.shafthq.chaosterm.android;

import android.app.Activity;
import android.app.Dialog;
import android.graphics.Typeface;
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

    public static boolean emitsSigwinch() {
        return false;
    }

    public static boolean verifyInterruptDigest(AguiInterruptEnvelope.Interrupt interrupt) {
        return LeaseStepSummaryFormatter.verifyPayloadDigest(interrupt);
    }

    public static boolean isApprovable(AguiInterruptEnvelope.Interrupt interrupt) {
        return LeaseStepSummaryFormatter.isApprovable(interrupt);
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
        dismissOpen();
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
                        "Approval required",
                        pal.textPrimary,
                        "Close approval sheet",
                        v -> sheet.dismiss());
        final LeaseStepSummaryFormatter.Summary summary =
                LeaseStepSummaryFormatter.fromInterrupt(interrupt);
        final boolean digestVerified = verifyInterruptDigest(interrupt);
        final boolean canApprove = digestVerified && summary.approvable();
        final String verifiedDigestHex =
                (interrupt != null && interrupt.payloadSha256() != null)
                        ? interrupt.payloadSha256().trim()
                        : "";
        final String runIdLabel =
                (interrupt != null && interrupt.runId() != null) ? interrupt.runId() : "";
        final String interruptIdLabel =
                (interrupt != null && interrupt.interruptId() != null) ? interrupt.interruptId() : "";
        TextView body = new TextView(activity);
        body.setText(
                runIdLabel
                        + " / "
                        + interruptIdLabel
                        + "\n"
                        + summary.preview());
        body.setTextColor(pal.textMuted);
        TextView digestBadge = new TextView(activity);
        digestBadge.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        String badgeText;
        if (!digestVerified) {
            badgeText = "SHA-256 digest mismatch — approval disabled";
        } else if (!summary.approvable()) {
            badgeText = "Ambiguous or truncated payload — approval disabled";
        } else {
            badgeText = "SHA-256 verified · " + verifiedDigestHex;
        }
        digestBadge.setText(badgeText);
        digestBadge.setTextColor(canApprove ? pal.emerald : pal.red);
        final TextView fullArgv = new TextView(activity);
        fullArgv.setTypeface(Typeface.MONOSPACE);
        fullArgv.setEllipsize(null);
        fullArgv.setText(summary.fullArgv());
        fullArgv.setTextColor(pal.textPrimary);
        fullArgv.setVisibility(TextView.VISIBLE);
        final Button expand = new Button(activity);
        expand.setText("Hide full argv");
        expand.setOnClickListener(
                v -> {
                    boolean showing = fullArgv.getVisibility() == TextView.VISIBLE;
                    fullArgv.setVisibility(showing ? TextView.GONE : TextView.VISIBLE);
                    expand.setText(showing ? "Show full argv" : "Hide full argv");
                });
        Button approve = new Button(activity);
        approve.setText("Approve");
        approve.setEnabled(canApprove);
        Button reject = new Button(activity);
        reject.setText("Reject");
        PhysicalTouchApprovalGuard.apply(approve);
        PhysicalTouchApprovalGuard.apply(reject);
        approve.setOnTouchListener((v, e) -> !PhysicalTouchApprovalGuard.accept(e));
        reject.setOnTouchListener((v, e) -> !PhysicalTouchApprovalGuard.accept(e));
        approve.setOnClickListener(
                v -> {
                    if (!canApprove) {
                        return;
                    }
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
        card.addView(header);
        card.addView(body);
        card.addView(digestBadge);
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

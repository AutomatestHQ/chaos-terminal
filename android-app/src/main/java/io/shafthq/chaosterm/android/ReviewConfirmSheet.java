package io.shafthq.chaosterm.android;

import android.app.Activity;
import android.app.Dialog;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import io.shafthq.chaosterm.core.DeepLinkReviewUriValidator;

/**
 * Hardware-touch Review Confirm sheet for {@code chaosterm://review/<review_id>}. Reuses
 * {@link PhysicalApprovalCrypto} and {@link PhysicalTouchApprovalGuard}.
 */
public final class ReviewConfirmSheet {

    public static final long COUNTDOWN_MS = 300_000L;

    public interface ConfirmSink {
        void onConfirmed(DeepLinkReviewUriValidator.ReviewLink link, String signedConfirmJson);
    }

    private ReviewConfirmSheet() {}

    public static long remainingMs(long openedAtMs, long nowMs) {
        long elapsed = Math.max(0L, nowMs - openedAtMs);
        return Math.max(0L, COUNTDOWN_MS - elapsed);
    }

    public static Dialog show(
            Activity activity,
            ThemePalette palette,
            DeepLinkReviewUriValidator.ReviewLink link,
            ConfirmSink sink) {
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
                        "Reviewing",
                        pal.textPrimary,
                        "Close review confirmation",
                        v -> sheet.dismiss());
        TextView body = new TextView(activity);
        body.setText(link.reviewId());
        body.setTextColor(pal.textMuted);
        Button confirm = new Button(activity);
        confirm.setText("Confirm");
        PhysicalTouchApprovalGuard.apply(confirm);
        confirm.setOnTouchListener((v, e) -> !PhysicalTouchApprovalGuard.accept(e));
        confirm.setOnClickListener(
                v -> {
                    String wire = "";
                    try {
                        String nonce = link.nonce().isEmpty() ? "reviewnonce" : link.nonce();
                        long expiresAt = System.currentTimeMillis() + COUNTDOWN_MS;
                        io.shafthq.chaosterm.core.AguiInterruptEnvelope.Resume unsigned =
                                new io.shafthq.chaosterm.core.AguiInterruptEnvelope.Resume(
                                        "review",
                                        link.reviewId(),
                                        link.reviewId(),
                                        "0000000000000000000000000000000000000000000000000000000000000000",
                                        "approve",
                                        "single",
                                        nonce,
                                        expiresAt,
                                        "ES256",
                                        "");
                        String sig = PhysicalApprovalCrypto.signResumeHex(unsigned);
                        wire =
                                io.shafthq.chaosterm.core.AguiInterruptEnvelope.wireResumeJson(
                                        new io.shafthq.chaosterm.core.AguiInterruptEnvelope.Resume(
                                                unsigned.tenantId(),
                                                unsigned.runId(),
                                                unsigned.interruptId(),
                                                unsigned.payloadSha256(),
                                                unsigned.decision(),
                                                unsigned.batchLeaseScope(),
                                                unsigned.nonce(),
                                                unsigned.expiresAtEpochMs(),
                                                unsigned.alg(),
                                                sig));
                    } catch (Exception ignored) {
                        wire = "";
                    }
                    if (sink != null) {
                        sink.onConfirmed(link, wire);
                    }
                    sheet.dismiss();
                });
        card.addView(header);
        card.addView(body);
        card.addView(confirm);
        sheet.setContentView(TerminalUiKit.wrapBottomSheetCardInScrollView(activity, card));
        TerminalUiKit.styleBottomSheetWindow(sheet);
        if (sheet.getWindow() != null) {
            sheet.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        }
        sheet.show();
        return sheet;
    }
}

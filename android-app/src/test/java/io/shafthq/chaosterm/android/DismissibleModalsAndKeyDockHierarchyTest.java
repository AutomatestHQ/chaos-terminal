package io.shafthq.chaosterm.android;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.regex.Pattern;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Pure-JVM TestNG regression suite verifying Cycle 3 (#293):
 * - Every composer/preview/copy/approval/settings modal exposes an explicit "✕" Close/Dismiss
 *   button (>= 40dp, wired to dismiss, with meaningful contentDescription).
 * - Calm obsidian pressed-state ripples via View.setForeground (never clobbering GradientDrawable
 *   backgrounds) across key dock, composer controls, and attachment tray chips.
 * - Preserved tap-to-retry upload flow and Cellular Fast (>2 MB) image-quality toggle.
 */
public final class DismissibleModalsAndKeyDockHierarchyTest {

    @Test
    public void testSharedModalHeaderAndPressedRippleHelpers() throws Exception {
        String uiKit = stripComments(readMain("TerminalUiKit.java"));
        Assertions.assertThat(TerminalUiKit.MIN_TOUCH_TARGET_DP >= 48).isTrue();

        String rippleFn =
                extractBracedBlock(
                        uiKit,
                        "static void applyPressedRipple(\n"
                                + "            View view, ThemePalette palette, int radiusPx, int horizInsetPx, int vertInsetPx)");
        Assertions.assertThat(rippleFn.contains("view.setForeground(")).isTrue();
        Assertions.assertThat(rippleFn.contains("new RippleDrawable(")).isTrue();
        Assertions.assertThat(rippleFn.contains("pal.isLight ? 0x1F0F172A : 0x26FFFFFF")).isTrue();
        Assertions.assertThat(rippleFn.contains("view.setBackground(")).isFalse();
        Assertions.assertThat(rippleFn.contains("if (radiusPx < 0)")).isTrue();
        Assertions.assertThat(rippleFn.contains("mask.setShape(GradientDrawable.OVAL)")).isTrue();

        String headerFn =
                extractBracedBlock(
                        uiKit,
                        "static LinearLayout createModalHeaderRow(");
        Assertions.assertThat(headerFn.contains("createTopBarIconButton(context, \"✕\", pal.textMuted, closeContentDesc)")).isTrue();
        Assertions.assertThat(headerFn.contains("int btnSize = dp(context, MIN_TOUCH_TARGET_DP);")).isTrue();
        Assertions.assertThat(headerFn.contains("new LinearLayout.LayoutParams(btnSize, btnSize)")).isTrue();
        Assertions.assertThat(headerFn.contains("closeBtn.setClickable(true);")).isTrue();
        Assertions.assertThat(headerFn.contains("closeBtn.setFocusable(true);")).isTrue();
        Assertions.assertThat(headerFn.contains("applyPressedRipple(closeBtn, pal, dp(context, 12));")).isTrue();
        Assertions.assertThat(headerFn.contains("closeBtn.setOnClickListener(onClose);")).isTrue();
        Assertions.assertThat(headerFn.contains("title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);")).isTrue();

        String bannerBtn = extractBracedBlock(uiKit, "static TextView createCompactBannerButton(");
        String toolbarBtn = extractBracedBlock(uiKit, "static TextView createToolbarKeyButton(");
        String toolbarIconBtn = extractBracedBlock(uiKit, "static ImageView createToolbarIconKeyButton(");
        Assertions.assertThat(bannerBtn.contains("setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)")).isTrue();
        Assertions.assertThat(toolbarBtn.contains("setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)")).isTrue();
        Assertions.assertThat(toolbarBtn.contains("applyPressedRipple(btn, pal, dp(context, 12));")).isTrue();
        Assertions.assertThat(toolbarIconBtn.contains("applyPressedRipple(btn, pal, dp(context, 12));")).isTrue();
    }

    @Test
    public void testAllApprovalInspectorReviewAndCopySheetsExposeExplicitCloseButton()
            throws Exception {
        String approval = stripComments(readMain("AguiInterruptApprovalSheet.java"));
        Assertions.assertThat(approval.contains("TerminalUiKit.createModalHeaderRow(")).isTrue();
        Assertions.assertThat(approval.contains("\"Close approval sheet\"")).isTrue();
        Assertions.assertThat(
                        Pattern.compile("\"Close approval sheet\"\\s*,\\s*v\\s*->\\s*sheet\\.dismiss\\(\\)")
                                .matcher(approval)
                                .find())
                .as("%s", "AguiInterruptApprovalSheet X button must dismiss without invoking decision sink")
                .isTrue();

        String inspector = stripComments(readMain("OverlayInspectorSheet.java"));
        Assertions.assertThat(inspector.contains("TerminalUiKit.createModalHeaderRow(")).isTrue();
        Assertions.assertThat(
                        Pattern.compile("\"Close overlay inspector\"\\s*,\\s*v\\s*->\\s*sheet\\.dismiss\\(\\)")
                                .matcher(inspector)
                                .find())
                .isTrue();
        Assertions.assertThat(inspector.contains("close.setText(\"Close\");")).isTrue();

        String review = stripComments(readMain("ReviewConfirmSheet.java"));
        Assertions.assertThat(review.contains("TerminalUiKit.createModalHeaderRow(")).isTrue();
        Assertions.assertThat(
                        Pattern.compile("\"Close review confirmation\"\\s*,\\s*v\\s*->\\s*sheet\\.dismiss\\(\\)")
                                .matcher(review)
                                .find())
                .as("%s", "ReviewConfirmSheet X button must dismiss without invoking confirm sink")
                .isTrue();

        String copySheets = stripComments(readMain("TerminalCopySheetController.java"));
        String quantum = extractBracedBlock(copySheets, "void showQuantumContextSheet(");
        String paste = extractBracedBlock(copySheets, "void showPastePreviewSheet(");
        String multi = extractBracedBlock(copySheets, "void showMultiLineCopySheet(\n            final int anchorPosition,");
        String question = extractBracedBlock(copySheets, "void showAgentQuestionChooserSheet(");

        assertInlineCloseButton(quantum, "Close context menu", "sheet.dismiss()");
        assertInlineCloseButton(paste, "Close paste preview", "previewDialog.dismiss()");
        assertInlineCloseButton(multi, "Close multi-line copy", "sheet.dismiss()");
        assertInlineCloseButton(question, "Close agent question", "sheet.dismiss()");

        // Paste preview uses calm neutral framing and 12.5sp header scale
        Assertions.assertThat(
                        paste.contains("TerminalUiKit.roundedSurface(pal.bgCarbon, dp(20), dp(1), pal.border)"))
                .isTrue();
        Assertions.assertThat(
                        paste.contains("TerminalUiKit.roundedSurface(pal.bgCarbon, dp(20), dp(1), pal.accentCyan)"))
                .isFalse();
        Assertions.assertThat(paste.contains("header.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);")).isTrue();
    }

    @Test
    public void testKeyDockDialogsAttachmentChipsPressedStatesAndPreservedToggles()
            throws Exception {
        String dock = stripComments(readMain("TerminalKeyDockController.java"));

        String optionsDlg = extractBracedBlock(dock, "private void showFileAttachmentOptionsDialog()");
        Assertions.assertThat(optionsDlg.contains("TerminalUiKit.createModalHeaderRow(")).isTrue();
        Assertions.assertThat(optionsDlg.contains("\"Close attachment options\"")).isTrue();
        Assertions.assertThat(optionsDlg.contains(".setCustomTitle(header)")).isTrue();
        Assertions.assertThat(optionsDlg.contains("dialogRef[0].dismiss();")).isTrue();
        Assertions.assertThat(optionsDlg.contains("dialogRef[0] = dialog;")).isTrue();
        Assertions.assertThat(optionsDlg.contains("\"Image Quality: Original Quality\"")).isTrue();
        Assertions.assertThat(optionsDlg.contains("\"Image Quality: Cellular Fast (>2 MB)\"")).isTrue();
        Assertions.assertThat(optionsDlg.contains("AndroidRichFilePasteController.IMAGE_QUALITY_CELLULAR_FAST")).isTrue();
        Assertions.assertThat(optionsDlg.contains(".setNegativeButton(\"Close\", null)")).isTrue();

        String previewDlg = extractBracedBlock(dock, "private void showAttachmentPreviewDialog(");
        Assertions.assertThat(previewDlg.contains("TerminalUiKit.createModalHeaderRow(")).isTrue();
        Assertions.assertThat(previewDlg.contains("\"Close attachment preview\"")).isTrue();
        Assertions.assertThat(previewDlg.contains(".setCustomTitle(header)")).isTrue();
        Assertions.assertThat(previewDlg.contains("titleTv.setEllipsize(TextUtils.TruncateAt.MIDDLE);")).isTrue();
        Assertions.assertThat(previewDlg.contains("dialogRef[0].dismiss();")).isTrue();
        Assertions.assertThat(previewDlg.contains("dialogRef[0] = dialog;")).isTrue();
        Assertions.assertThat(previewDlg.contains("\"Retry Upload\"")).isTrue();
        Assertions.assertThat(previewDlg.contains("host.retryAttachmentUpload(att.id())")).isTrue();
        Assertions.assertThat(previewDlg.contains("\"Send Now\"")).isTrue();
        Assertions.assertThat(previewDlg.contains("\"Remove\"")).isTrue();

        String chipFn = extractBracedBlock(dock, "private View buildAttachmentChipView(");
        Assertions.assertThat(chipFn.contains("TerminalUiKit.roundedSurface(pal.bgCarbon, dp(12), dp(1), pal.modOffBorder)")).isTrue();
        Assertions.assertThat(chipFn.contains("TerminalUiKit.applyPressedRipple(chip, pal, dp(12));")).isTrue();
        Assertions.assertThat(chipFn.contains("TerminalUiKit.applyPressedRipple(removeBtn, pal, dp(12));")).isTrue();
        Assertions.assertThat(chipFn.contains("removeBtn.setText(\"✕\");")).isTrue();
        Assertions.assertThat(chipFn.contains("int dotPx = dp(6);")).isTrue();
        Assertions.assertThat(chipFn.contains("dotBg.setShape(GradientDrawable.OVAL);")).isTrue();
        Assertions.assertThat(chipFn.contains("dotBg.setColor(statusColor);")).isTrue();
        Assertions.assertThat(chipFn.contains("statusDot.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);")).isTrue();
        Assertions.assertThat(chipFn.contains("chip.setOnClickListener(v -> showAttachmentPreviewDialog(att));")).isTrue();
        Assertions.assertThat(chipFn.contains("\". Tap to retry or preview\"")).isTrue();

        String applyFn = extractBracedBlock(dock, "void applyTheme(ThemePalette pal)");
        for (String viewName :
                new String[] {
                    "imeToggleBtn",
                    "backspaceIconKeyBtn",
                    "fnTrayToggleBtn",
                    "ctrlModBtn",
                    "altModBtn",
                    "shiftModBtn",
                    "selectTextChipBtn",
                    "inputModeToggleChip",
                    "lineAttachBtn",
                    "linePasteBtn",
                    "lineHistoryUpBtn",
                    "lineHistoryDownBtn",
                    "sendButton",
                    "armedChordSummonImeBtn",
                    "armedChordClearBtn",
                    "lastCommandEchoChip"
                }) {
            Assertions.assertThat(applyFn.contains("TerminalUiKit.applyPressedRipple(" + viewName + ", pal,"))
                    .as("%s", "applyTheme must re-tint pressed ripple on " + viewName)
                    .isTrue();
        }
        Assertions.assertThat(dock.contains("TerminalUiKit.applyPressedRipple(sendButton, pal, -1, dp(2), dp(2));")).isTrue();
        Assertions.assertThat(dock.contains("TerminalUiKit.applyPressedRipple(inputModeToggleChip, pal, dp(16), 0, dp(8));")).isTrue();
        Assertions.assertThat(extractBracedBlock(dock, "private void restyleKeyButton(")
                .contains("TerminalUiKit.applyPressedRipple(tv, pal, dp(12));")).isTrue();
        Assertions.assertThat(extractBracedBlock(dock, "private void restyleRawIconChip(")
                .contains("TerminalUiKit.applyPressedRipple(chip, pal, dp(16));")).isTrue();
        Assertions.assertThat(extractBracedBlock(dock, "private void restyleRawChip(")
                .contains("TerminalUiKit.applyPressedRipple(chip, pal, dp(16));")).isTrue();
    }

    private static void assertInlineCloseButton(String methodSrc, String desc, String dismissCall) {
        Assertions.assertThat(methodSrc.contains("\"✕\"")).as("%s", desc + " missing ✕").isTrue();
        Assertions.assertThat(methodSrc.contains("\"" + desc + "\"")).as("%s", "Missing desc: " + desc).isTrue();
        Assertions.assertThat(methodSrc.contains("new LinearLayout.LayoutParams(dp(48), dp(48))"))
                .as("%s", desc + " close button must be 48dp x 48dp")
                .isTrue();
        Assertions.assertThat(methodSrc.contains("TerminalUiKit.applyPressedRipple("))
                .as("%s", desc + " close button must have pressed ripple")
                .isTrue();
        Assertions.assertThat(methodSrc.contains("v -> " + dismissCall))
                .as("%s", desc + " close button must call " + dismissCall)
                .isTrue();
    }

    private static String readMain(String fileName) throws Exception {
        Path root = Path.of("").toAbsolutePath();
        Path candidate =
                root.resolve("src/main/java/io/shafthq/chaosterm/android/" + fileName);
        if (!Files.isRegularFile(candidate)) {
            candidate =
                    root.resolve(
                            "android-app/src/main/java/io/shafthq/chaosterm/android/" + fileName);
        }
        return Files.readString(candidate, StandardCharsets.UTF_8);
    }

    private static String stripComments(String src) {
        StringBuilder out = new StringBuilder(src.length());
        int n = src.length();
        int i = 0;
        while (i < n) {
            char c = src.charAt(i);
            if (c == '/' && i + 1 < n && src.charAt(i + 1) == '/') {
                i += 2;
                while (i < n && src.charAt(i) != '\n') {
                    i++;
                }
            } else if (c == '/' && i + 1 < n && src.charAt(i + 1) == '*') {
                i += 2;
                while (i + 1 < n && !(src.charAt(i) == '*' && src.charAt(i + 1) == '/')) {
                    i++;
                }
                i += 2;
            } else if (c == '"' || c == '\'') {
                char q = c;
                out.append(c);
                i++;
                while (i < n) {
                    char ch = src.charAt(i);
                    out.append(ch);
                    i++;
                    if (ch == '\\' && i < n) {
                        out.append(src.charAt(i));
                        i++;
                    } else if (ch == q) {
                        break;
                    }
                }
            } else {
                out.append(c);
                i++;
            }
        }
        return out.toString();
    }

    private static String extractBracedBlock(String src, String marker) {
        int start = src.indexOf(marker);
        Assertions.assertThat(start).as("%s", "Marker not found: " + marker).isGreaterThanOrEqualTo(0);
        int open = src.indexOf('{', start);
        Assertions.assertThat(open).as("%s", "Opening brace not found for: " + marker).isGreaterThan(start);
        int depth = 0;
        for (int i = open; i < src.length(); i++) {
            char c = src.charAt(i);
            if (c == '{') {
                depth++;
            } else if (c == '}') {
                depth--;
                if (depth == 0) {
                    return src.substring(start, i + 1);
                }
            }
        }
        throw new AssertionError("Unclosed brace block for: " + marker);
    }
}

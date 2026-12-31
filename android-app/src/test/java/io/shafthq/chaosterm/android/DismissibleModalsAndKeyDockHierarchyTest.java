package io.shafthq.chaosterm.android;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Pure-JVM TestNG regression suite verifying Cycle 3 (#293):
 * - Every composer/preview/copy/approval/drawer modal exposes an explicit "✕" Close/Dismiss
 *   button (>= 40dp, focusable, wired to dismiss, with meaningful contentDescription).
 * - Calm obsidian pressed-state ripples via View.setForeground (never clobbering GradientDrawable
 *   backgrounds) across key dock, composer controls, attachment tray chips, and touch-intercepted
 *   controls (explicit setPressed + drawableHotspotChanged, incl. PTT handled-before-press guard).
 * - Type-safe createModalHeaderRow overload (no positional getChildAt casts), Material AlertDialog
 *   theme polarity, seamless dark-mode headers & >= 4.5:1 close glyph contrast, plus preserved
 *   tap-to-retry upload flow and Cellular Fast (>2 MB) image-quality toggle.
 */
public final class DismissibleModalsAndKeyDockHierarchyTest {

    @Test
    public void testSharedModalHeaderTopBarIconAndPressedRippleHelpers() throws Exception {
        String uiKit = stripComments(readMain("TerminalUiKit.java"));
        Assertions.assertThat(TerminalUiKit.MIN_TOUCH_TARGET_DP >= 48).isTrue();

        String topBarBtn =
                extractBracedBlockRegex(
                        uiKit, "static\\s+TextView\\s+createTopBarIconButton\\s*\\([^)]*\\)");
        Assertions.assertThat(topBarBtn.contains("btn.setClickable(true);")).isTrue();
        Assertions.assertThat(topBarBtn.contains("btn.setFocusable(true);")).isTrue();

        String themedDialog =
                extractBracedBlockRegex(
                        uiKit,
                        "static\\s+AlertDialog\\.Builder\\s+newThemedAlertDialogBuilder\\s*\\([^)]*\\)");
        Assertions.assertThat(themedDialog.contains("Theme_Material_Light_Dialog_Alert")).isTrue();
        Assertions.assertThat(themedDialog.contains("Theme_Material_Dialog_Alert")).isTrue();
        Assertions.assertThat(themedDialog.contains("Theme_DeviceDefault")).isFalse();

        String rippleFn =
                extractBracedBlockRegex(
                        uiKit,
                        "static\\s+void\\s+applyPressedRipple\\s*\\([^)]*vertInsetPx\\s*\\)");
        Assertions.assertThat(rippleFn.contains("view.setForeground(")).isTrue();
        Assertions.assertThat(rippleFn.contains("new RippleDrawable(")).isTrue();
        Assertions.assertThat(rippleFn.contains("pal.isLight ? 0x1F0F172A : 0x26FFFFFF")).isTrue();
        Assertions.assertThat(rippleFn.contains("view.setBackground(")).isFalse();
        Assertions.assertThat(rippleFn.contains("if (radiusPx < 0)")).isTrue();
        Assertions.assertThat(rippleFn.contains("mask.setShape(GradientDrawable.OVAL)")).isTrue();

        String headerFn =
                extractBracedBlockRegex(
                        uiKit,
                        "static\\s+LinearLayout\\s+createModalHeaderRow\\s*\\([^)]*TruncateAt\\s+titleEllipsize[^)]*\\)");
        Assertions.assertThat(headerFn.contains("createTopBarIconButton(context, \"✕\", closeColor, closeContentDesc)")).isTrue();
        Assertions.assertThat(headerFn.contains("int btnSize = dp(context, MIN_TOUCH_TARGET_DP);")).isTrue();
        Assertions.assertThat(headerFn.contains("new LinearLayout.LayoutParams(btnSize, btnSize)")).isTrue();
        Assertions.assertThat(headerFn.contains("applyPressedRipple(closeBtn, pal, dp(context, 12));")).isTrue();
        Assertions.assertThat(headerFn.contains("closeBtn.setOnClickListener(onClose);")).isTrue();
        Assertions.assertThat(headerFn.contains("title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);")).isTrue();
        Assertions.assertThat(headerFn.contains("closeBtn.setClickable(")).isFalse();
        Assertions.assertThat(headerFn.contains("closeBtn.setFocusable(")).isFalse();

        String bannerBtn =
                extractBracedBlockRegex(
                        uiKit, "static\\s+TextView\\s+createCompactBannerButton\\s*\\([^)]*\\)");
        String toolbarBtn =
                extractBracedBlockRegex(
                        uiKit, "static\\s+TextView\\s+createToolbarKeyButton\\s*\\([^)]*\\)");
        String toolbarIconBtn =
                extractBracedBlockRegex(
                        uiKit, "static\\s+ImageView\\s+createToolbarIconKeyButton\\s*\\([^)]*\\)");
        Assertions.assertThat(bannerBtn.contains("setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)")).isTrue();
        Assertions.assertThat(toolbarBtn.contains("setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)")).isTrue();
        Assertions.assertThat(toolbarBtn.contains("applyPressedRipple(btn, pal, dp(context, 12));")).isTrue();
        Assertions.assertThat(toolbarIconBtn.contains("applyPressedRipple(btn, pal, dp(context, 12));")).isTrue();
    }

    @Test
    public void testAllApprovalInspectorReviewDrawerAndCopySheetsExposeExplicitCloseButton()
            throws Exception {
        String approval = stripComments(readMain("AguiInterruptApprovalSheet.java"));
        Assertions.assertThat(approval.contains("TerminalUiKit.createModalHeaderRow(")).isTrue();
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

        String drawer = stripComments(readMain("VerticalTabDrawerView.java"));
        String sessionActions =
                extractBracedBlockRegex(
                        drawer, "private\\s+void\\s+showSessionActionsDialog\\s*\\([^)]*\\)");
        Assertions.assertThat(sessionActions.contains("callback.onSessionActionsRequested(session);"))
                .as("%s", "VerticalTabDrawerView must delegate to unified single-sheet Caliber action menu")
                .isTrue();
        Assertions.assertThat(drawer.contains("Theme_Material_Dialog_Alert")).isFalse();
        Assertions.assertThat(drawer.contains("Theme_Material_Light_Dialog_Alert")).isFalse();
        Assertions.assertThat(drawer.contains("Theme_DeviceDefault")).isFalse();
        Assertions.assertThat(drawer.contains("\"Close Session\"")).isFalse();

        String copySheets = stripComments(readMain("TerminalCopySheetController.java"));
        String quantum =
                extractBracedBlockRegex(
                        copySheets, "void\\s+showQuantumContextSheet\\s*\\([^)]*\\)");
        String paste =
                extractBracedBlockRegex(
                        copySheets, "void\\s+showPastePreviewSheet\\s*\\([^)]*\\)");
        String multi =
                extractBracedBlockRegex(
                        copySheets,
                        "void\\s+showMultiLineCopySheet\\s*\\(\\s*final\\s+int\\s+anchorPosition\\s*,");
        String question =
                extractBracedBlockRegex(
                        copySheets, "void\\s+showAgentQuestionChooserSheet\\s*\\([^)]*\\)");
        String rename =
                extractBracedBlockRegex(
                        copySheets, "void\\s+showRenameChatDialog\\s*\\([^)]*\\)");
        String spawn =
                extractBracedBlockRegex(
                        copySheets, "void\\s+showCustomNewTerminalDialog\\s*\\([^)]*\\)");
        String stop =
                extractBracedBlockRegex(
                        copySheets, "void\\s+showStopSessionDialog\\s*\\([^)]*\\)");
        String unifiedSheet =
                extractBracedBlockRegex(
                        copySheets, "void\\s+showSessionActionsSheet\\s*\\([^)]*\\)");

        assertInlineCloseButton(quantum, "closeBtn", "Close context menu", "sheet.dismiss()");
        assertInlineCloseButton(paste, "closeBtn", "Close paste preview", "previewDialog.dismiss()");
        assertInlineCloseButton(multi, "closeBtn", "Close multi-line copy", "sheet.dismiss()");
        assertInlineCloseButton(question, "closeXBtn", "Close agent question", "sheet.dismiss()");

        // Rename sheet uses Caliber v2.1 modal sheet with 48dp X dismiss button (no stock AlertDialog)
        Assertions.assertThat(rename.contains("TerminalUiKit.createModalHeaderRow(")).isTrue();
        Assertions.assertThat(rename.contains("\"Close rename session dialog\"")).isTrue();
        Assertions.assertThat(rename.contains("sheet.dismiss()")).isTrue();
        Assertions.assertThat(rename.contains("newThemedAlertDialogBuilder")).isFalse();

        assertModalHeaderAlertDialog(
                spawn,
                "Close custom terminal dialog",
                "spawnDialogRef[0].dismiss();",
                "pal.textPrimary",
                "TextUtils.TruncateAt.END");

        // Stop session routes directly to the unified single-sheet Caliber v2.1 menu
        Assertions.assertThat(stop.contains("showSessionActionsSheet(session);")).isTrue();
        Assertions.assertThat(stop.contains("newThemedAlertDialogBuilder")).isFalse();
        Assertions.assertThat(unifiedSheet.contains("dismissSoftKeyboardBeforeModal();")).isTrue();
        Assertions.assertThat(unifiedSheet.contains("sheet.setCancelable(true);")).isTrue();
        Assertions.assertThat(unifiedSheet.contains("sheet.setCanceledOnTouchOutside(true);")).isTrue();
        Assertions.assertThat(unifiedSheet.contains("newThemedAlertDialogBuilder")).isFalse();

        // Paste preview uses calm neutral framing, 12.5sp header, and truncation/marginEnd
        Assertions.assertThat(
                        paste.contains("TerminalUiKit.roundedSurface(pal.bgCarbon, dp(20), dp(1), pal.border)"))
                .isTrue();
        Assertions.assertThat(
                        paste.contains("TerminalUiKit.roundedSurface(pal.bgCarbon, dp(20), dp(1), pal.accentCyan)"))
                .isFalse();
        Assertions.assertThat(paste.contains("header.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);")).isTrue();
        Assertions.assertThat(paste.contains("header.setMaxLines(2);")).isTrue();
        Assertions.assertThat(paste.contains("header.setEllipsize(TextUtils.TruncateAt.END);")).isTrue();
        Assertions.assertThat(paste.contains("pasteHeaderLp.setMarginEnd(dp(8));")).isTrue();
        Assertions.assertThat(question.contains("header.setMaxLines(2);")).isTrue();
        Assertions.assertThat(question.contains("header.setEllipsize(TextUtils.TruncateAt.END);")).isTrue();
        Assertions.assertThat(question.contains("qHeaderLp.setMarginEnd(dp(8));")).isTrue();
    }

    @Test
    public void testKeyDockDialogsAttachmentChipsPressedStatesAndPreservedToggles()
            throws Exception {
        String dock = stripComments(readMain("TerminalKeyDockController.java"));

        String optionsDlg =
                extractBracedBlockRegex(
                        dock, "private\\s+void\\s+showFileAttachmentOptionsDialog\\s*\\([^)]*\\)");
        assertModalHeaderAlertDialog(
                optionsDlg,
                "Close attachment options",
                "dialogRef[0].dismiss();",
                "pal.textPrimary",
                "TextUtils.TruncateAt.END");
        Assertions.assertThat(optionsDlg.contains("\"Image Quality: Original Quality\"")).isTrue();
        Assertions.assertThat(optionsDlg.contains("\"Image Quality: Cellular Fast (>2 MB)\"")).isTrue();
        Assertions.assertThat(optionsDlg.contains("AndroidRichFilePasteController.IMAGE_QUALITY_CELLULAR_FAST")).isTrue();
        Assertions.assertThat(optionsDlg.contains(".setNegativeButton(\"Close\", null)")).isTrue();

        String previewDlg =
                extractBracedBlockRegex(
                        dock, "private\\s+void\\s+showAttachmentPreviewDialog\\s*\\([^)]*\\)");
        assertModalHeaderAlertDialog(
                previewDlg,
                "Close attachment preview",
                "dialogRef[0].dismiss();",
                "pal.textMuted",
                "TextUtils.TruncateAt.MIDDLE");
        Assertions.assertThat(previewDlg.contains("header.setBackgroundColor(pal.bgElevated);")).isTrue();
        Assertions.assertThat(previewDlg.contains("TerminalUiKit.roundedSurface(pal.bgElevated, dp(12), dp(1), pal.border)")).isTrue();
        Assertions.assertThat(previewDlg.contains("\"Retry Upload\"")).isTrue();
        Assertions.assertThat(previewDlg.contains("host.retryAttachmentUpload(att.id())")).isTrue();
        Assertions.assertThat(previewDlg.contains("\"Send Now\"")).isTrue();
        Assertions.assertThat(previewDlg.contains("\"Remove\"")).isTrue();

        String chipFn =
                extractBracedBlockRegex(
                        dock, "private\\s+View\\s+buildAttachmentChipView\\s*\\([^)]*\\)");
        Assertions.assertThat(chipFn.contains("chip.setBackground(buildAttachmentChipBackground(pal));")).isTrue();
        Assertions.assertThat(dock.contains("CaliberTerminalMotion.ConfirmPulse.apply(chip, reducedMotion);")).isTrue();
        Assertions.assertThat(chipFn.contains("TerminalUiKit.applyPressedRipple(chip, pal, dp(12));")).isTrue();
        Assertions.assertThat(chipFn.contains("TerminalUiKit.applyPressedRipple(removeBtn, pal, dp(12));")).isTrue();
        Assertions.assertThat(chipFn.contains("removeBtn.setText(\"✕\");")).isTrue();
        Assertions.assertThat(chipFn.contains("int dotPx = dp(6);")).isTrue();
        Assertions.assertThat(chipFn.contains("dotBg.setShape(GradientDrawable.OVAL);")).isTrue();
        Assertions.assertThat(chipFn.contains("dotBg.setColor(statusColor);")).isTrue();
        Assertions.assertThat(chipFn.contains("statusDot.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);")).isTrue();
        Assertions.assertThat(chipFn.contains("chip.setOnClickListener(v -> showAttachmentPreviewDialog(att));")).isTrue();
        Assertions.assertThat(chipFn.contains("\". Tap to retry or preview\"")).isTrue();

        // PTT must invoke host.onVoicePttTouch(event) BEFORE setting pressed=true so unaccepted
        // touches (e.g., local shell / null controller) never stick pressed=true indefinitely.
        String pttFn =
                extractBracedBlockRegex(dock, "private\\s+void\\s+addCompanionActionChips\\s*\\([^)]*\\)");
        int handledIdx = pttFn.indexOf("boolean handled = host.onVoicePttTouch(event);");
        int pressedIdx = pttFn.indexOf("v.setPressed(true);");
        Assertions.assertThat(handledIdx > 0 && pressedIdx > handledIdx)
                .as("%s", "pttChip must check host.onVoicePttTouch(event) before v.setPressed(true)")
                .isTrue();
        Assertions.assertThat(Pattern.compile("if\\s*\\(handled\\)\\s*\\{\\s*v\\.setPressed\\(true\\);\\s*v\\.drawableHotspotChanged\\(event\\.getX\\(\\),\\s*event\\.getY\\(\\)\\);\\s*\\}\\s*else\\s*\\{\\s*v\\.setPressed\\(false\\);")
                        .matcher(pttFn)
                        .find())
                .as("%s", "pttChip must clear pressed=false when onVoicePttTouch returns false")
                .isTrue();
        Assertions.assertThat(pttFn.contains("action == MotionEvent.ACTION_MOVE && handled")).isTrue();
        Assertions.assertThat(pttFn.contains("return handled;")).isTrue();

        // Remaining 3 custom OnTouchListeners must drive hotspot and clear pressed on slop/UP/CANCEL
        assertSlopAwareTouchRipple(
                extractBracedBlockRegex(dock, "private\\s+TextView\\s+createModifierKeyButton\\s*\\([^)]*\\)"));
        assertSlopAwareTouchRipple(
                extractBracedBlockRegex(dock, "private\\s+void\\s+addSpecialKeyChip\\s*\\([^)]*\\)"));
        assertSlopAwareTouchRipple(
                extractBracedBlockRegex(dock, "private\\s+TextView\\s+createHistoryStackArrowButton\\s*\\([^)]*\\)"));

        String applyFn = extractBracedBlockRegex(dock, "void\\s+applyTheme\\s*\\([^)]*\\)");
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
        Assertions.assertThat(
                        extractBracedBlockRegex(dock, "private\\s+void\\s+restyleKeyButton\\s*\\([^)]*\\)")
                                .contains("TerminalUiKit.applyPressedRipple(tv, pal, dp(12));"))
                .isTrue();
        Assertions.assertThat(
                        extractBracedBlockRegex(dock, "private\\s+void\\s+restyleRawIconChip\\s*\\([^)]*\\)")
                                .contains("TerminalUiKit.applyPressedRipple(chip, pal, dp(16));"))
                .isTrue();
        Assertions.assertThat(
                        extractBracedBlockRegex(dock, "private\\s+void\\s+restyleRawChip\\s*\\([^)]*\\)")
                                .contains("TerminalUiKit.applyPressedRipple(chip, pal, dp(16));"))
                .isTrue();
    }

    @Test
    public void testAuthAndMainDialogsThemedDismissibleAndOverlayDismissChained()
            throws Exception {
        String auth = stripComments(readMain("AuthAndLockScreensController.java"));
        Assertions.assertThat(Pattern.compile("new\\s+(?:android\\.app\\.)?AlertDialog\\.Builder\\s*\\(")
                        .matcher(auth)
                        .find())
                .as("%s", "AuthAndLockScreensController must not use raw AlertDialog.Builder")
                .isFalse();
        String[][] authDialogs = {
            {"void\\s+confirmAndApplyExternalPairingUri\\s*\\(", "Close host pairing dialog"},
            {"void\\s+showOneTimeSerialActivationDialog\\s*\\(\\s*\\)", "Close keystore activation dialog"},
            {"void\\s+showProvisioningDialog\\s*\\(\\s*\\)", "Close provisioning dialog"}
        };
        for (String[] spec : authDialogs) {
            String method = extractBracedBlockRegex(auth, spec[0]);
            assertModalHeaderAlertDialog(
                    method, spec[1], "dialogRef[0].dismiss();", "pal.textMuted", "TextUtils.TruncateAt.END");
            Assertions.assertThat(method.contains("header.setBackgroundColor(pal.bgCarbon);")).isTrue();
            Assertions.assertThat(method.contains("TerminalUiKit.newThemedAlertDialogBuilder(activity, pal)")).isTrue();
            Assertions.assertThat(method.contains("dialogRef[0] = dialog;")).isTrue();
            Assertions.assertThat(method.contains("host.showTrackedDialog(dialog);")).isTrue();
        }

        String main = stripComments(readMain("MainActivity.java"));
        Assertions.assertThat(Pattern.compile("new\\s+(?:android\\.app\\.)?AlertDialog\\.Builder\\s*\\(")
                        .matcher(main)
                        .find())
                .as("%s", "MainActivity must not use raw AlertDialog.Builder")
                .isFalse();
        assertModalHeaderAlertDialog(
                main,
                "Close diagnostic path dialog",
                "pathDialogRef[0].dismiss();",
                "pal.textMuted",
                "TextUtils.TruncateAt.END");
        assertModalHeaderAlertDialog(
                main,
                "Close open link dialog",
                "linkDialogRef[0].dismiss();",
                "linkPal.textMuted",
                "TextUtils.TruncateAt.END");
        Assertions.assertThat(main.contains("pathHeader.setBackgroundColor(pal.bgCarbon);")).isTrue();
        Assertions.assertThat(main.contains("linkHeader.setBackgroundColor(linkPal.bgCarbon);")).isTrue();
        Assertions.assertThat(main.contains("TerminalUiKit.newThemedAlertDialogBuilder(this, pal)")).isTrue();
        Assertions.assertThat(main.contains("TerminalUiKit.newThemedAlertDialogBuilder(this, linkPal)")).isTrue();
        Assertions.assertThat(main.contains("pathDialogRef[0] = pathDialog;")).isTrue();
        Assertions.assertThat(main.contains("linkDialogRef[0] = linkDialog;")).isTrue();
        Assertions.assertThat(main.contains("showTrackedDialog(pathDialog);")).isTrue();
        Assertions.assertThat(main.contains("showTrackedDialog(linkDialog);")).isTrue();

        String overlayOpen =
                extractBracedBlockRegex(
                        main, "private\\s+void\\s+maybeOpenOverlayInspector\\s*\\(\\s*\\)");
        Assertions.assertThat(overlayOpen.contains("OverlayInspectorSheet.clearLive(sheet);")).isTrue();
        Assertions.assertThat(overlayOpen.contains("overlayInspectorDialog = null;")).isTrue();
        Assertions.assertThat(overlayOpen.contains("showTrackedDialog(")).isTrue();

        String dismissOverlay =
                extractBracedBlockRegex(
                        main, "private\\s+void\\s+dismissOverlayInspectorIfShown\\s*\\(\\s*\\)");
        Assertions.assertThat(dismissOverlay.contains("OverlayInspectorSheet.clearLive(sheet);")).isTrue();

        String showTracked =
                extractBracedBlockRegex(
                        main,
                        "public\\s+void\\s+showTrackedDialog\\s*\\(\\s*final\\s+Dialog\\s+dialog\\s*,\\s*final\\s+Runnable\\s+onDismiss\\s*\\)");
        Assertions.assertThat(showTracked.contains("dismissFired[0] = true;")).isTrue();
        Assertions.assertThat(
                        Pattern.compile("if\\s*\\(\\s*dialog\\s*!=\\s*null\\s*&&\\s*runOnceOnDismiss\\s*!=\\s*null\\s*\\)\\s*\\{\\s*runOnceOnDismiss\\.run\\(\\);")
                                .matcher(showTracked)
                                .find())
                .as("%s", "showTrackedDialog early return must invoke runOnceOnDismiss for non-null dialog")
                .isTrue();
        int showIdx = showTracked.indexOf("dialog.show();");
        Assertions.assertThat(showIdx).isGreaterThan(0);
        String catchBlock =
                extractBracedBlockRegex(
                        showTracked.substring(showIdx),
                        "catch\\s*\\(\\s*RuntimeException\\s+ignored\\s*\\)");
        Assertions.assertThat(catchBlock.contains("runOnceOnDismiss.run();")).isTrue();
        Assertions.assertThat(catchBlock.contains("return;")).isTrue();
        int focusIdx = showTracked.indexOf("addOnWindowFocusChangeListener(focusListener);");
        Assertions.assertThat(focusIdx).isGreaterThan(showIdx);
        String focusCatch =
                extractBracedBlockRegex(
                        showTracked.substring(focusIdx),
                        "catch\\s*\\(\\s*RuntimeException\\s+ignored\\s*\\)");
        Assertions.assertThat(focusCatch.contains("runOnceOnDismiss")).isFalse();

        String onDestroy =
                extractBracedBlockRegex(main, "protected\\s+void\\s+onDestroy\\s*\\(\\s*\\)");
        Assertions.assertThat(onDestroy.contains("OverlayInspectorSheet.clearLive(overlayInspectorDialog);")).isTrue();
        Assertions.assertThat(onDestroy.contains("overlayInspectorDialog = null;")).isTrue();

        String onConfig =
                extractBracedBlockRegex(
                        main, "public\\s+void\\s+onConfigurationChanged\\s*\\(\\s*Configuration\\s+newConfig\\s*\\)");
        Assertions.assertThat(onConfig.contains("verticalTabDrawer.applyHeaderChromeForFontScale(newConfig);")).isTrue();
    }

    @Test
    public void testAllNonPtyChromeControllersUseThreeSizeTypographyScale() throws Exception {
        java.util.Set<String> allowedChrome = java.util.Set.of("11f", "12.5f", "14f");
        java.util.Set<String> allowedIcons =
                java.util.Set.of(
                        "closeBtn",
                        "closeDrawerBtn",
                        "filterClearBtn",
                        "closeXBtn",
                        "minusBtn",
                        "plusBtn");
        String[] files = {
            "TerminalUiKit.java",
            "VerticalTabDrawerView.java",
            "TerminalCopySheetController.java",
            "WorkspaceSettingsController.java",
            "ViewportScrollAndZoomController.java"
        };
        Pattern pat = Pattern.compile("([A-Za-z0-9_.\\[\\]]+)\\.setTextSize\\s*\\(");
        for (String file : files) {
            String src = stripComments(readMain(file));
            Matcher m = pat.matcher(src);
            while (m.find()) {
                String view = m.group(1);
                int openIdx = m.end() - 1;
                String argsRaw = extractBalancedParenContent(src, openIdx).trim();
                if ("previewTerminalTv".equals(view)) {
                    continue;
                }
                int commaIdx = argsRaw.indexOf(',');
                Assertions.assertThat(commaIdx)
                        .as("%s", file + " " + view + ".setTextSize(" + argsRaw + ")")
                        .isGreaterThan(0);
                String unit = argsRaw.substring(0, commaIdx).trim();
                String sizeExpr = argsRaw.substring(commaIdx + 1).trim();
                if (sizeExpr.startsWith("cappedTopBarBadgeTextDp(")) {
                    Assertions.assertThat(unit).isEqualTo("TypedValue.COMPLEX_UNIT_DIP");
                    String baseArg = sizeExpr.substring("cappedTopBarBadgeTextDp(".length()).split(",", 2)[0].trim();
                    Assertions.assertThat(allowedChrome.contains(baseArg))
                            .as("%s", file + " off-scale capped base " + baseArg + " on " + view)
                            .isTrue();
                    continue;
                }
                if ("cappedHeaderDp".equals(sizeExpr)) {
                    Assertions.assertThat(unit).isEqualTo("TypedValue.COMPLEX_UNIT_DIP");
                    Assertions.assertThat(src.contains("float cappedHeaderDp = TerminalUiKit.cappedTopBarBadgeTextDp(11f, fontScale, 11.5f);")).isTrue();
                    continue;
                }
                Assertions.assertThat(unit).isEqualTo("TypedValue.COMPLEX_UNIT_SP");
                if (allowedIcons.contains(view)) {
                    Assertions.assertThat(sizeExpr)
                            .as("%s", file + " icon " + view + " textSize")
                            .isEqualTo("16f");
                } else {
                    Assertions.assertThat(allowedChrome.contains(sizeExpr))
                            .as("%s", file + " off-scale chrome size " + sizeExpr + " on " + view)
                            .isTrue();
                }
            }
        }
    }

    private static String extractBalancedParenContent(String src, int openIdx) {
        int depth = 0;
        for (int i = openIdx; i < src.length(); i++) {
            char c = src.charAt(i);
            if (c == '"' || c == '\'') {
                char q = c;
                i++;
                while (i < src.length()) {
                    char ch = src.charAt(i);
                    if (ch == '\\' && i + 1 < src.length()) {
                        i += 2;
                        continue;
                    }
                    if (ch == q) {
                        break;
                    }
                    i++;
                }
                continue;
            }
            if (c == '(') {
                depth++;
            } else if (c == ')') {
                depth--;
                if (depth == 0) {
                    return src.substring(openIdx + 1, i);
                }
            }
        }
        throw new AssertionError("Unclosed parenthesis at index " + openIdx);
    }

    private static void assertSlopAwareTouchRipple(String methodSrc) {
        Assertions.assertThat(methodSrc.contains("v.setPressed(true);")).isTrue();
        Assertions.assertThat(methodSrc.contains("v.drawableHotspotChanged(event.getX(), event.getY());")).isTrue();
        Assertions.assertThat(
                        Pattern.compile("gestureCancelled\\[0\\]\\s*=\\s*true;\\s*v\\.setPressed\\(false\\);")
                                .matcher(methodSrc)
                                .find())
                .as("%s", "Slop cancel must clear pressed=false")
                .isTrue();
        Assertions.assertThat(
                        Pattern.compile("ACTION_CANCEL\\)\\s*\\{[^}]*v\\.setPressed\\(false\\);")
                                .matcher(methodSrc)
                                .find())
                .as("%s", "ACTION_CANCEL must clear pressed=false")
                .isTrue();
        Assertions.assertThat(
                        Pattern.compile("ACTION_UP\\)\\s*\\{[^}]*v\\.setPressed\\(false\\);")
                                .matcher(methodSrc)
                                .find())
                .as("%s", "ACTION_UP must clear pressed=false")
                .isTrue();
    }

    private static void assertModalHeaderAlertDialog(
            String methodSrc,
            String desc,
            String dismissStmt,
            String closeColor,
            String ellipsizeExpr) {
        Assertions.assertThat(methodSrc.contains("TerminalUiKit.createModalHeaderRow("))
                .as("%s", desc + " must use createModalHeaderRow")
                .isTrue();
        Assertions.assertThat(methodSrc.contains("\"" + desc + "\""))
                .as("%s", "Missing desc: " + desc)
                .isTrue();
        Assertions.assertThat(methodSrc.contains(closeColor + ","))
                .as("%s", desc + " must pass explicit closeColor " + closeColor)
                .isTrue();
        Assertions.assertThat(methodSrc.contains(ellipsizeExpr + ","))
                .as("%s", desc + " must pass explicit ellipsize " + ellipsizeExpr)
                .isTrue();
        Assertions.assertThat(methodSrc.contains("getChildAt("))
                .as("%s", desc + " must not rely on fragile positional getChildAt casts")
                .isFalse();
        Assertions.assertThat(methodSrc.contains(".setCustomTitle("))
                .as("%s", desc + " must install custom title header")
                .isTrue();
        Assertions.assertThat(methodSrc.contains(dismissStmt))
                .as("%s", desc + " must invoke " + dismissStmt)
                .isTrue();
    }

    private static void assertInlineCloseButton(
            String methodSrc, String varName, String desc, String dismissCall) {
        Assertions.assertThat(methodSrc.contains("\"✕\"")).as("%s", desc + " missing ✕").isTrue();
        Assertions.assertThat(methodSrc.contains("\"" + desc + "\"")).as("%s", "Missing desc: " + desc).isTrue();
        Assertions.assertThat(
                        methodSrc.contains(
                                "headerRow.addView(" + varName + ", new LinearLayout.LayoutParams(dp(48), dp(48)));")
                                || methodSrc.contains(
                                        "header.addView(" + varName + ", new LinearLayout.LayoutParams(dp(48), dp(48)));"))
                .as("%s", desc + " close button must be 48dp x 48dp")
                .isTrue();
        Assertions.assertThat(methodSrc.contains("TerminalUiKit.applyPressedRipple(" + varName + ", pal, dp(12));"))
                .as("%s", desc + " close button must have pressed ripple")
                .isTrue();
        Assertions.assertThat(methodSrc.contains(varName + ".setOnClickListener(v -> " + dismissCall + ");"))
                .as("%s", desc + " close button must call " + dismissCall)
                .isTrue();
        Assertions.assertThat(methodSrc.contains(varName + ".setClickable(")).isFalse();
        Assertions.assertThat(methodSrc.contains(varName + ".setFocusable(")).isFalse();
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

    private static String extractBracedBlockRegex(String src, String markerRegex) {
        Matcher m = Pattern.compile(markerRegex).matcher(src);
        Assertions.assertThat(m.find()).as("%s", "Marker regex not found: " + markerRegex).isTrue();
        int start = m.start();
        int open = src.indexOf('{', m.end() - 1);
        Assertions.assertThat(open).as("%s", "Opening brace not found for: " + markerRegex).isGreaterThanOrEqualTo(start);
        int depth = 0;
        for (int i = open; i < src.length(); i++) {
            char c = src.charAt(i);
            if (c == '"' || c == '\'') {
                char q = c;
                i++;
                while (i < src.length()) {
                    char ch = src.charAt(i);
                    if (ch == '\\' && i + 1 < src.length()) {
                        i += 2;
                        continue;
                    }
                    if (ch == q) {
                        break;
                    }
                    i++;
                }
                continue;
            }
            if (c == '{') {
                depth++;
            } else if (c == '}') {
                depth--;
                if (depth == 0) {
                    return src.substring(start, i + 1);
                }
            }
        }
        throw new AssertionError("Unclosed brace block for: " + markerRegex);
    }
}

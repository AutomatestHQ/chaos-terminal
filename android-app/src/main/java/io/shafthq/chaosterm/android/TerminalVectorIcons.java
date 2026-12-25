package io.shafthq.chaosterm.android;

import android.graphics.Canvas;
import android.graphics.ColorFilter;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.PixelFormat;
import android.graphics.Rect;
import android.graphics.RectF;
import android.graphics.drawable.Drawable;

/**
 * Pure anti-aliased {@link Canvas} vector {@link Path} icons for ChaosTerminal.
 * Eliminates OEM Android ROM font-glyph variance and optical off-centering on critical terminal
 * controls (Send action arrow, Backspace toolbar key, Watch Bell, Edit Pencil, Copy, More Vert,
 * Plus, and Settings Gear).
 */
public abstract class TerminalVectorIcons extends Drawable {

    protected final float density;
    protected final float baseStrokeWidthPx;
    protected final Paint strokePaint;
    private final int intrinsicWidthPx;
    private final int intrinsicHeightPx;

    protected TerminalVectorIcons(
            float density,
            int iconColor,
            float strokeWidthDp,
            float intrinsicWidthDp,
            float intrinsicHeightDp) {
        this.density = (density > 0f) ? density : 1f;
        this.baseStrokeWidthPx = Math.max(1f, strokeWidthDp * this.density);
        this.intrinsicWidthPx = Math.max(1, Math.round(intrinsicWidthDp * this.density));
        this.intrinsicHeightPx = Math.max(1, Math.round(intrinsicHeightDp * this.density));

        this.strokePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        this.strokePaint.setStyle(Paint.Style.STROKE);
        this.strokePaint.setStrokeCap(Paint.Cap.ROUND);
        this.strokePaint.setStrokeJoin(Paint.Join.ROUND);
        this.strokePaint.setStrokeWidth(this.baseStrokeWidthPx);
        this.strokePaint.setColor(iconColor);
    }

    /**
     * Crisp geometric paper-plane / right-arrow vector ({@code Paint.Cap.ROUND},
     * {@code Paint.Join.ROUND}, {@code strokeWidth = 2.1f * density}) optically centered inside
     * circular action bounds.
     */
    public static Drawable createSendArrowDrawable(float density, int iconColor) {
        return new SendArrowVectorDrawable(density, iconColor);
    }

    /**
     * Crisp geometric backspace key-tag pentagon with inner {@code x} cross
     * ({@code strokeWidth = 1.75f * density}), replacing OEM font Unicode {@code U+232B} glyphs.
     */
    public static Drawable createBackspaceDrawable(float density, int iconColor) {
        return new BackspaceKeyVectorDrawable(density, iconColor);
    }

    /**
     * Crisp geometric notification watch bell ({@code 22dp x 22dp}, {@code strokeWidth = 1.8f * density})
     * with WCAG 2.2 AA SC 1.4.1 non-color state differentiators: subtle cyan dome fill + outer
     * resonance arcs when {@code pinnedActive}, and diagonal mute slash when {@code disabledSlash}.
     */
    public static Drawable createWatchBellDrawable(
            float density, int iconColor, boolean pinnedActive, boolean disabledSlash) {
        return new BellVectorDrawable(density, iconColor, pinnedActive, disabledSlash);
    }

    /**
     * Crisp geometric edit-pencil vector ({@code 18dp x 18dp}, {@code strokeWidth = 1.65f * density})
     * for chat/session rename controls.
     */
    public static Drawable createEditPencilDrawable(float density, int iconColor) {
        return new EditPencilVectorDrawable(density, iconColor);
    }

    /**
     * Crisp geometric overlapping-sheets copy vector ({@code 20dp x 20dp},
     * {@code strokeWidth = 1.75f * density}).
     */
    public static Drawable createCopyDrawable(float density, int iconColor) {
        return new CopyVectorDrawable(density, iconColor);
    }

    /**
     * Crisp geometric 3-dot vertical overflow vector ({@code 20dp x 20dp}, filled circles).
     */
    public static Drawable createMoreVertDrawable(float density, int iconColor) {
        return new MoreVertVectorDrawable(density, iconColor);
    }

    /**
     * Crisp geometric plus vector ({@code 20dp x 20dp}, {@code strokeWidth = 2.0f * density}).
     */
    public static Drawable createPlusDrawable(float density, int iconColor) {
        return new PlusVectorDrawable(density, iconColor);
    }

    /**
     * Crisp geometric 8-tooth settings gear vector ({@code 20dp x 20dp},
     * {@code strokeWidth = 1.75f * density}).
     */
    public static Drawable createSettingsGearDrawable(float density, int iconColor) {
        return new SettingsGearVectorDrawable(density, iconColor);
    }

    /**
     * Crisp geometric keyboard vector ({@code 22dp x 20dp}, {@code strokeWidth = 1.7f * density})
     * with keycap grid, spacebar, and an optional downward hide chevron when {@code hideChevron}
     * is active (soft IME visible).
     */
    public static Drawable createKeyboardDrawable(
            float density, int iconColor, boolean hideChevron) {
        return new KeyboardVectorDrawable(density, iconColor, hideChevron);
    }

    /**
     * Crisp geometric clipboard-paste vector ({@code 20dp x 20dp},
     * {@code strokeWidth = 1.75f * density}) with top clip tab and content lines.
     */
    public static Drawable createClipboardPasteDrawable(float density, int iconColor) {
        return new ClipboardPasteVectorDrawable(density, iconColor);
    }

    /**
     * Crisp geometric input-mode switcher vector ({@code 20dp x 20dp},
     * {@code strokeWidth = 1.85f * density}): compose-editor card + angled nib in buffered Line
     * mode ({@code liveRawMode == false}) and glowing lightning bolt in Live Raw streaming mode
     * ({@code liveRawMode == true}).
     */
    public static Drawable createComposerModeDrawable(
            float density, int iconColor, boolean liveRawMode) {
        return new ComposerModeVectorDrawable(density, iconColor, liveRawMode);
    }

    @Override
    public int getIntrinsicWidth() {
        return intrinsicWidthPx;
    }

    @Override
    public int getIntrinsicHeight() {
        return intrinsicHeightPx;
    }

    @Override
    public void setAlpha(int alpha) {
        int clamped = Math.max(0, Math.min(255, alpha));
        strokePaint.setAlpha(clamped);
        invalidateSelf();
    }

    @Override
    public void setColorFilter(ColorFilter colorFilter) {
        strokePaint.setColorFilter(colorFilter);
        invalidateSelf();
    }

    @Override
    @SuppressWarnings("deprecation")
    public int getOpacity() {
        return PixelFormat.TRANSLUCENT;
    }

    private static final class SendArrowVectorDrawable extends TerminalVectorIcons {
        private final Path arrowPath = new Path();

        SendArrowVectorDrawable(float density, int iconColor) {
            super(density, iconColor, 2.1f, 22f, 22f);
        }

        @Override
        public void draw(Canvas canvas) {
            Rect b = getBounds();
            if (b.isEmpty()) {
                return;
            }
            float span = Math.min(b.width(), b.height());
            float scale = Math.min(1f, span / (22f * density));
            strokePaint.setStrokeWidth(Math.max(1f, baseStrokeWidthPx * scale));
            float u = density * scale;

            // +0.8dp optical right shift places the paper-plane visual centroid dead-center
            float cx = b.exactCenterX() + (0.8f * u);
            float cy = b.exactCenterY();

            float xLeft = cx - (7.4f * u);
            float xNotch = cx - (4.2f * u);
            float xTip = cx + (7.6f * u);
            float yWing = 6.5f * u;

            arrowPath.rewind();
            arrowPath.moveTo(xLeft, cy - yWing);
            arrowPath.lineTo(xTip, cy);
            arrowPath.lineTo(xLeft, cy + yWing);
            arrowPath.lineTo(xNotch, cy);
            arrowPath.close();

            // ADV2-KEY-08: terminate center crease at cx + 2.2u to prevent triple-stroke nose blob
            arrowPath.moveTo(xNotch, cy);
            arrowPath.lineTo(cx + (2.2f * u), cy);
            canvas.drawPath(arrowPath, strokePaint);
        }
    }

    private static final class BackspaceKeyVectorDrawable extends TerminalVectorIcons {
        private final Path pentagonPath = new Path();
        private final Path crossPath = new Path();

        BackspaceKeyVectorDrawable(float density, int iconColor) {
            super(density, iconColor, 1.75f, 22f, 18f);
        }

        @Override
        public void draw(Canvas canvas) {
            Rect b = getBounds();
            if (b.isEmpty()) {
                return;
            }
            float scaleX = b.width() / (22f * density);
            float scaleY = b.height() / (18f * density);
            float scale = Math.min(1f, Math.min(scaleX, scaleY));
            strokePaint.setStrokeWidth(Math.max(1f, baseStrokeWidthPx * scale));
            float u = density * scale;

            float cx = b.exactCenterX();
            float cy = b.exactCenterY();

            float xTip = cx - (9.2f * u);
            float xShoulder = cx - (3.8f * u);
            float xRight = cx + (8.8f * u);
            float yHalf = 6.0f * u;

            pentagonPath.rewind();
            pentagonPath.moveTo(xTip, cy);
            pentagonPath.lineTo(xShoulder, cy - yHalf);
            pentagonPath.lineTo(xRight, cy - yHalf);
            pentagonPath.lineTo(xRight, cy + yHalf);
            pentagonPath.lineTo(xShoulder, cy + yHalf);
            pentagonPath.close();
            canvas.drawPath(pentagonPath, strokePaint);

            float xCross = cx + (2.5f * u);
            float rCross = 2.45f * u;
            crossPath.rewind();
            crossPath.moveTo(xCross - rCross, cy - rCross);
            crossPath.lineTo(xCross + rCross, cy + rCross);
            crossPath.moveTo(xCross + rCross, cy - rCross);
            crossPath.lineTo(xCross - rCross, cy + rCross);
            canvas.drawPath(crossPath, strokePaint);
        }
    }

    private static final class BellVectorDrawable extends TerminalVectorIcons {
        private static final int PINNED_DOME_FILL_COLOR = 0x2EC4162A;
        private static final int BASE_FILL_ALPHA = 0x2E;

        private final boolean pinnedActive;
        private final boolean disabledSlash;
        private final Paint domeFillPaint;
        private final Path domePath = new Path();
        private final RectF clapperOval = new RectF();
        private final RectF resonanceOval = new RectF();

        BellVectorDrawable(
                float density, int iconColor, boolean pinnedActive, boolean disabledSlash) {
            super(density, iconColor, 1.8f, 22f, 22f);
            this.pinnedActive = pinnedActive;
            this.disabledSlash = disabledSlash;
            this.domeFillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
            this.domeFillPaint.setStyle(Paint.Style.FILL);
            this.domeFillPaint.setColor(PINNED_DOME_FILL_COLOR);
        }

        @Override
        public void setAlpha(int alpha) {
            int clamped = Math.max(0, Math.min(255, alpha));
            domeFillPaint.setAlpha(Math.round(BASE_FILL_ALPHA * (clamped / 255f)));
            super.setAlpha(clamped);
        }

        @Override
        public void setColorFilter(ColorFilter colorFilter) {
            domeFillPaint.setColorFilter(colorFilter);
            super.setColorFilter(colorFilter);
        }

        @Override
        public void draw(Canvas canvas) {
            Rect b = getBounds();
            if (b.isEmpty()) {
                return;
            }
            float span = Math.min(b.width(), b.height());
            float scale = Math.min(1f, span / (22f * density));
            strokePaint.setStrokeWidth(Math.max(1f, baseStrokeWidthPx * scale));
            float u = density * scale;

            float cx = b.exactCenterX();
            float cy = b.exactCenterY();

            // Bell dome and flared skirt path
            domePath.rewind();
            domePath.moveTo(cx - (6.8f * u), cy + (3.8f * u));
            domePath.quadTo(
                    cx - (5.0f * u), cy + (1.4f * u), cx - (5.0f * u), cy - (1.8f * u));
            domePath.cubicTo(
                    cx - (5.0f * u),
                    cy - (5.0f * u),
                    cx - (2.6f * u),
                    cy - (6.6f * u),
                    cx,
                    cy - (6.6f * u));
            domePath.cubicTo(
                    cx + (2.6f * u),
                    cy - (6.6f * u),
                    cx + (5.0f * u),
                    cy - (5.0f * u),
                    cx + (5.0f * u),
                    cy - (1.8f * u));
            domePath.quadTo(
                    cx + (5.0f * u), cy + (1.4f * u), cx + (6.8f * u), cy + (3.8f * u));
            domePath.close();

            if (pinnedActive) {
                canvas.drawPath(domePath, domeFillPaint);
            }

            // Top hanger stem
            canvas.drawLine(cx, cy - (8.0f * u), cx, cy - (6.6f * u), strokePaint);
            canvas.drawPath(domePath, strokePaint);

            // Clapper half-circle
            clapperOval.set(
                    cx - (2.0f * u), cy + (3.8f * u), cx + (2.0f * u), cy + (7.2f * u));
            canvas.drawArc(clapperOval, 0f, 180f, false, strokePaint);

            if (pinnedActive) {
                float rRes = 8.2f * u;
                float resCy = cy - (1.4f * u);
                resonanceOval.set(cx - rRes, resCy - rRes, cx + rRes, resCy + rRes);
                canvas.drawArc(resonanceOval, 205f, 28f, false, strokePaint);
                canvas.drawArc(resonanceOval, 307f, 28f, false, strokePaint);
            }

            if (disabledSlash) {
                canvas.drawLine(
                        cx - (7.4f * u),
                        cy - (7.4f * u),
                        cx + (7.4f * u),
                        cy + (7.4f * u),
                        strokePaint);
            }
        }
    }

    private static final class EditPencilVectorDrawable extends TerminalVectorIcons {
        private final Path pencilPath = new Path();

        EditPencilVectorDrawable(float density, int iconColor) {
            super(density, iconColor, 1.65f, 18f, 18f);
        }

        @Override
        public void draw(Canvas canvas) {
            Rect b = getBounds();
            if (b.isEmpty()) {
                return;
            }
            float span = Math.min(b.width(), b.height());
            float scale = Math.min(1f, span / (18f * density));
            strokePaint.setStrokeWidth(Math.max(1f, baseStrokeWidthPx * scale));
            float u = density * scale;

            float cx = b.exactCenterX();
            float cy = b.exactCenterY();

            pencilPath.rewind();
            // Angled pencil body pointing bottom-left
            pencilPath.moveTo(cx - (5.8f * u), cy + (5.8f * u));
            pencilPath.lineTo(cx - (4.6f * u), cy + (1.8f * u));
            pencilPath.lineTo(cx + (2.8f * u), cy - (5.6f * u));
            pencilPath.lineTo(cx + (5.6f * u), cy - (2.8f * u));
            pencilPath.lineTo(cx - (1.8f * u), cy + (4.6f * u));
            pencilPath.close();
            // Subtle baseline underline
            pencilPath.moveTo(cx + (0.6f * u), cy + (5.8f * u));
            pencilPath.lineTo(cx + (6.0f * u), cy + (5.8f * u));
            canvas.drawPath(pencilPath, strokePaint);
        }
    }

    private static final class CopyVectorDrawable extends TerminalVectorIcons {
        private final RectF frontRect = new RectF();
        private final Path backSheetPath = new Path();

        CopyVectorDrawable(float density, int iconColor) {
            super(density, iconColor, 1.75f, 20f, 20f);
        }

        @Override
        public void draw(Canvas canvas) {
            Rect b = getBounds();
            if (b.isEmpty()) {
                return;
            }
            float span = Math.min(b.width(), b.height());
            float scale = Math.min(1f, span / (20f * density));
            strokePaint.setStrokeWidth(Math.max(1f, baseStrokeWidthPx * scale));
            float u = density * scale;

            float cx = b.exactCenterX();
            float cy = b.exactCenterY();
            float r = 1.8f * u;

            // Back offset open path (left + top edges of second sheet behind front rect)
            backSheetPath.rewind();
            backSheetPath.moveTo(cx - (2.5f * u), cy + (3.0f * u));
            backSheetPath.lineTo(cx - (6.5f * u) + r, cy + (3.0f * u));
            backSheetPath.quadTo(
                    cx - (6.5f * u),
                    cy + (3.0f * u),
                    cx - (6.5f * u),
                    cy + (3.0f * u) - r);
            backSheetPath.lineTo(cx - (6.5f * u), cy - (7.0f * u) + r);
            backSheetPath.quadTo(
                    cx - (6.5f * u),
                    cy - (7.0f * u),
                    cx - (6.5f * u) + r,
                    cy - (7.0f * u));
            backSheetPath.lineTo(cx + (2.5f * u) - r, cy - (7.0f * u));
            backSheetPath.quadTo(
                    cx + (2.5f * u),
                    cy - (7.0f * u),
                    cx + (2.5f * u),
                    cy - (7.0f * u) + r);
            backSheetPath.lineTo(cx + (2.5f * u), cy - (2.5f * u));
            canvas.drawPath(backSheetPath, strokePaint);

            // Front rounded rect
            frontRect.set(
                    cx - (2.5f * u),
                    cy - (2.5f * u),
                    cx + (6.5f * u),
                    cy + (7.5f * u));
            canvas.drawRoundRect(frontRect, r, r, strokePaint);
        }
    }

    private static final class MoreVertVectorDrawable extends TerminalVectorIcons {
        MoreVertVectorDrawable(float density, int iconColor) {
            super(density, iconColor, 1.75f, 20f, 20f);
            strokePaint.setStyle(Paint.Style.FILL);
        }

        @Override
        public void draw(Canvas canvas) {
            Rect b = getBounds();
            if (b.isEmpty()) {
                return;
            }
            float span = Math.min(b.width(), b.height());
            float scale = Math.min(1f, span / (20f * density));
            float u = density * scale;

            float cx = b.exactCenterX();
            float cy = b.exactCenterY();
            float dotR = 1.65f * u;

            canvas.drawCircle(cx, cy - (5.5f * u), dotR, strokePaint);
            canvas.drawCircle(cx, cy, dotR, strokePaint);
            canvas.drawCircle(cx, cy + (5.5f * u), dotR, strokePaint);
        }
    }

    private static final class PlusVectorDrawable extends TerminalVectorIcons {
        PlusVectorDrawable(float density, int iconColor) {
            super(density, iconColor, 2.0f, 20f, 20f);
        }

        @Override
        public void draw(Canvas canvas) {
            Rect b = getBounds();
            if (b.isEmpty()) {
                return;
            }
            float span = Math.min(b.width(), b.height());
            float scale = Math.min(1f, span / (20f * density));
            strokePaint.setStrokeWidth(Math.max(1f, baseStrokeWidthPx * scale));
            float u = density * scale;

            float cx = b.exactCenterX();
            float cy = b.exactCenterY();
            float arm = 6.5f * u;

            canvas.drawLine(cx - arm, cy, cx + arm, cy, strokePaint);
            canvas.drawLine(cx, cy - arm, cx, cy + arm, strokePaint);
        }
    }

    private static final class SettingsGearVectorDrawable extends TerminalVectorIcons {
        SettingsGearVectorDrawable(float density, int iconColor) {
            super(density, iconColor, 1.75f, 20f, 20f);
        }

        @Override
        public void draw(Canvas canvas) {
            Rect b = getBounds();
            if (b.isEmpty()) {
                return;
            }
            float span = Math.min(b.width(), b.height());
            float scale = Math.min(1f, span / (20f * density));
            strokePaint.setStrokeWidth(Math.max(1f, baseStrokeWidthPx * scale));
            float u = density * scale;

            float cx = b.exactCenterX();
            float cy = b.exactCenterY();
            float innerR = 2.6f * u;
            float ringR = 5.4f * u;
            float tipR = 7.6f * u;

            canvas.drawCircle(cx, cy, innerR, strokePaint);
            canvas.drawCircle(cx, cy, ringR, strokePaint);

            for (int i = 0; i < 8; i++) {
                double rad = i * (Math.PI / 4.0);
                float cos = (float) Math.cos(rad);
                float sin = (float) Math.sin(rad);
                canvas.drawLine(
                        cx + (ringR * cos),
                        cy + (ringR * sin),
                        cx + (tipR * cos),
                        cy + (tipR * sin),
                        strokePaint);
            }
        }
    }

    private static final class KeyboardVectorDrawable extends TerminalVectorIcons {
        private final boolean hideChevron;
        private final RectF deckRect = new RectF();
        private final Path chevronPath = new Path();

        KeyboardVectorDrawable(float density, int iconColor, boolean hideChevron) {
            super(density, iconColor, 1.7f, 22f, 20f);
            this.hideChevron = hideChevron;
        }

        @Override
        public void draw(Canvas canvas) {
            Rect b = getBounds();
            if (b.isEmpty()) {
                return;
            }
            float scaleX = b.width() / (22f * density);
            float scaleY = b.height() / (20f * density);
            float scale = Math.min(1f, Math.min(scaleX, scaleY));
            strokePaint.setStrokeWidth(Math.max(1f, baseStrokeWidthPx * scale));
            float u = density * scale;

            float cx = b.exactCenterX();
            float cy = b.exactCenterY();
            float r = 2.1f * u;

            if (!hideChevron) {
                deckRect.set(cx - (8.2f * u), cy - (5.4f * u), cx + (8.2f * u), cy + (5.4f * u));
                canvas.drawRoundRect(deckRect, r, r, strokePaint);

                float[] cols = {-4.8f, -1.6f, 1.6f, 4.8f};
                float row1Y = cy - (2.1f * u);
                float row2Y = cy + (0.35f * u);
                float capHalf = 0.55f * u;
                for (float col : cols) {
                    float kx = cx + (col * u);
                    canvas.drawLine(kx - capHalf, row1Y, kx + capHalf, row1Y, strokePaint);
                    canvas.drawLine(kx - capHalf, row2Y, kx + capHalf, row2Y, strokePaint);
                }
                canvas.drawLine(
                        cx - (3.8f * u),
                        cy + (2.9f * u),
                        cx + (3.8f * u),
                        cy + (2.9f * u),
                        strokePaint);
            } else {
                deckRect.set(cx - (8.0f * u), cy - (6.8f * u), cx + (8.0f * u), cy + (1.8f * u));
                canvas.drawRoundRect(deckRect, r, r, strokePaint);

                float[] cols = {-4.6f, -1.55f, 1.55f, 4.6f};
                float rowY = cy - (4.0f * u);
                float capHalf = 0.5f * u;
                for (float col : cols) {
                    float kx = cx + (col * u);
                    canvas.drawLine(kx - capHalf, rowY, kx + capHalf, rowY, strokePaint);
                }
                canvas.drawLine(
                        cx - (3.6f * u),
                        cy - (0.9f * u),
                        cx + (3.6f * u),
                        cy - (0.9f * u),
                        strokePaint);

                chevronPath.rewind();
                chevronPath.moveTo(cx - (3.1f * u), cy + (4.3f * u));
                chevronPath.lineTo(cx, cy + (7.1f * u));
                chevronPath.lineTo(cx + (3.1f * u), cy + (4.3f * u));
                canvas.drawPath(chevronPath, strokePaint);
            }
        }
    }

    private static final class ClipboardPasteVectorDrawable extends TerminalVectorIcons {
        private final RectF clipRect = new RectF();
        private final Path boardPath = new Path();

        ClipboardPasteVectorDrawable(float density, int iconColor) {
            super(density, iconColor, 1.75f, 20f, 20f);
        }

        @Override
        public void draw(Canvas canvas) {
            Rect b = getBounds();
            if (b.isEmpty()) {
                return;
            }
            float span = Math.min(b.width(), b.height());
            float scale = Math.min(1f, span / (20f * density));
            strokePaint.setStrokeWidth(Math.max(1f, baseStrokeWidthPx * scale));
            float u = density * scale;

            float cx = b.exactCenterX();
            float cy = b.exactCenterY();

            // Top centered clipboard clasp
            float clipHalfW = 2.7f * u;
            float clipR = 1.2f * u;
            clipRect.set(
                    cx - clipHalfW,
                    cy - (7.4f * u),
                    cx + clipHalfW,
                    cy - (4.2f * u));
            canvas.drawRoundRect(clipRect, clipR, clipR, strokePaint);

            // Open-top rounded board joining cleanly at the clasp shoulders
            float left = cx - (6.0f * u);
            float right = cx + (6.0f * u);
            float top = cy - (5.6f * u);
            float bottom = cy + (7.4f * u);
            float br = 2.0f * u;

            boardPath.rewind();
            boardPath.moveTo(cx - clipHalfW, top);
            boardPath.lineTo(left + br, top);
            boardPath.quadTo(left, top, left, top + br);
            boardPath.lineTo(left, bottom - br);
            boardPath.quadTo(left, bottom, left + br, bottom);
            boardPath.lineTo(right - br, bottom);
            boardPath.quadTo(right, bottom, right, bottom - br);
            boardPath.lineTo(right, top + br);
            boardPath.quadTo(right, top, right - br, top);
            boardPath.lineTo(cx + clipHalfW, top);
            canvas.drawPath(boardPath, strokePaint);

            // Two crisp document content lines inside the clipboard
            canvas.drawLine(
                    cx - (3.1f * u),
                    cy + (0.1f * u),
                    cx + (3.1f * u),
                    cy + (0.1f * u),
                    strokePaint);
            canvas.drawLine(
                    cx - (3.1f * u),
                    cy + (3.3f * u),
                    cx + (1.5f * u),
                    cy + (3.3f * u),
                    strokePaint);
        }
    }

    private static final class ComposerModeVectorDrawable extends TerminalVectorIcons {
        private static final int LIVE_BOLT_FILL_COLOR = 0x2EC4162A;
        private static final int BASE_BOLT_FILL_ALPHA = 0x2E;

        private final boolean liveRawMode;
        private final Paint boltFillPaint;
        private final Path glyphPath = new Path();
        private final Path accentPath = new Path();

        ComposerModeVectorDrawable(float density, int iconColor, boolean liveRawMode) {
            super(density, iconColor, 1.8f, 20f, 20f);
            this.liveRawMode = liveRawMode;
            this.boltFillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
            this.boltFillPaint.setStyle(Paint.Style.FILL);
            this.boltFillPaint.setColor(LIVE_BOLT_FILL_COLOR);
        }

        @Override
        public void setAlpha(int alpha) {
            int clamped = Math.max(0, Math.min(255, alpha));
            boltFillPaint.setAlpha(Math.round(BASE_BOLT_FILL_ALPHA * (clamped / 255f)));
            super.setAlpha(clamped);
        }

        @Override
        public void setColorFilter(ColorFilter colorFilter) {
            boltFillPaint.setColorFilter(colorFilter);
            super.setColorFilter(colorFilter);
        }

        @Override
        public void draw(Canvas canvas) {
            Rect b = getBounds();
            if (b.isEmpty()) {
                return;
            }
            float span = Math.min(b.width(), b.height());
            float scale = Math.min(1f, span / (20f * density));
            strokePaint.setStrokeWidth(Math.max(1f, baseStrokeWidthPx * scale));
            float u = density * scale;

            float cx = b.exactCenterX();
            float cy = b.exactCenterY();

            if (liveRawMode) {
                // Live Raw streaming mode: crisp geometric lightning bolt
                glyphPath.rewind();
                glyphPath.moveTo(cx + (1.4f * u), cy - (7.6f * u));
                glyphPath.lineTo(cx - (5.2f * u), cy + (0.8f * u));
                glyphPath.lineTo(cx - (0.3f * u), cy + (0.8f * u));
                glyphPath.lineTo(cx - (1.4f * u), cy + (7.6f * u));
                glyphPath.lineTo(cx + (5.2f * u), cy - (0.8f * u));
                glyphPath.lineTo(cx + (0.3f * u), cy - (0.8f * u));
                glyphPath.close();
                canvas.drawPath(glyphPath, boltFillPaint);
                canvas.drawPath(glyphPath, strokePaint);
            } else {
                // Buffered Line Editor mode: rounded compose box + angled edit pencil
                float left = cx - (6.8f * u);
                float top = cy - (5.2f * u);
                float right = cx + (5.2f * u);
                float bottom = cy + (6.8f * u);
                float r = 2.0f * u;

                glyphPath.rewind();
                glyphPath.moveTo(cx + (0.4f * u), top);
                glyphPath.lineTo(left + r, top);
                glyphPath.quadTo(left, top, left, top + r);
                glyphPath.lineTo(left, bottom - r);
                glyphPath.quadTo(left, bottom, left + r, bottom);
                glyphPath.lineTo(right - r, bottom);
                glyphPath.quadTo(right, bottom, right, bottom - r);
                glyphPath.lineTo(right, cy - (0.4f * u));
                canvas.drawPath(glyphPath, strokePaint);

                // Angled compose pencil nib entering from top-right into the editor box
                accentPath.rewind();
                accentPath.moveTo(cx - (1.5f * u), cy + (2.5f * u));
                accentPath.lineTo(cx - (0.8f * u), cy - (0.3f * u));
                accentPath.lineTo(cx + (4.9f * u), cy - (6.0f * u));
                accentPath.lineTo(cx + (7.0f * u), cy - (3.9f * u));
                accentPath.lineTo(cx + (1.3f * u), cy + (1.8f * u));
                accentPath.close();
                canvas.drawPath(accentPath, strokePaint);
            }
        }
    }
}

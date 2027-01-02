# ADR-MOB-ARCH-004 & ADR-MOB-ARCH-005: Mobile Portrait Cursor & Viewport Policy

- **Status:** Accepted (`Wave MOB-INS`, Phase-2 `MOB-INS-ARCH-CT-E2`; depends on `chaos-terminal#424`)
- **Code/Tests:** `MobileCursorAndStripPolicy.java`, `MobileCursorAndStripPolicyTest.java`, `scripts/check_mobile_portrait_ergonomics_gate.py`

## ADR-MOB-ARCH-004: Single Primary Cursor Law & Reduced-Motion Parity
On `< 80`-col mobile portrait viewports, rendering both a blinking composer caret and a solid terminal cursor causes split focus. `resolveCursorFocus(rawInputMode, imeVisible, hasDraftText, hasWindowFocus, modalOrDrawerOpen, reducedMotion)` enforces:
- **Modal open or unfocused window:** `composerCaretVisible=false`, `terminalCursorAlpha=0x38`, `blinkAllowed=false`.
- **Composer active (`!rawInputMode && (imeVisible || hasDraftText)`):** `composerCaretVisible=true`, `terminalCursorAlpha=0x61`, `blinkAllowed=!reducedMotion`.
- **Terminal primary (default/raw):** `composerCaretVisible=false`, `terminalCursorAlpha=0xFF`, `blinkAllowed=false`.

**Invariant (all 64 states):** `!(composerCaretVisible && terminalCursorAlpha == 0xFF)`.

## ADR-MOB-ARCH-005: Boundary-Aware Strip Fading & `< 80`-Col Budgets
1. **Proportional fade:** `computeProportionalEdgeFadeStrength(scrollOffsetPx, viewportExtentPx, contentRangePx, fadeZonePx)` computes `long remainingPx = (long) contentRangePx - viewportExtentPx - scrollOffsetPx;` to prevent signed 32-bit overflow. It returns `0.0f` when `fadeZonePx <= 0`, `viewportExtentPx <= 0`, `contentRangePx <= viewportExtentPx`, `scrollOffsetPx <= 0`, or `remainingPx <= 0`; else `(float) Math.min(1.0, remainingPx / (double) fadeZonePx)` so resting chips are never alpha-sliced.
2. **Viewport tiers (`classifyColumns`):** `ULTRA_NARROW` (`<45`), `MOBILE_PORTRAIT` (`45..74`, canonical `69`), `COMPACT_TABLET` (`75..99`), `DESKTOP` (`>=100`).
3. **Wrap budgets:** `safeAutowrapBudget(cols) = Math.max(1, cols - 1)` (`68` at `69`); `recommendedUrlWrapJoinRows(cols)` returns `6` (`<80`), `3` (`80..119`), `2` (`>=120`).

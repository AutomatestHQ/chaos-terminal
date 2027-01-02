import Foundation
#if canImport(CoreText)
import CoreText
#endif
#if canImport(SwiftUI)
import SwiftUI
#endif
#if canImport(UIKit)
import UIKit
#endif
#if canImport(AppKit)
import AppKit
#endif

/// Caliber Design System v2.1 (`caliber-v1`) shared motion laws [11]..[20],
/// 0ms PTY frequency gate, and 12-component 8-state SwiftTerm 2.0 UI kit
/// for iOS, iPadOS, and macOS.
public enum CaliberTerminalTokens {
    public static let geometryId = "caliber-v1"
    public static let version = "2.1"

    // Light L0 -> L1 -> L2
    public static let lightL0CanvasHex = "#FFFFFF"
    public static let lightL1SurfaceHex = "#F8FAFC"
    public static let lightL2ElevatedHex = "#F1F5F9"
    public static let lightBorderHex = "#CBD5E1"
    public static let lightInteractiveBorderHex = "#526378"
    public static let lightInkHex = "#181D27"
    public static let lightMutedHex = "#475569"
    public static let lightCtaHex = "#C4162A"

    // Dark L0 -> L1 -> L2
    public static let darkL0CanvasHex = "#0F172A"
    public static let darkL1SurfaceHex = "#162033"
    public static let darkL2ElevatedHex = "#1E293B"
    public static let darkBorderHex = "#64748B"
    public static let darkInteractiveBorderHex = "#64748B"
    public static let darkInkHex = "#FFFFFF"
    public static let darkMutedHex = "#94A3B8"
    // Reserved strictly for dark CTA button fill.
    public static let darkCtaHex = "#E11D48"

    // Non-PTY 3-size chrome typography scale (Caliber v2.1: 14 / 12.5 / 11pt)
    public static let chromeTextPrimaryPt: Double = 14.0
    public static let chromeTextSecondaryPt: Double = 12.5
    public static let chromeTextMetaPt: Double = 11.0

    // Semantic status dots & error text split by polarity (matches ThemePalette)
    public static let statusConnectedLightHex = "#15803D"
    public static let statusConnectedDarkHex = "#22C55E"
    public static let statusReconnectingLightHex = "#B45309"
    public static let statusReconnectingDarkHex = "#F59E0B"
    public static let statusErrorLightHex = "#C4162A"
    public static let statusErrorDarkTextHex = "#F87171"
    public static let statusInactiveLightHex = "#526378"
    public static let statusInactiveDarkHex = "#64748B"
    public static let statusRunningLightHex = "#0369A1"
    public static let statusRunningDarkHex = "#38BDF8"

    // Typography & cold-start tokens
    public static let calmPillPrefix = "\u{25CF} "
    public static let fontFeatureSpec = "tabular-nums slashed-zero"
    public static let displayLineHeightMultiplier: Double = 1.15
    public static let bodyFontWeight = 400
    public static let cachedShellMs = 0
    public static let launchFanoutMaxMs = 400

    public static func concentricOuterRadius(innerRadius: Double, padding: Double) -> Double {
        max(0, innerRadius) + max(0, padding)
    }

    #if canImport(CoreText)
    /// Builds a CoreText font with tabular numbers and slashed zero enabled.
    public static func makeTabularSlashedZeroFont(size: CGFloat, bold: Bool = false) -> CTFont {
        let uiType: CTFontUIFontType = bold ? .emphasizedSystem : .system
        let base =
            CTFontCreateUIFontForLanguage(uiType, size, nil)
            ?? CTFontCreateWithName("Helvetica" as CFString, size, nil)
        let features: [[CFString: Any]] = [
            [
                kCTFontFeatureTypeIdentifierKey: kNumberSpacingType,
                kCTFontFeatureSelectorIdentifierKey: kMonospacedNumbersSelector,
            ],
            [
                kCTFontFeatureTypeIdentifierKey: kTypographicExtrasType,
                kCTFontFeatureSelectorIdentifierKey: kSlashedZeroOnSelector,
            ],
        ]
        let attrs: [CFString: Any] = [
            kCTFontFeatureSettingsAttribute: features,
        ]
        let descriptor = CTFontDescriptorCreateCopyWithAttributes(
            CTFontCopyFontDescriptor(base),
            attrs as CFDictionary
        )
        return CTFontCreateWithFontDescriptor(descriptor, size, nil)
    }
    #endif
}

public enum CaliberComponentState: String, CaseIterable, Sendable {
    case `default` = "default"
    case hover = "hover"
    case focusVisible = "focus_visible"
    case active = "active"
    case disabled = "disabled"
    case loading = "loading"
    case empty = "empty"
    case error = "error"
}

public enum CaliberComponentId: String, CaseIterable, Sendable {
    case squircleBadge = "CaliberSquircleBadge"
    case actionButton = "CaliberActionButton"
    case calmPill = "CaliberCalmPill"
    case cardSurface = "CaliberCardSurface"
    case sharedModalSheet = "CaliberSharedModalSheet"
    case segmentedSwitch = "CaliberSegmentedSwitch"
    case statusIndicator = "CaliberStatusIndicator"
    case disclosurePanel = "CaliberDisclosurePanel"
    case toastBanner = "CaliberToastBanner"
    case searchCommandBar = "CaliberSearchCommandBar"
    case metricTile = "CaliberMetricTile"
    case emptyErrorState = "CaliberEmptyErrorState"
}

/// Motion laws [11]..[20] for SwiftTerm 2.0 on iOS/iPadOS/macOS.
public enum CaliberTerminalMotion {
    @MainActor
    public static var isSystemReduceMotionEnabled: Bool {
        #if canImport(UIKit)
        return UIAccessibility.isReduceMotionEnabled
        #elseif canImport(AppKit)
        return NSWorkspace.shared.accessibilityDisplayShouldReduceMotion
        #else
        return false
        #endif
    }

    /// [11] ConfirmPulse (220ms, never from scale 0).
    public enum ConfirmPulse {
        public static let durationMs = 220
        public static let scalePeak: Double = 1.035
        public static let scaleRest: Double = 1.0

        public static func durationSeconds(reducedMotion: Bool) -> Double {
            reducedMotion ? 0.0 : Double(durationMs) / 1000.0
        }
    }

    /// [12] SharedElementMorph (320ms, zero PTY fd detach, zero SIGWINCH).
    public enum SharedElementMorph {
        public static let durationMs = 320
        public static let detachesPtyFd = false
        public static let sigwinchCount = 0

        public static func durationSeconds(reducedMotion: Bool) -> Double {
            reducedMotion ? 0.0 : Double(durationMs) / 1000.0
        }
    }

    /// [13] OpticalIconSwap (180ms opacity + 0.92 -> 1.0 scale).
    public enum OpticalIconSwap {
        public static let durationMs = 180
        public static let scaleFrom: Double = 0.92
        public static let scaleTo: Double = 1.0

        public static func durationSeconds(reducedMotion: Bool) -> Double {
            reducedMotion ? 0.0 : Double(durationMs) / 1000.0
        }
    }

    /// [14] RubberBandBoundary: d' = (0.55 * |d| * R) / (|d| + 0.55 * R), overflow-safe.
    public enum RubberBandBoundary {
        public static let resistanceC: Double = 0.55

        public static func compute(distance: Double, dimension: Double) -> Double {
            guard distance.isFinite, dimension.isFinite, dimension > 0 else {
                return 0
            }
            let absD = abs(distance)
            guard absD > 0 else { return 0 }
            let mag: Double
            if absD >= dimension {
                let ratio = dimension / absD
                mag = (resistanceC * dimension) / (1.0 + resistanceC * ratio)
            } else {
                let ratio = absD / dimension
                mag = (resistanceC * absD) / (ratio + resistanceC)
            }
            return distance < 0 ? -mag : mag
        }
    }

    /// [15] MaskedDirectionalReveal (240ms restrained directional settle).
    public enum MaskedDirectionalReveal {
        public static let durationMs = 240
        public static let offsetPt: Double = 12.0

        public static func durationSeconds(reducedMotion: Bool) -> Double {
            reducedMotion ? 0.0 : Double(durationMs) / 1000.0
        }
    }

    /// [16] StagedFocusScrim (blur <= 8px).
    public enum StagedFocusScrim {
        public static let scrimEnterMs = 180
        public static let sheetEnterMs = 260
        public static let targetOpacity: Double = 0.60
        public static let maxBlurPx: Double = 8.0

        public static func clampedBlur(_ requested: Double) -> Double {
            guard requested.isFinite, requested > 0 else { return 0 }
            return min(maxBlurPx, requested)
        }
    }

    /// [17] FrequencyZeroGate: 0ms for PTY output, keybar, command palette nav, 0 SIGWINCH.
    public enum FrequencyZeroGate {
        public static let highFrequencyDurationMs = 0
        public static let sigwinchCount = 0
        public static let maxBlurPx: Double = 8.0

        public enum PathKind: Sendable {
            case ptyOutput
            case keybarKeystroke
            case commandPaletteNav
            case arrowNav
            case tabModifier
            case lowFreqConfirm
            case lowFreqSheet
            case lowFreqIcon

            public var isHighFrequency: Bool {
                switch self {
                case .ptyOutput, .keybarKeystroke, .commandPaletteNav, .arrowNav, .tabModifier:
                    return true
                case .lowFreqConfirm, .lowFreqSheet, .lowFreqIcon:
                    return false
                }
            }
        }

        public static func durationMs(
            for path: PathKind,
            nominalMs: Int,
            reducedMotion: Bool
        ) -> Int {
            if reducedMotion || path.isHighFrequency || nominalMs <= 0 {
                return highFrequencyDurationMs
            }
            return min(nominalMs, DohertyFlowBudget.maxSettleMs)
        }
    }

    /// [18] FittsHitTargetGuard: 48pt house default (exceeds 44pt HIG) / 48dp Android / 40px Web / 36px Desktop.
    public enum FittsHitTargetGuard {
        public static let iosMinPt: Double = 48.0
        public static let androidMinDp: Double = 48.0
        public static let keyDockMinPt: Double = 48.0
        public static let webMinPx: Double = 40.0
        public static let desktopMinPx: Double = 36.0
    }

    /// [19] HicksProgressiveDisclosure: max 1 primary CTA per card/sheet/screen.
    public enum HicksProgressiveDisclosure {
        public static let primaryCtaMax = 1

        public static func isValidPrimaryCtaCount(_ count: Int) -> Bool {
            count >= 0 && count <= primaryCtaMax
        }

        @discardableResult
        public static func requireSinglePrimaryCta(_ count: Int) -> Int {
            precondition(
                isValidPrimaryCtaCount(count),
                "Hick's Law violation: primaryCtaCount=\(count) exceeds primaryCtaMax=\(primaryCtaMax)"
            )
            return count
        }
    }

    /// [20] DohertyFlowBudget: <= 100ms sync ack, <= 380ms settle (spec ceiling 400ms).
    public enum DohertyFlowBudget {
        public static let maxAckMs = 100
        public static let maxSettleMs = 380
        public static let specCeilingMs = 400

        public static func isWithinBudget(ackMs: Int, settleMs: Int) -> Bool {
            ackMs >= 0 && ackMs <= maxAckMs && settleMs >= 0 && settleMs <= maxSettleMs
        }
    }
}

#if canImport(SwiftUI)
@available(iOS 15, macOS 12, *)
private extension Color {
    init(caliberHex: UInt32, opacity: Double = 1.0) {
        let r = Double((caliberHex >> 16) & 0xFF) / 255.0
        let g = Double((caliberHex >> 8) & 0xFF) / 255.0
        let b = Double(caliberHex & 0xFF) / 255.0
        self.init(.sRGB, red: r, green: g, blue: b, opacity: opacity)
    }
}

@available(iOS 15, macOS 12, *)
private extension Font {
    static func caliberTabularZero(size: CGFloat, bold: Bool = false) -> Font {
        #if canImport(CoreText)
        return Font(CaliberTerminalTokens.makeTabularSlashedZeroFont(size: size, bold: bold))
        #else
        return .system(size: size, weight: bold ? .semibold : .regular)
        #endif
    }
}

@available(iOS 15, macOS 12, *)
public struct CaliberPalette: Sendable {
    public let isLight: Bool
    public var l0Canvas: Color { Color(caliberHex: isLight ? 0xFFFFFF : 0x0F172A) }
    public var l1Surface: Color { Color(caliberHex: isLight ? 0xF8FAFC : 0x162033) }
    public var l2Elevated: Color { Color(caliberHex: isLight ? 0xF1F5F9 : 0x1E293B) }
    public var border: Color { Color(caliberHex: isLight ? 0xCBD5E1 : 0x64748B) }
    public var interactiveBorder: Color { Color(caliberHex: isLight ? 0x526378 : 0x64748B) }
    public var ink: Color { Color(caliberHex: isLight ? 0x181D27 : 0xFFFFFF) }
    public var muted: Color { Color(caliberHex: isLight ? 0x475569 : 0x94A3B8) }
    public var cta: Color { Color(caliberHex: isLight ? 0xC4162A : 0xE11D48) }
    public var errorText: Color { Color(caliberHex: isLight ? 0xC4162A : 0xF87171) }
    public var statusConnected: Color { Color(caliberHex: isLight ? 0x15803D : 0x22C55E) }
    public var statusReconnecting: Color { Color(caliberHex: isLight ? 0xB45309 : 0xF59E0B) }
    public var statusInactive: Color { Color(caliberHex: isLight ? 0x526378 : 0x64748B) }
    public var focusRing: Color { Color(caliberHex: isLight ? 0x00335C : 0xCBD5E1) }

    public init(colorScheme: ColorScheme) {
        self.isLight = (colorScheme == .light)
    }
}

@available(iOS 15, macOS 12, *)
public struct CaliberSquircleBadge: View {
    public let label: String
    public let state: CaliberComponentState
    @Environment(\.colorScheme) private var colorScheme

    public init(label: String, state: CaliberComponentState = .default) {
        self.label = label
        self.state = state
    }

    public var body: some View {
        let pal = CaliberPalette(colorScheme: colorScheme)
        HStack(spacing: 4) {
            if state == .loading { ProgressView().controlSize(.small) }
            Text(label)
                .font(.caliberTabularZero(size: 13, bold: true))
                .monospacedDigit()
                .foregroundStyle(state == .error ? pal.errorText : pal.ink)
        }
        .frame(
            minWidth: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt,
            minHeight: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt
        )
        .background(pal.l1Surface, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(
                    state == .error ? pal.errorText : (state == .focusVisible ? pal.focusRing : pal.border),
                    lineWidth: state == .focusVisible ? 2 : 1
                )
        )
        .opacity(state == .disabled ? 0.55 : 1.0)
    }
}

@available(iOS 15, macOS 12, *)
public struct CaliberActionButton: View {
    public let title: String
    public let isPrimary: Bool
    public let containerPrimaryCtaCount: Int
    public let state: CaliberComponentState
    public let applyDisabledOpacity: Bool
    public let action: () -> Void
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    public init(
        title: String,
        isPrimary: Bool = true,
        containerPrimaryCtaCount: Int,
        state: CaliberComponentState = .default,
        applyDisabledOpacity: Bool = true,
        action: @escaping () -> Void
    ) {
        CaliberTerminalMotion.HicksProgressiveDisclosure.requireSinglePrimaryCta(
            containerPrimaryCtaCount
        )
        precondition(
            !isPrimary
                || containerPrimaryCtaCount
                    == CaliberTerminalMotion.HicksProgressiveDisclosure.primaryCtaMax,
            "Hick's Law violation: primary button requires containerPrimaryCtaCount=\(CaliberTerminalMotion.HicksProgressiveDisclosure.primaryCtaMax), got \(containerPrimaryCtaCount)"
        )
        self.title = title
        self.isPrimary = isPrimary
        self.containerPrimaryCtaCount = containerPrimaryCtaCount
        self.state = state
        self.applyDisabledOpacity = applyDisabledOpacity
        self.action = action
    }

    public var body: some View {
        let pal = CaliberPalette(colorScheme: colorScheme)
        let usePrimaryFill = isPrimary && state != .error
        Button(action: action) {
            HStack(spacing: 8) {
                if state == .loading { ProgressView().controlSize(.small) }
                Text(title)
                    .font(.system(size: 14, weight: .semibold))
            }
            .foregroundStyle(usePrimaryFill ? Color.white : (state == .error ? pal.errorText : pal.ink))
            .padding(.horizontal, 16)
            .frame(
                minWidth: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt,
                minHeight: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt
            )
            .background(
                usePrimaryFill ? pal.cta : pal.l1Surface,
                in: RoundedRectangle(cornerRadius: 12, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(
                        state == .focusVisible
                            ? pal.focusRing
                            : (usePrimaryFill ? Color.clear : (state == .error ? pal.errorText : pal.border)),
                        lineWidth: state == .focusVisible ? 2 : (usePrimaryFill ? 0 : 1)
                    )
            )
        }
        .buttonStyle(.plain)
        .disabled(state == .disabled || state == .loading)
        .opacity(
            state == .disabled
                ? (applyDisabledOpacity ? 0.55 : 1.0)
                : (state == .active ? 0.88 : 1.0)
        )
        .animation(
            reduceMotion
                ? nil
                : .easeOut(duration: CaliberTerminalMotion.ConfirmPulse.durationSeconds(reducedMotion: reduceMotion)),
            value: state
        )
    }
}

@available(iOS 15, macOS 12, *)
public struct CaliberCalmPill: View {
    public let label: String
    public let dotColor: Color
    public let state: CaliberComponentState
    @Environment(\.colorScheme) private var colorScheme

    public init(label: String, dotColor: Color, state: CaliberComponentState = .default) {
        self.label = label
        self.dotColor = dotColor
        self.state = state
    }

    public var body: some View {
        let pal = CaliberPalette(colorScheme: colorScheme)
        HStack(spacing: 4) {
            if state == .loading {
                ProgressView().controlSize(.small)
            } else {
                Text(CaliberTerminalTokens.calmPillPrefix.trimmingCharacters(in: .whitespaces))
                    .foregroundStyle(dotColor)
            }
            Text(label).foregroundStyle(state == .error ? pal.errorText : pal.ink)
        }
        .font(.system(size: 12, weight: .regular))
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .frame(
            minWidth: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt,
            minHeight: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt
        )
        .background(pal.l1Surface, in: Capsule())
        .overlay(
            Capsule().stroke(
                state == .error ? pal.errorText : (state == .focusVisible ? pal.focusRing : pal.border),
                lineWidth: state == .focusVisible ? 2 : 1
            )
        )
        .opacity(state == .disabled ? 0.55 : 1.0)
    }
}

@available(iOS 15, macOS 12, *)
public struct CaliberCardSurface<Content: View>: View {
    public let tier: Int
    public let innerRadius: Double
    public let padding: Double
    public let containerPrimaryCtaCount: Int
    public let state: CaliberComponentState
    public let content: Content
    @Environment(\.colorScheme) private var colorScheme

    public init(
        tier: Int = 1,
        innerRadius: Double = 8,
        padding: Double = 12,
        containerPrimaryCtaCount: Int,
        state: CaliberComponentState = .default,
        @ViewBuilder content: () -> Content
    ) {
        CaliberTerminalMotion.HicksProgressiveDisclosure.requireSinglePrimaryCta(
            containerPrimaryCtaCount
        )
        self.tier = tier
        self.innerRadius = innerRadius
        self.padding = padding
        self.containerPrimaryCtaCount = containerPrimaryCtaCount
        self.state = state
        self.content = content()
    }

    public var body: some View {
        let pal = CaliberPalette(colorScheme: colorScheme)
        let bg = tier <= 0 ? pal.l0Canvas : (tier == 1 ? pal.l1Surface : pal.l2Elevated)
        let outer = CaliberTerminalTokens.concentricOuterRadius(innerRadius: innerRadius, padding: padding)
        content
            .padding(padding)
            .background(bg, in: RoundedRectangle(cornerRadius: outer, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: outer, style: .continuous)
                    .stroke(
                        state == .error ? pal.errorText : (state == .focusVisible ? pal.focusRing : pal.border),
                        lineWidth: state == .focusVisible ? 2 : 1
                    )
            )
            .opacity(state == .disabled ? 0.55 : 1.0)
    }
}

@available(iOS 15, macOS 12, *)
public struct CaliberSharedModalSheet<Content: View>: View {
    public let title: String
    public let containerPrimaryCtaCount: Int
    public let state: CaliberComponentState
    public let onDismiss: () -> Void
    public let content: Content
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    public init(
        title: String,
        containerPrimaryCtaCount: Int,
        state: CaliberComponentState = .default,
        onDismiss: @escaping () -> Void,
        @ViewBuilder content: () -> Content
    ) {
        CaliberTerminalMotion.HicksProgressiveDisclosure.requireSinglePrimaryCta(
            containerPrimaryCtaCount
        )
        self.title = title
        self.containerPrimaryCtaCount = containerPrimaryCtaCount
        self.state = state
        self.onDismiss = onDismiss
        self.content = content()
    }

    public var body: some View {
        let pal = CaliberPalette(colorScheme: colorScheme)
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                if state == .loading { ProgressView().controlSize(.small) }
                Text(title)
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(state == .error ? pal.errorText : pal.ink)
                Spacer()
                Button(action: onDismiss) {
                    Text("\u{2715}")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(pal.muted)
                        .frame(
                            minWidth: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt,
                            minHeight: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt
                        )
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Close \(title)")
            }
            content
        }
        .padding(16)
        .background(pal.l1Surface, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .stroke(
                    state == .error ? pal.errorText : (state == .focusVisible ? pal.focusRing : pal.border),
                    lineWidth: state == .focusVisible ? 2 : 1
                )
        )
        .disabled(state == .disabled || state == .loading)
        .opacity(state == .disabled ? 0.55 : 1.0)
        .animation(
            reduceMotion
                ? nil
                : .easeOut(duration: CaliberTerminalMotion.SharedElementMorph.durationSeconds(reducedMotion: reduceMotion)),
            value: state
        )
    }
}

@available(iOS 15, macOS 12, *)
public struct CaliberSegmentedSwitch: View {
    public let options: [String]
    @Binding public var selectedIndex: Int
    public let state: CaliberComponentState
    @Environment(\.colorScheme) private var colorScheme

    public init(options: [String], selectedIndex: Binding<Int>, state: CaliberComponentState = .default) {
        self.options = options
        self._selectedIndex = selectedIndex
        self.state = state
    }

    public var body: some View {
        let pal = CaliberPalette(colorScheme: colorScheme)
        let safeSelected = options.indices.contains(selectedIndex) ? selectedIndex : 0
        HStack(spacing: 4) {
            if state == .loading { ProgressView().controlSize(.small) }
            ForEach(Array(options.enumerated()), id: \.offset) { idx, label in
                let isSelected = (safeSelected == idx)
                Button {
                    guard options.indices.contains(idx) else { return }
                    selectedIndex = idx
                } label: {
                    Text(label)
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(isSelected ? pal.ink : pal.muted)
                        .frame(maxWidth: .infinity, minHeight: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt)
                        .background(
                            isSelected ? pal.l2Elevated : Color.clear,
                            in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                        )
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(isSelected ? .isSelected : [])
            }
        }
        .padding(4)
        .background(pal.l1Surface, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(state == .error ? pal.errorText : pal.border, lineWidth: 1)
        )
        .disabled(state == .disabled || state == .loading)
        .opacity(state == .disabled ? 0.55 : 1.0)
    }
}

@available(iOS 15, macOS 12, *)
public struct CaliberStatusIndicator: View {
    public let label: String
    public let dotColor: Color
    public let state: CaliberComponentState

    public init(label: String, dotColor: Color, state: CaliberComponentState = .default) {
        self.label = label
        self.dotColor = dotColor
        self.state = state
    }

    public var body: some View {
        CaliberCalmPill(label: label, dotColor: dotColor, state: state)
    }
}

@available(iOS 15, macOS 12, *)
public struct CaliberDisclosurePanel<Content: View>: View {
    public let label: String
    public let containerPrimaryCtaCount: Int
    @State private var isExpanded: Bool = false
    public let state: CaliberComponentState
    public let content: Content
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    public init(
        label: String,
        containerPrimaryCtaCount: Int,
        state: CaliberComponentState = .default,
        @ViewBuilder content: () -> Content
    ) {
        CaliberTerminalMotion.HicksProgressiveDisclosure.requireSinglePrimaryCta(
            containerPrimaryCtaCount
        )
        self.label = label
        self.containerPrimaryCtaCount = containerPrimaryCtaCount
        self.state = state
        self.content = content()
    }

    public var body: some View {
        let pal = CaliberPalette(colorScheme: colorScheme)
        CaliberCardSurface(tier: 1, containerPrimaryCtaCount: containerPrimaryCtaCount, state: state) {
            DisclosureGroup(isExpanded: $isExpanded) {
                content.padding(.top, 8)
            } label: {
                HStack(spacing: 8) {
                    if state == .loading { ProgressView().controlSize(.small) }
                    Text(label)
                }
            }
            .foregroundStyle(state == .error ? pal.errorText : pal.ink)
            .frame(minHeight: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt)
            .disabled(state == .disabled || state == .loading)
            .transaction { tx in
                if reduceMotion {
                    tx.animation = nil
                }
            }
            .animation(
                reduceMotion
                    ? nil
                    : .easeOut(duration: CaliberTerminalMotion.MaskedDirectionalReveal.durationSeconds(reducedMotion: reduceMotion)),
                value: isExpanded
            )
        }
    }
}

@available(iOS 15, macOS 12, *)
public struct CaliberToastBanner: View {
    public let message: String
    public let dotColor: Color
    public let state: CaliberComponentState
    @Environment(\.colorScheme) private var colorScheme

    public init(message: String, dotColor: Color, state: CaliberComponentState = .default) {
        self.message = message
        self.dotColor = dotColor
        self.state = state
    }

    public var body: some View {
        let pal = CaliberPalette(colorScheme: colorScheme)
        HStack(spacing: 6) {
            if state == .loading {
                ProgressView().controlSize(.small)
            } else {
                Text(CaliberTerminalTokens.calmPillPrefix.trimmingCharacters(in: .whitespaces))
                    .foregroundStyle(dotColor)
            }
            Text(message)
                .foregroundStyle(state == .error ? pal.errorText : pal.ink)
                .lineLimit(2)
        }
        .font(.system(size: 13, weight: .regular))
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .frame(minHeight: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt)
        .background(pal.l1Surface, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(
                    state == .error ? pal.errorText : (state == .focusVisible ? pal.focusRing : pal.border),
                    lineWidth: state == .focusVisible ? 2 : 1
                )
        )
        .opacity(state == .disabled ? 0.55 : 1.0)
    }
}

@available(iOS 15, macOS 12, *)
public struct CaliberSearchCommandBar: View {
    public let label: String
    public let placeholder: String
    @Binding public var query: String
    public let resultCount: Int
    public let state: CaliberComponentState
    @Environment(\.colorScheme) private var colorScheme

    public init(
        label: String,
        placeholder: String = "Type to filter",
        query: Binding<String>,
        resultCount: Int,
        state: CaliberComponentState = .default
    ) {
        self.label = label
        self.placeholder = placeholder
        self._query = query
        self.resultCount = resultCount
        self.state = state
    }

    public var body: some View {
        let pal = CaliberPalette(colorScheme: colorScheme)
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(label).font(.system(size: 12, weight: .medium)).foregroundStyle(pal.muted)
                Spacer()
                if state == .loading { ProgressView().controlSize(.small) }
                Text("\(resultCount)")
                    .font(.caliberTabularZero(size: 12, bold: true))
                    .monospacedDigit()
                    .foregroundStyle(pal.muted)
            }
            TextField(placeholder, text: $query)
                .font(.system(size: 14, weight: .regular))
                .foregroundStyle(state == .error ? pal.errorText : pal.ink)
                .padding(.horizontal, 12)
                .frame(minHeight: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt)
                .background(pal.l1Surface, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .stroke(
                            state == .error
                                ? pal.errorText
                                : (state == .focusVisible ? pal.focusRing : pal.border),
                            lineWidth: state == .focusVisible ? 2 : 1
                        )
                )
                .accessibilityLabel(label)
                // [17] FrequencyZeroGate: 0ms command palette nav
                .transaction { tx in
                    tx.animation = nil
                }
        }
        .disabled(state == .disabled || state == .loading)
        .opacity(state == .disabled ? 0.55 : 1.0)
    }
}

@available(iOS 15, macOS 12, *)
public struct CaliberMetricTile: View {
    public let label: String
    public let value: String
    public let state: CaliberComponentState
    @Environment(\.colorScheme) private var colorScheme

    public init(label: String, value: String, state: CaliberComponentState = .default) {
        self.label = label
        self.value = value
        self.state = state
    }

    public var body: some View {
        let pal = CaliberPalette(colorScheme: colorScheme)
        CaliberCardSurface(tier: 1, containerPrimaryCtaCount: 0, state: state) {
            VStack(alignment: .leading, spacing: 4) {
                Text(label)
                    .font(.system(size: 12, weight: .regular))
                    .foregroundStyle(pal.muted)
                    .frame(maxWidth: .infinity, alignment: .leading)
                HStack(spacing: 4) {
                    Spacer()
                    if state == .loading { ProgressView().controlSize(.small) }
                    Text(value)
                        .font(.caliberTabularZero(size: 16, bold: true))
                        .monospacedDigit()
                        .foregroundStyle(state == .error ? pal.errorText : pal.ink)
                }
                .frame(maxWidth: .infinity, alignment: .trailing)
            }
        }
    }
}

@available(iOS 15, macOS 12, *)
public struct CaliberEmptyErrorState: View {
    public let title: String
    public let message: String
    public let ctaTitle: String?
    public let containerPrimaryCtaCount: Int
    public let state: CaliberComponentState
    public let onAction: () -> Void
    @Environment(\.colorScheme) private var colorScheme

    public init(
        title: String,
        message: String,
        ctaTitle: String? = nil,
        containerPrimaryCtaCount: Int,
        state: CaliberComponentState = .empty,
        onAction: @escaping () -> Void = {}
    ) {
        CaliberTerminalMotion.HicksProgressiveDisclosure.requireSinglePrimaryCta(
            containerPrimaryCtaCount
        )
        let hasPrimaryCta = !(ctaTitle ?? "").isEmpty
        precondition(
            !hasPrimaryCta
                || containerPrimaryCtaCount
                    == CaliberTerminalMotion.HicksProgressiveDisclosure.primaryCtaMax,
            "Hick's Law violation: primary CTA requires containerPrimaryCtaCount=\(CaliberTerminalMotion.HicksProgressiveDisclosure.primaryCtaMax), got \(containerPrimaryCtaCount)"
        )
        self.title = title
        self.message = message
        self.ctaTitle = ctaTitle
        self.containerPrimaryCtaCount = containerPrimaryCtaCount
        self.state = state
        self.onAction = onAction
    }

    public var body: some View {
        let pal = CaliberPalette(colorScheme: colorScheme)
        CaliberCardSurface(tier: 1, containerPrimaryCtaCount: containerPrimaryCtaCount, state: state) {
            VStack(spacing: 10) {
                if state == .loading { ProgressView().controlSize(.small) }
                Text(title)
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(state == .error ? pal.errorText : pal.ink)
                Text(message)
                    .font(.system(size: 13, weight: .regular))
                    .foregroundStyle(pal.muted)
                    .multilineTextAlignment(.center)
                if let ctaTitle, !ctaTitle.isEmpty {
                    CaliberActionButton(
                        title: ctaTitle,
                        isPrimary: true,
                        containerPrimaryCtaCount: containerPrimaryCtaCount,
                        state: state,
                        applyDisabledOpacity: false,
                        action: onAction
                    )
                }
            }
            .frame(maxWidth: .infinity)
        }
    }
}
#endif

/// Unified single-sheet Caliber v2.1 session action identifiers (#325).
public enum CaliberSessionActionKind: String, CaseIterable, Sendable, Equatable {
    case rename = "rename"
    case detach = "detach"
    case terminate = "terminate"
    case removeExited = "remove_exited"
    case cancel = "cancel"
}

/// Outcome of tapping the destructive Terminate row inside the unified single sheet.
public enum CaliberTerminateTapOutcome: String, Sendable, Equatable {
    case armed = "armed"
    case confirmed = "confirmed"
    case ignoredNotRunning = "ignored_not_running"
}

/// Row specification for the unified single-sheet Session Actions Menu.
public struct CaliberSessionActionItem: Sendable, Equatable {
    public let kind: CaliberSessionActionKind
    public let title: String
    public let subtitle: String
    public let isDestructive: Bool
    public let minHitTargetPt: Double

    public init(
        kind: CaliberSessionActionKind,
        title: String,
        subtitle: String,
        isDestructive: Bool,
        minHitTargetPt: Double = CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt
    ) {
        self.kind = kind
        self.title = title
        self.subtitle = subtitle
        self.isDestructive = isDestructive
        self.minHitTargetPt = max(CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt, minHitTargetPt)
    }
}

/// Cross-platform contract parity model for the Caliber v2.1 unified single-sheet
/// Session Actions Menu (Rename, Detach, 2-tap armed Terminate with 4s reset, Cancel).
public struct CaliberSessionActionsSheetModel: Sendable {
    public static let terminateArmTimeoutSeconds: Double = 4.0
    public static let minHitTargetPt: Double = CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt
    public static let darkSurfaceHex = CaliberTerminalTokens.darkL1SurfaceHex
    public static let darkScrimHex = CaliberTerminalTokens.darkL0CanvasHex
    public static let darkBorderHex = CaliberTerminalTokens.darkBorderHex
    public static let darkDividerHex = "#334155"
    public static let lightSurfaceHex = CaliberTerminalTokens.lightL0CanvasHex
    public static let lightBorderHex = CaliberTerminalTokens.lightBorderHex
    public static let destructiveArmFillHex = "#C4162A"
    public static let destructiveArmTextHex = "#FFFFFF"
    public static let destructiveArmDarkBorderHex = "#F87171"
    public static let destructiveDarkAccentBarHex = "#E11D48"

    public let sessionId: String
    public let headerTitle: String
    public let metadataLine: String
    public let isRunning: Bool
    public let isLocalSession: Bool
    public let actions: [CaliberSessionActionItem]
    public let destructiveDividerIndex: Int
    public let dismissesImeOnOpen: Bool = true
    public let launchesNestedDialog: Bool = false

    private var terminateArmed: Bool = false
    private var terminateArmedAtSeconds: Double = 0.0

    public init(
        sessionId: String,
        title: String,
        backend: String,
        cwd: String,
        isRunning: Bool
    ) {
        self.sessionId = sessionId
        let cleanTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        self.headerTitle = cleanTitle.isEmpty ? sessionId : cleanTitle
        self.isRunning = isRunning
        let isLocal = sessionId.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("local:")
        self.isLocalSession = isLocal
        let cleanBackend = backend.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanCwd = cwd.trimmingCharacters(in: .whitespacesAndNewlines)
        if isRunning {
            var parts = ["Running"]
            if !cleanBackend.isEmpty { parts.append(cleanBackend) }
            if !cleanCwd.isEmpty { parts.append(cleanCwd) }
            self.metadataLine = parts.joined(separator: " \u{00B7} ")
        } else {
            self.metadataLine = cleanCwd.isEmpty ? "Exited" : "Exited \u{00B7} \(cleanCwd)"
        }

        var items: [CaliberSessionActionItem] = [
            CaliberSessionActionItem(
                kind: .rename,
                title: "Rename",
                subtitle: isLocal
                    ? "Change session title on this device"
                    : "Change session title across devices",
                isDestructive: false
            )
        ]
        if isRunning {
            if !isLocal {
                items.append(
                    CaliberSessionActionItem(
                        kind: .detach,
                        title: "Detach",
                        subtitle: "Hide from phone; keep running on workstation",
                        isDestructive: false
                    )
                )
            }
            self.destructiveDividerIndex = items.count
            items.append(
                CaliberSessionActionItem(
                    kind: .terminate,
                    title: "Terminate",
                    subtitle: isLocal
                        ? "Stop local shell on this device"
                        : "Stop process on workstation",
                    isDestructive: true
                )
            )
        } else {
            self.destructiveDividerIndex = items.count
            items.append(
                CaliberSessionActionItem(
                    kind: .removeExited,
                    title: "Remove exited session",
                    subtitle: "Clear finished session from drawer",
                    isDestructive: true
                )
            )
        }
        items.append(
            CaliberSessionActionItem(
                kind: .cancel,
                title: "Cancel",
                subtitle: "",
                isDestructive: false
            )
        )
        self.actions = items
    }

    public static func terminateTitle(armed: Bool) -> String {
        armed ? "Tap again to terminate" : "Terminate"
    }

    public mutating func isTerminateArmed(at nowSeconds: Double) -> Bool {
        guard terminateArmed else { return false }
        let elapsed = nowSeconds - terminateArmedAtSeconds
        if !elapsed.isFinite || elapsed < 0.0 || elapsed >= Self.terminateArmTimeoutSeconds {
            terminateArmed = false
            terminateArmedAtSeconds = 0.0
            return false
        }
        return true
    }

    public mutating func resetArm() {
        terminateArmed = false
        terminateArmedAtSeconds = 0.0
    }

    public mutating func handleTerminateTap(at nowSeconds: Double) -> CaliberTerminateTapOutcome {
        guard isRunning else {
            return .ignoredNotRunning
        }
        if isTerminateArmed(at: nowSeconds) {
            resetArm()
            return .confirmed
        }
        terminateArmed = true
        terminateArmedAtSeconds = nowSeconds
        return .armed
    }
}

// MARK: - Caliber v2.1 Interactive Async Action, Pull-to-Refresh & Staleness Cues (#352)

/// Lifecycle phase of a 4-phase Caliber interactive async action.
public enum CaliberAsyncActionPhase: String, CaseIterable, Sendable, Equatable {
    case idle = "idle"
    case loading = "loading"
    case success = "success"
    case error = "error"
}

/// Haptic feedback intent emitted during the 4-phase async action lifecycle.
public enum CaliberAsyncActionHapticKind: String, CaseIterable, Sendable, Equatable {
    case pressLight = "press_light"
    case confirm = "confirm"
    case reject = "reject"
}

/// Visual prominence variant for async triggers; secondary refresh/sync uses quiet K03 chrome.
public enum CaliberAsyncActionVariant: String, CaseIterable, Sendable, Equatable {
    case primary = "primary"
    case quietSecondaryK03 = "quiet_secondary_k03"
}

/// Caliber Chaos pull-to-refresh styling tokens (#162033 dark / #FFFFFF light).
public enum CaliberPullToRefreshStyle {
    public static let darkContainerHex = CaliberTerminalTokens.darkL1SurfaceHex
    public static let lightContainerHex = CaliberTerminalTokens.lightL0CanvasHex
    public static let darkBorderHex = CaliberTerminalTokens.darkInteractiveBorderHex
    public static let lightBorderHex = CaliberTerminalTokens.lightInteractiveBorderHex
    public static let triggerDistancePt: Double = 64.0
    public static let reducedMotionMs = 0

    public static func containerHex(isLight: Bool) -> String {
        isLight ? lightContainerHex : darkContainerHex
    }

    public static func borderHex(isLight: Bool) -> String {
        isLight ? lightBorderHex : darkBorderHex
    }
}

/// Tabular-nums relative `last_seen` staleness formatter ("Offline · 12m ago").
public enum CaliberRelativeStalenessFormatter {
    public static func formatAge(lastSeenEpochMs: Int64, nowEpochMs: Int64) -> String {
        guard lastSeenEpochMs > 0, nowEpochMs > 0 else {
            return ""
        }
        let deltaMs = nowEpochMs - lastSeenEpochMs
        if deltaMs <= 0 || deltaMs < 15_000 {
            return "just now"
        }
        let seconds = deltaMs / 1000
        if seconds < 60 {
            return "\(seconds)s ago"
        }
        let minutes = seconds / 60
        if minutes < 60 {
            return "\(minutes)m ago"
        }
        let hours = minutes / 60
        if hours < 24 {
            return "\(hours)h ago"
        }
        let days = hours / 24
        return "\(days)d ago"
    }

    public static func formatStatus(
        statusBadge: String,
        lastSeenEpochMs: Int64,
        nowEpochMs: Int64
    ) -> String {
        let trimmedBadge = statusBadge.trimmingCharacters(in: .whitespacesAndNewlines)
        let age = formatAge(lastSeenEpochMs: lastSeenEpochMs, nowEpochMs: nowEpochMs)
        if age.isEmpty {
            return trimmedBadge
        }
        if trimmedBadge.isEmpty {
            return age
        }
        return "\(trimmedBadge) \u{00B7} \(age)"
    }

    public static func formatUpdatedTimestamp(epochMs: Int64, timeZone: TimeZone = .current) -> String {
        guard epochMs > 0 else {
            return CaliberAsyncActionStateMachine.updatedLabel
        }
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = timeZone
        let date = Date(timeIntervalSince1970: Double(epochMs) / 1000.0)
        let comps = cal.dateComponents([.hour, .minute, .second], from: date)
        let h = comps.hour ?? 0
        let m = comps.minute ?? 0
        let s = comps.second ?? 0
        return String(format: "Updated %02d:%02d:%02d", h, m, s)
    }
}

/// Pure-Swift 4-phase CaliberAsyncAction state machine with in-flight deduplication,
/// fixed min-width CLS=0 lock, 220ms ConfirmPulse / 1.2s hold, secret-redacted error banners,
/// 0ms reduced-motion collapse, and lifecycle-safe generation token reset.
public struct CaliberAsyncActionStateMachine: Sendable, Equatable {
    public static let pressScale: Double = 0.97
    public static let restScale: Double = 1.0
    public static let pressDurationMs = 60
    public static let iconSwapDurationMs = CaliberTerminalMotion.OpticalIconSwap.durationMs
    public static let confirmPulseDurationMs = CaliberTerminalMotion.ConfirmPulse.durationMs
    public static let confirmHoldMs = 1200
    public static let reducedMotionMs = 0
    public static let maxErrorBannerChars = 96
    public static let minHitTargetPt: Double = CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt
    public static let updatedLabel = "\u{2713} Updated"
    public static let retryLabel = "Retry"
    public static let defaultErrorMessage = "Sync failed. Tap Retry."

    public private(set) var phase: CaliberAsyncActionPhase = .idle
    public private(set) var generation: UInt64 = 0
    public private(set) var inFlightToken: UInt64 = 0
    public private(set) var lockedMinWidthPt: Double = CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt
    public private(set) var lastSuccessEpochMs: Int64 = 0
    public private(set) var freshnessText: String = ""
    public private(set) var redactedError: String = ""
    public private(set) var lastHaptic: CaliberAsyncActionHapticKind? = nil
    public var reducedMotion: Bool

    public init(reducedMotion: Bool = false) {
        self.reducedMotion = reducedMotion
    }

    public var isLoading: Bool { phase == .loading }

    public static func resolveDurationMs(_ nominalMs: Int, reducedMotion: Bool) -> Int {
        if reducedMotion || nominalMs <= 0 {
            return reducedMotionMs
        }
        return min(nominalMs, CaliberTerminalMotion.DohertyFlowBudget.maxSettleMs)
    }

    public var effectivePressMs: Int {
        Self.resolveDurationMs(Self.pressDurationMs, reducedMotion: reducedMotion)
    }

    public var effectiveIconSwapMs: Int {
        Self.resolveDurationMs(Self.iconSwapDurationMs, reducedMotion: reducedMotion)
    }

    public var effectiveConfirmPulseMs: Int {
        Self.resolveDurationMs(Self.confirmPulseDurationMs, reducedMotion: reducedMotion)
    }

    public mutating func lockMinWidth(_ measuredWidthPt: Double) -> Double {
        if measuredWidthPt.isFinite && measuredWidthPt > lockedMinWidthPt {
            lockedMinWidthPt = measuredWidthPt
        }
        return lockedMinWidthPt
    }

    public mutating func notifyPressDown() -> CaliberAsyncActionHapticKind? {
        guard phase != .loading else { return nil }
        lastHaptic = .pressLight
        return .pressLight
    }

    /// Starts an async action if idle/error/success, returning a non-zero generation token,
    /// or `0` when an operation is already in flight (strict deduplication).
    public mutating func tryStart(preLoadingWidthPt: Double = 48.0) -> UInt64 {
        guard phase != .loading else {
            return 0
        }
        _ = lockMinWidth(preLoadingWidthPt)
        generation &+= 1
        if generation == 0 {
            generation = 1
        }
        inFlightToken = generation
        phase = .loading
        redactedError = ""
        return inFlightToken
    }

    /// Completes an in-flight action with `ConfirmPulse` + `CONFIRM` haptic + freshness text.
    @discardableResult
    public mutating func completeSuccess(
        token: UInt64,
        nowEpochMs: Int64,
        timeZone: TimeZone = .current
    ) -> Bool {
        guard phase == .loading, token != 0, token == inFlightToken else {
            return false
        }
        inFlightToken = 0
        phase = .success
        lastSuccessEpochMs = max(0, nowEpochMs)
        freshnessText = CaliberRelativeStalenessFormatter.formatUpdatedTimestamp(
            epochMs: lastSuccessEpochMs,
            timeZone: timeZone
        )
        redactedError = ""
        lastHaptic = .confirm
        return true
    }

    /// Completes an in-flight action with `REJECT` haptic + secret-redacted error banner text.
    @discardableResult
    public mutating func completeError(token: UInt64, rawError: String) -> Bool {
        guard phase == .loading, token != 0, token == inFlightToken else {
            return false
        }
        inFlightToken = 0
        phase = .error
        redactedError = Self.redactErrorMessage(rawError)
        lastHaptic = .reject
        return true
    }

    /// Auto-resets from `.success` back to `.idle` after the 1.2s confirm hold expires.
    @discardableResult
    public mutating func resetAfterConfirmHold(expectedGeneration: UInt64) -> Bool {
        guard phase == .success, generation == expectedGeneration else {
            return false
        }
        phase = .idle
        return true
    }

    /// Lifecycle-safe reset (cancel/disappear) invalidating any in-flight completion token.
    public mutating func resetLifecycleSafe() {
        generation &+= 1
        inFlightToken = 0
        phase = .idle
        redactedError = ""
    }

    /// Strips credentials, tokens, bearer secrets, control chars, and U+2014 em-dashes.
    public static func redactErrorMessage(_ raw: String) -> String {
        let bounded = raw.count > 512 ? String(raw.prefix(512)) : raw
        var cleaned = bounded.replacingOccurrences(of: "\u{2014}", with: "-")
        cleaned = cleaned.replacingOccurrences(
            of: "[\\x00-\\x1F\\x7F]+",
            with: " ",
            options: .regularExpression
        )
        cleaned = cleaned.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else {
            return defaultErrorMessage
        }
        cleaned = cleaned.replacingOccurrences(
            of: "(?i)\\b([a-z][a-z0-9+.-]{1,12}://)([^\\s/@]+)@",
            with: "$1[REDACTED]@",
            options: .regularExpression
        )
        cleaned = cleaned.replacingOccurrences(
            of: "(?i)\\b(?:authorization\\s*[:=]\\s*(?:(?:bearer|basic|digest|token)\\s+)?\\S+|(?:bearer|basic)\\s+[A-Za-z0-9._~+/=-]{6,})",
            with: "[REDACTED]",
            options: .regularExpression
        )
        cleaned = cleaned.replacingOccurrences(
            of: "(?i)[a-z0-9_.-]*(?:token|secret|password|passphrase|api[_-]?key)\\s*[:=]\\s*\\S+",
            with: "[REDACTED]",
            options: .regularExpression
        )
        cleaned = cleaned.replacingOccurrences(
            of: "\\b(?:ghp_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|sk-[A-Za-z0-9_-]{12,}|AIza[A-Za-z0-9_-]{12,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,})\\b",
            with: "[REDACTED]",
            options: .regularExpression
        )
        cleaned = cleaned.replacingOccurrences(
            of: "(?:\\[[0-9A-Fa-f:]{2,}\\]|\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b|\\b(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}\\b|(?:[0-9A-Fa-f]{1,4}:)?::[0-9A-Fa-f:]*)(?::\\d{1,5})?",
            with: "[REDACTED_HOST]",
            options: .regularExpression
        )
        cleaned = cleaned.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else {
            return defaultErrorMessage
        }
        if cleaned.count > maxErrorBannerChars {
            let endIdx = cleaned.index(cleaned.startIndex, offsetBy: maxErrorBannerChars - 3)
            return String(cleaned[..<endIdx]).trimmingCharacters(in: .whitespaces) + "..."
        }
        return cleaned
    }
}

#if canImport(SwiftUI)
private final class CaliberCancellableTaskHolder: @unchecked Sendable {
    private let lock = NSLock()
    private var task: Task<Void, Never>?

    func replace(with newTask: Task<Void, Never>?) {
        lock.lock()
        let old = task
        task = newTask
        lock.unlock()
        old?.cancel()
    }

    func cancel() {
        replace(with: nil)
    }
}

@available(iOS 15, macOS 12, *)
@MainActor
public final class CaliberAsyncActionController: ObservableObject {
    @Published public private(set) var machine: CaliberAsyncActionStateMachine
    private let confirmResetTaskHolder = CaliberCancellableTaskHolder()

    public init(reducedMotion: Bool = false) {
        self.machine = CaliberAsyncActionStateMachine(reducedMotion: reducedMotion)
    }

    deinit {
        confirmResetTaskHolder.cancel()
    }

    public func updateReducedMotion(_ reducedMotion: Bool) {
        if machine.reducedMotion != reducedMotion {
            machine.reducedMotion = reducedMotion
        }
    }

    public func triggerPressLightHaptic() {
        if let kind = machine.notifyPressDown() {
            Self.emitPlatformHaptic(kind)
        }
    }

    public func run(
        preLoadingWidthPt: Double = CaliberAsyncActionStateMachine.minHitTargetPt,
        operation: @escaping @MainActor () async throws -> Void
    ) async {
        let token = machine.tryStart(preLoadingWidthPt: preLoadingWidthPt)
        guard token != 0 else {
            return
        }
        confirmResetTaskHolder.cancel()
        do {
            try await operation()
            let nowMs = Int64(Date().timeIntervalSince1970 * 1000.0)
            if machine.completeSuccess(token: token, nowEpochMs: nowMs) {
                Self.emitPlatformHaptic(.confirm)
                let expectedGen = machine.generation
                let resetTask = Task { @MainActor [weak self] in
                    try? await Task.sleep(
                        nanoseconds: UInt64(CaliberAsyncActionStateMachine.confirmHoldMs) * 1_000_000
                    )
                    guard !Task.isCancelled else { return }
                    _ = self?.machine.resetAfterConfirmHold(expectedGeneration: expectedGen)
                }
                confirmResetTaskHolder.replace(with: resetTask)
            }
        } catch {
            if machine.completeError(token: token, rawError: error.localizedDescription) {
                Self.emitPlatformHaptic(.reject)
            }
        }
    }

    public func cancelAndReset() {
        confirmResetTaskHolder.cancel()
        machine.resetLifecycleSafe()
    }

    private static func emitPlatformHaptic(_ kind: CaliberAsyncActionHapticKind) {
        #if os(iOS)
        switch kind {
        case .pressLight:
            let gen = UIImpactFeedbackGenerator(style: .light)
            gen.impactOccurred()
        case .confirm:
            let gen = UINotificationFeedbackGenerator()
            gen.notificationOccurred(.success)
        case .reject:
            let gen = UINotificationFeedbackGenerator()
            gen.notificationOccurred(.error)
        }
        #endif
    }
}

@available(iOS 15, macOS 12, *)
private struct CaliberMeasuredWidthKey: PreferenceKey {
    static var defaultValue: CGFloat = 0
    static func reduce(value: inout CGFloat, nextValue: () -> CGFloat) {
        value = max(value, nextValue())
    }
}

@available(iOS 15, macOS 12, *)
private struct CaliberAsyncPressButtonStyle: ButtonStyle {
    let reducedMotion: Bool
    let pulsePeakActive: Bool
    let pressDurationSec: Double
    let confirmHalfDurationSec: Double
    let onPressChanged: (Bool) -> Void

    func makeBody(configuration: Configuration) -> some View {
        let targetScale: Double = {
            if reducedMotion {
                return CaliberAsyncActionStateMachine.restScale
            }
            if configuration.isPressed {
                return CaliberAsyncActionStateMachine.pressScale
            }
            if pulsePeakActive {
                return CaliberTerminalMotion.ConfirmPulse.scalePeak
            }
            return CaliberAsyncActionStateMachine.restScale
        }()
        return configuration.label
            .scaleEffect(targetScale)
            .animation(
                reducedMotion
                    ? nil
                    : .easeOut(duration: configuration.isPressed ? pressDurationSec : confirmHalfDurationSec),
                value: configuration.isPressed
            )
            .animation(
                reducedMotion ? nil : .easeOut(duration: confirmHalfDurationSec),
                value: pulsePeakActive
            )
            .onChange(of: configuration.isPressed) { pressed in
                onPressChanged(pressed)
            }
    }
}

/// Reusable 4-phase Caliber interactive async action button with fixed min-width CLS=0,
/// quiet K03 48pt secondary variant, OpticalIconSwap 180ms spinner, ConfirmPulse 220ms,
/// and 0ms reduced-motion support (#352).
@available(iOS 15, macOS 12, *)
public struct CaliberAsyncActionButton: View {
    public let idleTitle: String
    public let loadingTitle: String
    public let variant: CaliberAsyncActionVariant
    public let cancelOnDisappear: Bool
    @ObservedObject public var controller: CaliberAsyncActionController
    public let operation: @MainActor () async throws -> Void

    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var isPressed: Bool = false
    @State private var pulsePeakActive: Bool = false
    @State private var ownLockedMinWidthPt: CGFloat = CGFloat(CaliberAsyncActionStateMachine.minHitTargetPt)

    public init(
        idleTitle: String,
        loadingTitle: String = "Syncing...",
        variant: CaliberAsyncActionVariant = .quietSecondaryK03,
        cancelOnDisappear: Bool = false,
        controller: CaliberAsyncActionController,
        operation: @escaping @MainActor () async throws -> Void
    ) {
        self.idleTitle = idleTitle
        self.loadingTitle = loadingTitle
        self.variant = variant
        self.cancelOnDisappear = cancelOnDisappear
        self.controller = controller
        self.operation = operation
    }

    public var body: some View {
        let pal = CaliberPalette(colorScheme: colorScheme)
        let phase = controller.machine.phase
        let isQuiet = (variant == .quietSecondaryK03)
        let fgColor: Color = {
            switch phase {
            case .success:
                return pal.statusConnected
            case .error:
                return pal.errorText
            case .loading:
                return isQuiet ? pal.muted : Color.white
            case .idle:
                return isQuiet ? pal.muted : Color.white
            }
        }()
        let bgColor: Color = {
            if isQuiet {
                return (phase == .loading || phase == .success || isPressed)
                    ? pal.l1Surface
                    : Color.clear
            }
            return pal.cta
        }()

        Button {
            controller.updateReducedMotion(reduceMotion)
            let preWidth = Double(ownLockedMinWidthPt)
            Task { @MainActor in
                await controller.run(
                    preLoadingWidthPt: preWidth,
                    operation: operation
                )
            }
        } label: {
            HStack(spacing: 6) {
                if phase == .loading {
                    ProgressView()
                        .controlSize(.small)
                        .transition(reduceMotion ? .identity : .opacity.combined(with: .scale(scale: CaliberTerminalMotion.OpticalIconSwap.scaleFrom)))
                    if !loadingTitle.isEmpty {
                        Text(loadingTitle)
                            .font(.system(size: CaliberTerminalTokens.chromeTextMetaPt, weight: .semibold))
                            .monospacedDigit()
                    }
                } else if phase == .success {
                    Text(CaliberAsyncActionStateMachine.updatedLabel)
                        .font(.system(size: CaliberTerminalTokens.chromeTextMetaPt, weight: .semibold))
                        .monospacedDigit()
                } else if phase == .error {
                    Text(CaliberAsyncActionStateMachine.retryLabel)
                        .font(.system(size: CaliberTerminalTokens.chromeTextMetaPt, weight: .semibold))
                } else {
                    Text(idleTitle)
                        .font(.system(size: isQuiet ? CaliberTerminalTokens.chromeTextMetaPt : CaliberTerminalTokens.chromeTextPrimaryPt, weight: .semibold))
                        .monospacedDigit()
                }
            }
            .foregroundStyle(fgColor)
            .padding(.horizontal, isQuiet ? 10 : 16)
            .frame(
                minWidth: ownLockedMinWidthPt,
                minHeight: CaliberAsyncActionStateMachine.minHitTargetPt
            )
            .background(
                GeometryReader { geo in
                    Color.clear.preference(key: CaliberMeasuredWidthKey.self, value: geo.size.width)
                }
            )
            .background(bgColor, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            .contentShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
        }
        .onPreferenceChange(CaliberMeasuredWidthKey.self) { measured in
            let currentPhase = controller.machine.phase
            if (currentPhase == .idle || currentPhase == .loading), measured > ownLockedMinWidthPt {
                ownLockedMinWidthPt = measured
            }
        }
        .buttonStyle(
            CaliberAsyncPressButtonStyle(
                reducedMotion: reduceMotion,
                pulsePeakActive: pulsePeakActive,
                pressDurationSec: Double(controller.machine.effectivePressMs) / 1000.0,
                confirmHalfDurationSec: Double(controller.machine.effectiveConfirmPulseMs) / 2000.0,
                onPressChanged: { pressed in
                    isPressed = pressed
                    if pressed {
                        controller.updateReducedMotion(reduceMotion)
                        controller.triggerPressLightHaptic()
                    }
                }
            )
        )
        .disabled(phase == .loading)
        .onChange(of: phase) { nextPhase in
            guard nextPhase == .success, !reduceMotion else {
                pulsePeakActive = false
                return
            }
            pulsePeakActive = true
            let halfNs = UInt64(max(1, controller.machine.effectiveConfirmPulseMs / 2)) * 1_000_000
            Task { @MainActor in
                try? await Task.sleep(nanoseconds: halfNs)
                pulsePeakActive = false
            }
        }
        .onDisappear {
            pulsePeakActive = false
            if cancelOnDisappear {
                controller.cancelAndReset()
            }
        }
    }
}

/// Inline secret-redacted sync error banner with 1-tap 48pt Retry action (T19).
@available(iOS 15, macOS 12, *)
public struct CaliberAsyncErrorRetryBanner: View {
    public let message: String
    public let onRetry: () -> Void
    @Environment(\.colorScheme) private var colorScheme

    public init(message: String, onRetry: @escaping () -> Void) {
        self.message = message
        self.onRetry = onRetry
    }

    public var body: some View {
        let pal = CaliberPalette(colorScheme: colorScheme)
        HStack(spacing: 8) {
            Text(CaliberAsyncActionStateMachine.redactErrorMessage(message))
                .font(.system(size: CaliberTerminalTokens.chromeTextMetaPt, weight: .regular))
                .foregroundStyle(pal.errorText)
                .lineLimit(2)
            Spacer(minLength: 4)
            Button(action: onRetry) {
                Text(CaliberAsyncActionStateMachine.retryLabel)
                    .font(.system(size: CaliberTerminalTokens.chromeTextMetaPt, weight: .semibold))
                    .foregroundStyle(pal.ink)
                    .padding(.horizontal, 12)
                    .frame(
                        minWidth: CaliberAsyncActionStateMachine.minHitTargetPt,
                        minHeight: CaliberAsyncActionStateMachine.minHitTargetPt
                    )
                    .background(pal.l2Elevated, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .stroke(pal.interactiveBorder, lineWidth: 1)
                    )
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Retry sync")
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 4)
        .background(pal.l1Surface, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .stroke(pal.errorText, lineWidth: 1)
        )
    }
}
#endif

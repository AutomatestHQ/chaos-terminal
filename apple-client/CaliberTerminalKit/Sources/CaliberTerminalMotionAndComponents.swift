import Foundation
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
    public static let lightInkHex = "#181D27"
    public static let lightMutedHex = "#475569"
    public static let lightCtaHex = "#C4162A"

    // Dark L0 -> L1 -> L2
    public static let darkL0CanvasHex = "#0F172A"
    public static let darkL1SurfaceHex = "#162033"
    public static let darkL2ElevatedHex = "#1E293B"
    public static let darkBorderHex = "#64748B"
    public static let darkInkHex = "#FFFFFF"
    public static let darkMutedHex = "#94A3B8"
    public static let darkCtaHex = "#E11D48"

    // Semantic status dots
    public static let statusConnectedHex = "#10B981"
    public static let statusReconnectingHex = "#F59E0B"
    public static let statusInactiveHex = "#526378"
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

    /// [14] RubberBandBoundary: d' = (0.55 * |d| * R) / (|d| + 0.55 * R).
    public enum RubberBandBoundary {
        public static let resistanceC: Double = 0.55

        public static func compute(distance: Double, dimension: Double) -> Double {
            guard distance.isFinite, dimension.isFinite, dimension > 0 else {
                return 0
            }
            let absD = abs(distance)
            guard absD > 0 else { return 0 }
            let mag = (resistanceC * absD * dimension) / (absD + resistanceC * dimension)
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
            reducedMotion: Bool = CaliberTerminalMotion.isSystemReduceMotionEnabled
        ) -> Int {
            if reducedMotion || path.isHighFrequency || nominalMs <= 0 {
                return highFrequencyDurationMs
            }
            return min(nominalMs, DohertyFlowBudget.maxSettleMs)
        }
    }

    /// [18] FittsHitTargetGuard: 44pt iOS / 48pt key dock / 40px Web / 36px Desktop.
    public enum FittsHitTargetGuard {
        public static let iosMinPt: Double = 44.0
        public static let androidMinDp: Double = 48.0
        public static let keyDockMinPt: Double = 48.0
        public static let webMinPx: Double = 40.0
        public static let desktopMinPx: Double = 36.0
    }

    /// [19] HicksProgressiveDisclosure: max 1 primary CTA per card/screen.
    public enum HicksProgressiveDisclosure {
        public static let primaryCtaMax = 1

        public static func isValidPrimaryCtaCount(_ count: Int) -> Bool {
            count >= 0 && count <= primaryCtaMax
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
private extension Color {
    init(caliberHex: UInt32, opacity: Double = 1.0) {
        let r = Double((caliberHex >> 16) & 0xFF) / 255.0
        let g = Double((caliberHex >> 8) & 0xFF) / 255.0
        let b = Double(caliberHex & 0xFF) / 255.0
        self.init(.sRGB, red: r, green: g, blue: b, opacity: opacity)
    }
}

public struct CaliberPalette: Sendable {
    public let isLight: Bool
    public var l0Canvas: Color { Color(caliberHex: isLight ? 0xFFFFFF : 0x0F172A) }
    public var l1Surface: Color { Color(caliberHex: isLight ? 0xF8FAFC : 0x162033) }
    public var l2Elevated: Color { Color(caliberHex: isLight ? 0xF1F5F9 : 0x1E293B) }
    public var border: Color { Color(caliberHex: isLight ? 0xCBD5E1 : 0x64748B) }
    public var ink: Color { Color(caliberHex: isLight ? 0x181D27 : 0xFFFFFF) }
    public var muted: Color { Color(caliberHex: isLight ? 0x475569 : 0x94A3B8) }
    public var cta: Color { Color(caliberHex: isLight ? 0xC4162A : 0xE11D48) }
    public var focusRing: Color { Color(caliberHex: isLight ? 0x00335C : 0xCBD5E1) }

    public init(colorScheme: ColorScheme) {
        self.isLight = (colorScheme == .light)
    }
}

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
        Text(label)
            .font(.system(size: 13, weight: .semibold))
            .monospacedDigit()
            .foregroundStyle(pal.ink)
            .frame(minWidth: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt,
                   minHeight: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt)
            .background(pal.l1Surface, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(state == .focusVisible ? pal.focusRing : pal.border, lineWidth: state == .focusVisible ? 2 : 1)
            )
            .opacity(state == .disabled ? 0.55 : 1.0)
    }
}

public struct CaliberActionButton: View {
    public let title: String
    public let isPrimary: Bool
    public let state: CaliberComponentState
    public let action: () -> Void
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    public init(
        title: String,
        isPrimary: Bool = true,
        state: CaliberComponentState = .default,
        action: @escaping () -> Void
    ) {
        self.title = title
        self.isPrimary = isPrimary
        self.state = state
        self.action = action
    }

    public var body: some View {
        let pal = CaliberPalette(colorScheme: colorScheme)
        Button(action: action) {
            HStack(spacing: 8) {
                if state == .loading { ProgressView().controlSize(.small) }
                Text(title)
                    .font(.system(size: 14, weight: .semibold))
            }
            .foregroundStyle(isPrimary ? Color.white : pal.ink)
            .padding(.horizontal, 16)
            .frame(minHeight: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt)
            .background(
                isPrimary ? pal.cta : pal.l1Surface,
                in: RoundedRectangle(cornerRadius: 12, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(isPrimary ? Color.clear : (state == .focusVisible ? pal.focusRing : pal.border),
                            lineWidth: isPrimary ? 0 : (state == .focusVisible ? 2 : 1))
            )
        }
        .buttonStyle(.plain)
        .disabled(state == .disabled || state == .loading)
        .opacity(state == .disabled ? 0.55 : (state == .active ? 0.88 : 1.0))
        .animation(reduceMotion ? nil : .easeOut(duration: CaliberTerminalMotion.ConfirmPulse.durationSeconds(reducedMotion: reduceMotion)),
                   value: state)
    }
}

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
            Text(CaliberTerminalTokens.calmPillPrefix).foregroundStyle(dotColor)
            Text(label).foregroundStyle(pal.ink)
        }
        .font(.system(size: 12, weight: .regular))
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background(pal.l1Surface, in: Capsule())
        .overlay(Capsule().stroke(state == .focusVisible ? pal.focusRing : pal.border, lineWidth: state == .focusVisible ? 2 : 1))
        .opacity(state == .disabled ? 0.55 : 1.0)
    }
}

public struct CaliberCardSurface<Content: View>: View {
    public let tier: Int
    public let innerRadius: Double
    public let padding: Double
    public let state: CaliberComponentState
    public let content: Content
    @Environment(\.colorScheme) private var colorScheme

    public init(
        tier: Int = 1,
        innerRadius: Double = 8,
        padding: Double = 12,
        state: CaliberComponentState = .default,
        @ViewBuilder content: () -> Content
    ) {
        self.tier = tier
        self.innerRadius = innerRadius
        self.padding = padding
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
                    .stroke(state == .error ? pal.cta : (state == .focusVisible ? pal.focusRing : pal.border),
                            lineWidth: state == .focusVisible ? 2 : 1)
            )
            .opacity(state == .disabled ? 0.55 : 1.0)
    }
}

public struct CaliberSharedModalSheet<Content: View>: View {
    public let title: String
    public let state: CaliberComponentState
    public let onDismiss: () -> Void
    public let content: Content
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    public init(
        title: String,
        state: CaliberComponentState = .default,
        onDismiss: @escaping () -> Void,
        @ViewBuilder content: () -> Content
    ) {
        self.title = title
        self.state = state
        self.onDismiss = onDismiss
        self.content = content()
    }

    public var body: some View {
        let pal = CaliberPalette(colorScheme: colorScheme)
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text(title)
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(pal.ink)
                Spacer()
                Button(action: onDismiss) {
                    Text("\u{2715}")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(pal.muted)
                        .frame(minWidth: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt,
                               minHeight: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt)
                }
                .accessibilityLabel("Close \(title)")
            }
            content
        }
        .padding(16)
        .background(pal.l1Surface, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 16, style: .continuous).stroke(pal.border, lineWidth: 1))
        .animation(reduceMotion ? nil : .easeOut(duration: CaliberTerminalMotion.SharedElementMorph.durationSeconds(reducedMotion: reduceMotion)),
                   value: state)
    }
}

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
        HStack(spacing: 4) {
            ForEach(Array(options.enumerated()), id: \.offset) { idx, label in
                Button {
                    selectedIndex = idx
                } label: {
                    Text(label)
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(selectedIndex == idx ? pal.ink : pal.muted)
                        .frame(maxWidth: .infinity, minHeight: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt)
                        .background(selectedIndex == idx ? pal.l2Elevated : Color.clear,
                                    in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                }
                .buttonStyle(.plain)
            }
        }
        .padding(4)
        .background(pal.l1Surface, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(pal.border, lineWidth: 1))
        .disabled(state == .disabled)
        .opacity(state == .disabled ? 0.55 : 1.0)
    }
}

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

public struct CaliberDisclosurePanel<Content: View>: View {
    public let label: String
    @State private var isExpanded: Bool = false
    public let state: CaliberComponentState
    public let content: Content
    @Environment(\.colorScheme) private var colorScheme

    public init(label: String, state: CaliberComponentState = .default, @ViewBuilder content: () -> Content) {
        self.label = label
        self.state = state
        self.content = content()
    }

    public var body: some View {
        let pal = CaliberPalette(colorScheme: colorScheme)
        CaliberCardSurface(tier: 1, state: state) {
            DisclosureGroup(label, isExpanded: $isExpanded) {
                content.padding(.top, 8)
            }
            .foregroundStyle(pal.ink)
            .frame(minHeight: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt)
        }
    }
}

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
            Text(CaliberTerminalTokens.calmPillPrefix).foregroundStyle(dotColor)
            Text(message).foregroundStyle(pal.ink).lineLimit(2)
        }
        .font(.system(size: 13, weight: .regular))
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .background(pal.l1Surface, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(state == .error ? pal.cta : pal.border, lineWidth: 1))
    }
}

public struct CaliberSearchCommandBar: View {
    public let label: String
    @Binding public var query: String
    public let resultCount: Int
    public let state: CaliberComponentState
    @Environment(\.colorScheme) private var colorScheme

    public init(label: String, query: Binding<String>, resultCount: Int, state: CaliberComponentState = .default) {
        self.label = label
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
                Text("\(resultCount)")
                    .font(.system(size: 12, weight: .medium))
                    .monospacedDigit()
                    .foregroundStyle(pal.muted)
            }
            TextField(label, text: $query)
                .font(.system(size: 14, weight: .regular))
                .foregroundStyle(pal.ink)
                .padding(.horizontal, 12)
                .frame(minHeight: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt)
                .background(pal.l1Surface, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(state == .focusVisible ? pal.focusRing : pal.border, lineWidth: state == .focusVisible ? 2 : 1))
                // [17] FrequencyZeroGate: 0ms command palette nav
                .transaction { tx in
                    tx.animation = nil
                }
        }
        .disabled(state == .disabled)
        .opacity(state == .disabled ? 0.55 : 1.0)
    }
}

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
        CaliberCardSurface(tier: 1, state: state) {
            VStack(alignment: .leading, spacing: 4) {
                Text(label)
                    .font(.system(size: 12, weight: .regular))
                    .foregroundStyle(pal.muted)
                    .frame(maxWidth: .infinity, alignment: .leading)
                Text(value)
                    .font(.system(size: 16, weight: .semibold))
                    .monospacedDigit()
                    .foregroundStyle(pal.ink)
                    .frame(maxWidth: .infinity, alignment: .trailing)
            }
        }
    }
}

public struct CaliberEmptyErrorState: View {
    public let title: String
    public let message: String
    public let ctaTitle: String?
    public let state: CaliberComponentState
    public let onAction: () -> Void
    @Environment(\.colorScheme) private var colorScheme

    public init(
        title: String,
        message: String,
        ctaTitle: String? = nil,
        state: CaliberComponentState = .empty,
        onAction: @escaping () -> Void = {}
    ) {
        self.title = title
        self.message = message
        self.ctaTitle = ctaTitle
        self.state = state
        self.onAction = onAction
    }

    public var body: some View {
        let pal = CaliberPalette(colorScheme: colorScheme)
        CaliberCardSurface(tier: 1, state: state) {
            VStack(spacing: 10) {
                Text(title)
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(state == .error ? pal.cta : pal.ink)
                Text(message)
                    .font(.system(size: 13, weight: .regular))
                    .foregroundStyle(pal.muted)
                    .multilineTextAlignment(.center)
                if let ctaTitle, !ctaTitle.isEmpty {
                    CaliberActionButton(title: ctaTitle, isPrimary: true, action: onAction)
                }
            }
            .frame(maxWidth: .infinity)
        }
    }
}
#endif

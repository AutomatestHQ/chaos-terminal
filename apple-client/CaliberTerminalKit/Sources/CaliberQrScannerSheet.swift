import Foundation
#if canImport(SwiftUI)
import SwiftUI
#endif
#if os(iOS) && canImport(AVFoundation) && canImport(UIKit)
import AVFoundation
import UIKit
#endif
#if os(iOS) && canImport(AVFoundation) && canImport(UIKit) && canImport(VisionKit)
import VisionKit
#endif

/// Caliber v2.1 design and timing tokens for the Single-QR camera pairing scanner sheet.
public enum CaliberQrScannerTokens {
    public static let darkScrimHex = CaliberTerminalTokens.darkL0CanvasHex
    public static let reticleAccentHex = CaliberTerminalTokens.lightCtaHex
    public static let manualInputBorderHex = CaliberTerminalTokens.darkInteractiveBorderHex
    public static let closeButtonMinPt: Double = CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt
    public static let opticalCenterTolerancePt: Double = 1.0
    public static let defaultDebounceSeconds: Double = 1.5

    public static func reticleAnimationDurationSeconds(reducedMotion: Bool) -> Double {
        reducedMotion
            ? 0.0
            : CaliberTerminalMotion.OpticalIconSwap.durationSeconds(reducedMotion: false)
    }
}

/// Platform-neutral camera authorization state for the QR pairing scanner.
public enum CaliberCameraAuthorizationStatus: String, Sendable, Equatable {
    case notDetermined
    case authorized
    case denied
    case restricted
    case unavailable
}

/// Reason why the pairing sheet is presenting the manual URI paste fallback.
public enum CaliberCameraFallbackReason: String, Sendable, Equatable {
    case permissionDenied
    case permissionRestricted
    case cameraUnavailable
    case userSelectedManual
}

/// Lifecycle phase of the Single-QR pairing scanner state machine.
public enum CaliberQrScannerPhase: Sendable, Equatable {
    case requestingPermission
    case scanning
    case manualFallback(reason: CaliberCameraFallbackReason)
    case pausedInactive
    case paired(CaliberPairingUri)
}

/// Outcome of processing a raw QR payload string.
public enum CaliberQrScanOutcome: Sendable, Equatable {
    case accepted(CaliberPairingUri)
    case debouncedDuplicate
    case rejectedMalformed(CaliberPairingUriParser.ParseError)
    case ignoredInactive
}

/// Pure-Swift Single-QR pairing scanner state machine with fail-closed validation,
/// duplicate-scan debouncing, manual-paste fallback, and zero background camera usage.
public struct CaliberQrScannerStateMachine: Sendable, Equatable {
    public static let pairingUriFormatErrorMessage =
        "Invalid Single-QR pairing URI. Expected chaosterm://pair/v1?tls=TLSv1.3&serverSpki=<64-hex>&..."

    public private(set) var cameraStatus: CaliberCameraAuthorizationStatus
    public private(set) var phase: CaliberQrScannerPhase
    public private(set) var isCaptureSessionActive: Bool
    public private(set) var lastErrorMessage: String?
    public let debounceWindowSeconds: Double

    private var lastScannedPayload: String?
    private var lastScanTimestampSeconds: Double?

    public init(
        initialCameraStatus: CaliberCameraAuthorizationStatus = .notDetermined,
        debounceWindowSeconds: Double = CaliberQrScannerTokens.defaultDebounceSeconds
    ) {
        self.cameraStatus = initialCameraStatus
        self.debounceWindowSeconds = debounceWindowSeconds.isFinite
            ? max(0.0, debounceWindowSeconds)
            : CaliberQrScannerTokens.defaultDebounceSeconds
        self.lastErrorMessage = nil
        switch initialCameraStatus {
        case .authorized:
            self.phase = .scanning
            self.isCaptureSessionActive = true
        case .denied:
            self.phase = .manualFallback(reason: .permissionDenied)
            self.isCaptureSessionActive = false
        case .restricted:
            self.phase = .manualFallback(reason: .permissionRestricted)
            self.isCaptureSessionActive = false
        case .unavailable:
            self.phase = .manualFallback(reason: .cameraUnavailable)
            self.isCaptureSessionActive = false
        case .notDetermined:
            self.phase = .requestingPermission
            self.isCaptureSessionActive = false
        }
    }

    public mutating func updateCameraStatus(_ status: CaliberCameraAuthorizationStatus) {
        cameraStatus = status
        switch status {
        case .authorized:
            if case .paired = phase {
                return
            }
            if phase == .pausedInactive {
                return
            }
            phase = .scanning
            isCaptureSessionActive = true
            lastErrorMessage = nil
        case .denied:
            isCaptureSessionActive = false
            phase = .manualFallback(reason: .permissionDenied)
        case .restricted:
            isCaptureSessionActive = false
            phase = .manualFallback(reason: .permissionRestricted)
        case .unavailable:
            isCaptureSessionActive = false
            phase = .manualFallback(reason: .cameraUnavailable)
        case .notDetermined:
            isCaptureSessionActive = false
            phase = .requestingPermission
        }
    }

    public mutating func switchToManualFallback() {
        isCaptureSessionActive = false
        phase = .manualFallback(reason: .userSelectedManual)
    }

    public mutating func resumeCameraIfAuthorized() {
        switch cameraStatus {
        case .authorized:
            phase = .scanning
            isCaptureSessionActive = true
            lastErrorMessage = nil
        case .denied:
            isCaptureSessionActive = false
            phase = .manualFallback(reason: .permissionDenied)
        case .restricted:
            isCaptureSessionActive = false
            phase = .manualFallback(reason: .permissionRestricted)
        case .unavailable, .notDetermined:
            isCaptureSessionActive = false
            if case .manualFallback = phase {
                return
            }
            phase = .manualFallback(reason: .cameraUnavailable)
        }
    }

    public mutating func handleScannedPayload(
        _ rawPayload: String,
        at timestampSeconds: Double
    ) -> CaliberQrScanOutcome {
        guard isCaptureSessionActive, phase == .scanning else {
            return .ignoredInactive
        }
        let trimmed = rawPayload.trimmingCharacters(in: .whitespacesAndNewlines)
        if let lastPayload = lastScannedPayload,
           let lastTs = lastScanTimestampSeconds,
           lastPayload == trimmed,
           timestampSeconds.isFinite,
           lastTs.isFinite {
            let elapsed = timestampSeconds - lastTs
            if elapsed >= 0.0 && elapsed < debounceWindowSeconds {
                return .debouncedDuplicate
            }
        }
        lastScannedPayload = trimmed
        lastScanTimestampSeconds = timestampSeconds

        do {
            let parsed = try CaliberPairingUriParser.parse(rawPayload)
            isCaptureSessionActive = false
            phase = .paired(parsed)
            lastErrorMessage = nil
            return .accepted(parsed)
        } catch let err as CaliberPairingUriParser.ParseError {
            lastErrorMessage = Self.pairingUriFormatErrorMessage
            return .rejectedMalformed(err)
        } catch {
            lastErrorMessage = Self.pairingUriFormatErrorMessage
            return .rejectedMalformed(.invalidSchemeOrAction)
        }
    }

    public mutating func submitManualUri(
        _ rawUri: String
    ) -> Result<CaliberPairingUri, CaliberPairingUriParser.ParseError> {
        do {
            let parsed = try CaliberPairingUriParser.parse(rawUri)
            isCaptureSessionActive = false
            phase = .paired(parsed)
            lastErrorMessage = nil
            return .success(parsed)
        } catch let err as CaliberPairingUriParser.ParseError {
            lastErrorMessage = Self.pairingUriFormatErrorMessage
            return .failure(err)
        } catch {
            lastErrorMessage = Self.pairingUriFormatErrorMessage
            return .failure(.invalidSchemeOrAction)
        }
    }

    public mutating func handleScenePhaseChange(_ scenePhase: CaliberScenePhaseKind) {
        switch scenePhase {
        case .background, .inactive:
            isCaptureSessionActive = false
            if phase == .scanning {
                phase = .pausedInactive
            }
        case .active:
            if phase == .pausedInactive && cameraStatus == .authorized {
                phase = .scanning
                isCaptureSessionActive = true
            }
        }
    }

    public mutating func handleDismiss() {
        isCaptureSessionActive = false
        lastScannedPayload = nil
        lastScanTimestampSeconds = nil
    }
}

#if os(iOS) && canImport(AVFoundation) && canImport(UIKit)
private enum CaliberCameraPermissionBridge {
    static func currentAuthorizationStatus() -> CaliberCameraAuthorizationStatus {
        guard AVCaptureDevice.default(for: .video) != nil else {
            return .unavailable
        }
        return mapStatus(AVCaptureDevice.authorizationStatus(for: .video))
    }

    static func requestAuthorization() async -> CaliberCameraAuthorizationStatus {
        guard AVCaptureDevice.default(for: .video) != nil else {
            return .unavailable
        }
        let current = AVCaptureDevice.authorizationStatus(for: .video)
        guard current == .notDetermined else {
            return mapStatus(current)
        }
        let granted = await AVCaptureDevice.requestAccess(for: .video)
        return granted ? .authorized : currentAuthorizationStatus()
    }

    private static func mapStatus(_ status: AVAuthorizationStatus) -> CaliberCameraAuthorizationStatus {
        switch status {
        case .notDetermined:
            return .notDetermined
        case .authorized:
            return .authorized
        case .denied:
            return .denied
        case .restricted:
            return .restricted
        @unknown default:
            return .unavailable
        }
    }
}

/// UIKit view controller hosting an `AVCaptureSession` configured strictly for QR barcodes.
@available(iOS 15.0, *)
public final class CaliberAvCaptureQrViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    private let captureSession = AVCaptureSession()
    private let sessionQueue = DispatchQueue(label: "io.shafthq.chaosterm.qr.capture")
    private let stateLock = NSLock()
    private var captureActiveFlag = false
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private var isConfigured = false
    private var hasReportedUnavailable = false

    private var isCaptureActive: Bool {
        get {
            stateLock.lock()
            defer { stateLock.unlock() }
            return captureActiveFlag
        }
        set {
            stateLock.lock()
            captureActiveFlag = newValue
            stateLock.unlock()
        }
    }

    var onScanPayload: ((String) -> Bool)?
    var onCameraUnavailable: (() -> Void)?

    public override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = UIColor(
            red: 15.0 / 255.0,
            green: 23.0 / 255.0,
            blue: 42.0 / 255.0,
            alpha: 1.0
        )
        if isCaptureActive {
            startCaptureOnSessionQueue()
        }
    }

    public override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
    }

    public override func viewWillDisappear(_ animated: Bool) {
        stopCaptureOnSessionQueue()
        super.viewWillDisappear(animated)
    }

    deinit {
        let session = captureSession
        let queue = sessionQueue
        queue.async {
            if session.isRunning {
                session.stopRunning()
            }
        }
    }

    func setCaptureActive(_ active: Bool) {
        if active {
            isCaptureActive = true
            guard isViewLoaded else { return }
            startCaptureOnSessionQueue()
        } else {
            stopCaptureOnSessionQueue()
        }
    }

    func stopCaptureSynchronously() {
        stopCaptureOnSessionQueue()
    }

    private func stopCaptureOnSessionQueue() {
        isCaptureActive = false
        let session = captureSession
        sessionQueue.async {
            if session.isRunning {
                session.stopRunning()
            }
        }
    }

    private func configureSessionOnSessionQueue() -> Bool {
        if isConfigured {
            return true
        }
        guard let videoDevice = AVCaptureDevice.default(for: .video) else {
            reportUnavailableOnce()
            return false
        }
        do {
            let input = try AVCaptureDeviceInput(device: videoDevice)
            captureSession.beginConfiguration()
            defer { captureSession.commitConfiguration() }

            guard captureSession.canAddInput(input) else {
                reportUnavailableOnce()
                return false
            }
            captureSession.addInput(input)

            let metadataOutput = AVCaptureMetadataOutput()
            guard captureSession.canAddOutput(metadataOutput) else {
                reportUnavailableOnce()
                return false
            }
            captureSession.addOutput(metadataOutput)
            metadataOutput.setMetadataObjectsDelegate(self, queue: .main)
            guard metadataOutput.availableMetadataObjectTypes.contains(.qr) else {
                reportUnavailableOnce()
                return false
            }
            metadataOutput.metadataObjectTypes = [.qr]

            isConfigured = true
            let session = captureSession
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                if self.previewLayer == nil {
                    let layer = AVCaptureVideoPreviewLayer(session: session)
                    layer.videoGravity = .resizeAspectFill
                    layer.frame = self.view.bounds
                    self.view.layer.insertSublayer(layer, at: 0)
                    self.previewLayer = layer
                }
            }
            return true
        } catch {
            reportUnavailableOnce()
            return false
        }
    }

    private func startCaptureOnSessionQueue() {
        sessionQueue.async { [weak self] in
            guard let self else { return }
            guard self.isCaptureActive else {
                if self.captureSession.isRunning {
                    self.captureSession.stopRunning()
                }
                return
            }
            guard self.configureSessionOnSessionQueue() else {
                return
            }
            guard self.isCaptureActive, !self.captureSession.isRunning else {
                return
            }
            self.captureSession.startRunning()
        }
    }

    private func reportUnavailableOnce() {
        guard !hasReportedUnavailable else { return }
        hasReportedUnavailable = true
        DispatchQueue.main.async { [weak self] in
            self?.onCameraUnavailable?()
        }
    }

    public func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        guard isCaptureActive else { return }
        for object in metadataObjects {
            guard let code = object as? AVMetadataMachineReadableCodeObject,
                  code.type == .qr,
                  let payload = code.stringValue
            else {
                continue
            }
            if onScanPayload?(payload) == true {
                stopCaptureSynchronously()
            }
            return
        }
    }
}

/// iOS 15+ AVFoundation QR camera scanner view with synchronous stop on decode and teardown.
@available(iOS 15.0, *)
public struct CaliberAvCaptureQrScannerView: UIViewControllerRepresentable {
    public let isCaptureActive: Bool
    public let onScanPayload: (String) -> Bool
    public let onCameraUnavailable: () -> Void

    public init(
        isCaptureActive: Bool,
        onScanPayload: @escaping (String) -> Bool,
        onCameraUnavailable: @escaping () -> Void = {}
    ) {
        self.isCaptureActive = isCaptureActive
        self.onScanPayload = onScanPayload
        self.onCameraUnavailable = onCameraUnavailable
    }

    public func makeUIViewController(context: Context) -> CaliberAvCaptureQrViewController {
        let controller = CaliberAvCaptureQrViewController()
        controller.onScanPayload = onScanPayload
        controller.onCameraUnavailable = onCameraUnavailable
        controller.setCaptureActive(isCaptureActive)
        return controller
    }

    public func updateUIViewController(
        _ uiViewController: CaliberAvCaptureQrViewController,
        context: Context
    ) {
        uiViewController.onScanPayload = onScanPayload
        uiViewController.onCameraUnavailable = onCameraUnavailable
        uiViewController.setCaptureActive(isCaptureActive)
    }

    public static func dismantleUIViewController(
        _ uiViewController: CaliberAvCaptureQrViewController,
        coordinator: ()
    ) {
        uiViewController.stopCaptureSynchronously()
    }
}

#if canImport(VisionKit)
/// iOS 16+ VisionKit DataScanner wrapper configured strictly for QR codes.
@available(iOS 16.0, *)
public struct CaliberVisionKitDataScannerView: UIViewControllerRepresentable {
    public let isCaptureActive: Bool
    public let onScanPayload: (String) -> Bool
    public let onCameraUnavailable: () -> Void

    public init(
        isCaptureActive: Bool,
        onScanPayload: @escaping (String) -> Bool,
        onCameraUnavailable: @escaping () -> Void = {}
    ) {
        self.isCaptureActive = isCaptureActive
        self.onScanPayload = onScanPayload
        self.onCameraUnavailable = onCameraUnavailable
    }

    public func makeCoordinator() -> Coordinator {
        Coordinator(
            isCaptureActive: isCaptureActive,
            onScanPayload: onScanPayload,
            onCameraUnavailable: onCameraUnavailable
        )
    }

    public func makeUIViewController(context: Context) -> DataScannerViewController {
        let controller = DataScannerViewController(
            recognizedDataTypes: [.barcode(symbologies: [.qr])],
            qualityLevel: .balanced,
            recognizesMultipleItems: false,
            isHighFrameRateTrackingEnabled: false,
            isPinchToZoomEnabled: true,
            isGuidanceEnabled: false,
            isHighlightingEnabled: false
        )
        controller.delegate = context.coordinator
        guard DataScannerViewController.isSupported && DataScannerViewController.isAvailable else {
            context.coordinator.reportUnavailableOnce()
            return controller
        }
        if isCaptureActive {
            try? controller.startScanning()
        }
        return controller
    }

    public func updateUIViewController(
        _ uiViewController: DataScannerViewController,
        context: Context
    ) {
        context.coordinator.isCaptureActive = isCaptureActive
        context.coordinator.onScanPayload = onScanPayload
        context.coordinator.onCameraUnavailable = onCameraUnavailable

        guard DataScannerViewController.isSupported && DataScannerViewController.isAvailable else {
            uiViewController.stopScanning()
            context.coordinator.reportUnavailableOnce()
            return
        }
        if isCaptureActive {
            if !uiViewController.isScanning {
                try? uiViewController.startScanning()
            }
        } else {
            uiViewController.stopScanning()
        }
    }

    public static func dismantleUIViewController(
        _ uiViewController: DataScannerViewController,
        coordinator: Coordinator
    ) {
        coordinator.isCaptureActive = false
        uiViewController.stopScanning()
    }

    public final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        var isCaptureActive: Bool
        var onScanPayload: (String) -> Bool
        var onCameraUnavailable: () -> Void
        private var hasReportedUnavailable = false

        init(
            isCaptureActive: Bool,
            onScanPayload: @escaping (String) -> Bool,
            onCameraUnavailable: @escaping () -> Void
        ) {
            self.isCaptureActive = isCaptureActive
            self.onScanPayload = onScanPayload
            self.onCameraUnavailable = onCameraUnavailable
        }

        func reportUnavailableOnce() {
            guard !hasReportedUnavailable else { return }
            hasReportedUnavailable = true
            DispatchQueue.main.async { [weak self] in
                self?.onCameraUnavailable()
            }
        }

        public func dataScanner(
            _ dataScanner: DataScannerViewController,
            didAdd addedItems: [RecognizedItem],
            allItems: [RecognizedItem]
        ) {
            guard isCaptureActive else { return }
            for item in addedItems {
                if case .barcode(let barcode) = item,
                   let payload = barcode.payloadStringValue {
                    if onScanPayload(payload) {
                        isCaptureActive = false
                        dataScanner.stopScanning()
                    }
                    return
                }
            }
        }
    }
}
#endif
#endif

#if canImport(SwiftUI)
@available(iOS 15, macOS 12, *)
private extension Color {
    init(caliberQrHex: UInt32, opacity: Double = 1.0) {
        let r = Double((caliberQrHex >> 16) & 0xFF) / 255.0
        let g = Double((caliberQrHex >> 8) & 0xFF) / 255.0
        let b = Double(caliberQrHex & 0xFF) / 255.0
        self.init(.sRGB, red: r, green: g, blue: b, opacity: opacity)
    }
}

@available(iOS 15, macOS 12, *)
private struct CaliberQrPairingValidationError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

@available(iOS 15, macOS 12, *)
private struct CaliberQrReticleBracketsShape: Shape {
    let armLength: CGFloat

    func path(in rect: CGRect) -> Path {
        var path = Path()
        let len = min(armLength, min(rect.width, rect.height) * 0.35)
        let minX = rect.minX
        let maxX = rect.maxX
        let minY = rect.minY
        let maxY = rect.maxY

        // Top-leading corner
        path.move(to: CGPoint(x: minX, y: minY + len))
        path.addLine(to: CGPoint(x: minX, y: minY))
        path.addLine(to: CGPoint(x: minX + len, y: minY))

        // Top-trailing corner
        path.move(to: CGPoint(x: maxX - len, y: minY))
        path.addLine(to: CGPoint(x: maxX, y: minY))
        path.addLine(to: CGPoint(x: maxX, y: minY + len))

        // Bottom-trailing corner
        path.move(to: CGPoint(x: maxX, y: maxY - len))
        path.addLine(to: CGPoint(x: maxX, y: maxY))
        path.addLine(to: CGPoint(x: maxX - len, y: maxY))

        // Bottom-leading corner
        path.move(to: CGPoint(x: minX + len, y: maxY))
        path.addLine(to: CGPoint(x: minX, y: maxY))
        path.addLine(to: CGPoint(x: minX, y: maxY - len))

        return path
    }
}

/// Caliber v2.1 Single-QR SPKI pairing sheet with native camera scanning (iOS),
/// graceful manual-paste fallback, zero background camera usage, reduced-motion
/// instant reticle transitions, RTL logical spacing, and VoiceOver labels.
@available(iOS 15, macOS 12, *)
public struct CaliberQrPairingSheetView: View {
    @Binding public var pairingUriInput: String
    @Binding public var pairingErrorMessage: String?
    public let preferDarkMode: Bool
    @ObservedObject public var pairAction: CaliberAsyncActionController
    public let onPaired: @MainActor (CaliberPairingUri) async throws -> Void
    public let onDismiss: () -> Void

    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.scenePhase) private var scenePhase

    @State private var scanner = CaliberQrScannerStateMachine(initialCameraStatus: .notDetermined)
    @State private var reticleHighlighted = false

    private let darkScrimColor = Color(caliberQrHex: 0x0F172A)
    private let reticleAccentColor = Color(caliberQrHex: 0xC4162A)
    private let manualInputBorderColor = Color(caliberQrHex: 0x64748B)
    private let reticleSizePt: CGFloat = 208

    public init(
        pairingUriInput: Binding<String>,
        pairingErrorMessage: Binding<String?>,
        preferDarkMode: Bool,
        pairAction: CaliberAsyncActionController,
        onPaired: @escaping @MainActor (CaliberPairingUri) async throws -> Void,
        onDismiss: @escaping () -> Void
    ) {
        self._pairingUriInput = pairingUriInput
        self._pairingErrorMessage = pairingErrorMessage
        self.preferDarkMode = preferDarkMode
        self._pairAction = ObservedObject(wrappedValue: pairAction)
        self.onPaired = onPaired
        self.onDismiss = onDismiss
    }

    private var isManualMode: Bool {
        if case .manualFallback = scanner.phase {
            return true
        }
        return false
    }

    private var activePrimaryCtaCount: Int {
        isManualMode ? 1 : 0
    }

    public var body: some View {
        let pal = CaliberPalette(colorScheme: colorScheme)
        ZStack {
            darkScrimColor.ignoresSafeArea()
            VStack(spacing: 12) {
                CaliberSharedModalSheet(
                    title: "Single-QR Pairing",
                    containerPrimaryCtaCount: activePrimaryCtaCount,
                    state: pairingErrorMessage == nil ? .default : .error,
                    onDismiss: dismissAndStopCamera
                ) {
                    VStack(alignment: .leading, spacing: 12) {
                        contentSection(pal: pal)

                        if let err = pairingErrorMessage, !err.isEmpty {
                            Text(err)
                                .font(.system(size: CaliberTerminalTokens.chromeTextSecondaryPt, weight: .medium))
                                .foregroundStyle(pal.errorText)
                                .fixedSize(horizontal: false, vertical: true)
                                .accessibilityLabel("Pairing error: \(err)")
                        }

                        modeToggleButton
                    }
                }
                .padding(.horizontal, 16)
            }
            .frame(maxWidth: 460)
        }
        .preferredColorScheme(preferDarkMode ? .dark : .light)
        .onAppear {
            configureCameraStatusOnAppear()
        }
        .onChange(of: scenePhase) { newPhase in
            scanner.handleScenePhaseChange(mapScenePhase(newPhase))
        }
        .onDisappear {
            scanner.handleDismiss()
            pairAction.cancelAndReset()
        }
    }

    @ViewBuilder
    private func contentSection(pal: CaliberPalette) -> some View {
        switch scanner.phase {
        case .requestingPermission:
            VStack(spacing: 12) {
                ProgressView()
                Text("Checking camera permission for Single-QR pairing...")
                    .font(.system(size: CaliberTerminalTokens.chromeTextSecondaryPt, weight: .regular))
                    .foregroundStyle(pal.muted)
                    .multilineTextAlignment(.center)
            }
            .frame(maxWidth: .infinity, minHeight: 220)
            .padding(.horizontal, 16)
            .background(darkScrimColor, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(manualInputBorderColor, lineWidth: 1)
            )
            .accessibilityElement(children: .combine)
            .accessibilityLabel("Requesting camera permission")
            .accessibilityHint("Allow camera access to scan your workstation QR code, or switch to manual URI paste.")

        case .scanning:
            cameraScannerViewfinder(pal: pal)

        case .pausedInactive:
            VStack(spacing: 10) {
                Text("Camera paused while app is inactive.")
                    .font(.system(size: CaliberTerminalTokens.chromeTextPrimaryPt, weight: .semibold))
                    .foregroundStyle(Color.white)
                Text("Return to Chaos Terminal to resume scanning, or paste the pairing URI manually.")
                    .font(.system(size: CaliberTerminalTokens.chromeTextSecondaryPt, weight: .regular))
                    .foregroundStyle(pal.muted)
                    .multilineTextAlignment(.center)
            }
            .frame(maxWidth: .infinity, minHeight: 220)
            .padding(.horizontal, 16)
            .background(darkScrimColor, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(manualInputBorderColor, lineWidth: 1)
            )
            .accessibilityElement(children: .combine)
            .accessibilityLabel("Camera paused")
            .accessibilityHint("Camera stops automatically whenever the app leaves the foreground.")

        case .manualFallback(let reason):
            manualFallbackSection(reason: reason, pal: pal)

        case .paired(let pairedUri):
            VStack(alignment: .leading, spacing: 10) {
                if pairAction.machine.phase == .error {
                    Text("Unable to finish pairing. Retry or paste the URI manually.")
                        .font(.system(size: CaliberTerminalTokens.chromeTextSecondaryPt, weight: .medium))
                        .foregroundStyle(pal.errorText)
                    CaliberAsyncActionButton(
                        idleTitle: "Retry Pair",
                        loadingTitle: "Pairing...",
                        variant: .quietSecondaryK03,
                        cancelOnDisappear: true,
                        controller: pairAction
                    ) {
                        do {
                            try await onPaired(pairedUri)
                            onDismiss()
                        } catch {
                            pairingErrorMessage = CaliberAsyncActionStateMachine.redactErrorMessage(
                                error.localizedDescription
                            )
                            throw error
                        }
                    }
                } else {
                    HStack(spacing: 10) {
                        ProgressView()
                        Text("Saving SPKI-pinned workstation profile...")
                            .font(.system(size: CaliberTerminalTokens.chromeTextPrimaryPt, weight: .medium))
                            .foregroundStyle(pal.ink)
                    }
                }
            }
            .frame(maxWidth: .infinity, minHeight: 96, alignment: .leading)
            .padding(.horizontal, 12)
            .accessibilityElement(children: .contain)
            .accessibilityLabel("Pairing workstation")
        }
    }

    private func cameraScannerViewfinder(pal: CaliberPalette) -> some View {
        let animDuration = CaliberQrScannerTokens.reticleAnimationDurationSeconds(
            reducedMotion: reduceMotion
        )
        return ZStack(alignment: .center) {
            darkScrimColor
            #if os(iOS) && canImport(AVFoundation) && canImport(UIKit)
            #if canImport(VisionKit)
            if #available(iOS 16.0, *),
               DataScannerViewController.isSupported && DataScannerViewController.isAvailable {
                CaliberVisionKitDataScannerView(
                    isCaptureActive: scanner.isCaptureSessionActive,
                    onScanPayload: { payload in
                        handleScannedPayload(payload)
                    },
                    onCameraUnavailable: {
                        scanner.updateCameraStatus(.unavailable)
                    }
                )
            } else {
                CaliberAvCaptureQrScannerView(
                    isCaptureActive: scanner.isCaptureSessionActive,
                    onScanPayload: { payload in
                        handleScannedPayload(payload)
                    },
                    onCameraUnavailable: {
                        scanner.updateCameraStatus(.unavailable)
                    }
                )
            }
            #else
            CaliberAvCaptureQrScannerView(
                isCaptureActive: scanner.isCaptureSessionActive,
                onScanPayload: { payload in
                    handleScannedPayload(payload)
                },
                onCameraUnavailable: {
                    scanner.updateCameraStatus(.unavailable)
                }
            )
            #endif
            #endif

            // Optically centered reticle inside the viewfinder (offset 0, <= 1.0pt tolerance).
            CaliberQrReticleBracketsShape(armLength: 32)
                .stroke(
                    reticleAccentColor,
                    style: StrokeStyle(lineWidth: 3, lineCap: .round, lineJoin: .round)
                )
                .frame(width: reticleSizePt, height: reticleSizePt)
                .scaleEffect(reduceMotion ? 1.0 : (reticleHighlighted ? 1.0 : 0.96))
                .opacity(reduceMotion ? 1.0 : (reticleHighlighted ? 1.0 : 0.88))
                .animation(
                    reduceMotion ? nil : .easeOut(duration: animDuration),
                    value: reticleHighlighted
                )
                .accessibilityLabel("QR scan reticle")
                .accessibilityHint("Center your workstation Single-QR pairing code inside the red frame.")
        }
        .frame(maxWidth: .infinity)
        .frame(height: 280)
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(manualInputBorderColor, lineWidth: 1)
        )
        .accessibilityElement(children: .contain)
        .accessibilityLabel("QR pairing camera viewfinder")
        .accessibilityHint("Point the camera at your workstation Single-QR pairing code to pair over TLS 1.3.")
        .onAppear {
            reticleHighlighted = true
        }
    }

    private func manualFallbackSection(
        reason: CaliberCameraFallbackReason,
        pal: CaliberPalette
    ) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(fallbackMessage(for: reason))
                .font(.system(size: CaliberTerminalTokens.chromeTextSecondaryPt, weight: .regular))
                .foregroundStyle(pal.muted)
                .fixedSize(horizontal: false, vertical: true)

            manualUriTextField(pal: pal)

            HStack {
                Spacer()
                CaliberAsyncActionButton(
                    idleTitle: "Save & Pair",
                    loadingTitle: "Pairing...",
                    variant: .primary,
                    cancelOnDisappear: true,
                    controller: pairAction
                ) {
                    try await performManualPairing()
                }
            }
        }
    }

    @ViewBuilder
    private func manualUriTextField(pal: CaliberPalette) -> some View {
        let base = TextField(
            CaliberPairingUriParser.defaultPlaceholderUri,
            text: $pairingUriInput
        )
        .font(.system(size: 13, design: .monospaced))
        .foregroundStyle(pal.ink)
        .disableAutocorrection(true)
        .padding(.horizontal, 12)
        .frame(minHeight: CaliberTerminalMotion.FittsHitTargetGuard.iosMinPt)
        .background(pal.l2Elevated, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .stroke(
                    pairingErrorMessage == nil ? manualInputBorderColor : pal.errorText,
                    lineWidth: 1
                )
        )
        .accessibilityLabel("Pairing URI")
        .accessibilityHint("Paste a chaosterm://pair/v1 TLS 1.3 SPKI pairing URI.")
        #if os(iOS)
        base
            .textInputAutocapitalization(.never)
            .keyboardType(.URL)
        #else
        base
        #endif
    }

    private var modeToggleButton: some View {
        let showingManual = isManualMode
        let label = showingManual ? "Use camera scanner" : "Enter URI manually"
        let hint = showingManual
            ? "Switches back to the live QR camera scanner when camera access is available."
            : "Stops the camera and shows a text field to paste the pairing URI manually."
        return CaliberActionButton(
            title: label,
            isPrimary: false,
            containerPrimaryCtaCount: activePrimaryCtaCount,
            state: showingManual && scanner.cameraStatus != .authorized ? .disabled : .default
        ) {
            pairingErrorMessage = nil
            if showingManual {
                scanner.resumeCameraIfAuthorized()
            } else {
                scanner.switchToManualFallback()
            }
        }
        .accessibilityLabel(label)
        .accessibilityHint(hint)
    }

    private func fallbackMessage(for reason: CaliberCameraFallbackReason) -> String {
        switch reason {
        case .permissionDenied:
            return "Camera permission is disabled. Paste your Single-QR pairing URI manually, or enable Camera access in Settings."
        case .permissionRestricted:
            return "Camera access is restricted on this device. Paste your Single-QR pairing URI manually."
        case .cameraUnavailable:
            return "Live camera scanning is unavailable on this device. Paste your Single-QR pairing URI manually."
        case .userSelectedManual:
            return "Paste your workstation Single-QR pairing URI to pair over TLS 1.3."
        }
    }

    private func configureCameraStatusOnAppear() {
        #if os(iOS) && canImport(AVFoundation) && canImport(UIKit)
        let current = CaliberCameraPermissionBridge.currentAuthorizationStatus()
        scanner.updateCameraStatus(current)
        if current == .notDetermined {
            Task { @MainActor in
                let requested = await CaliberCameraPermissionBridge.requestAuthorization()
                scanner.updateCameraStatus(requested)
            }
        }
        #else
        scanner.updateCameraStatus(.unavailable)
        #endif
    }

    @discardableResult
    private func handleScannedPayload(_ rawPayload: String) -> Bool {
        let now = Date().timeIntervalSince1970
        let outcome = scanner.handleScannedPayload(rawPayload, at: now)
        switch outcome {
        case .accepted(let parsed):
            pairingUriInput = rawPayload.trimmingCharacters(in: .whitespacesAndNewlines)
            pairingErrorMessage = nil
            pairAction.updateReducedMotion(reduceMotion)
            Task { @MainActor in
                await pairAction.run {
                    do {
                        try await onPaired(parsed)
                        onDismiss()
                    } catch {
                        pairingErrorMessage = CaliberAsyncActionStateMachine.redactErrorMessage(
                            error.localizedDescription
                        )
                        throw error
                    }
                }
            }
            return true
        case .rejectedMalformed:
            pairingErrorMessage = scanner.lastErrorMessage
            return false
        case .debouncedDuplicate, .ignoredInactive:
            return false
        }
    }

    private func performManualPairing() async throws {
        switch scanner.submitManualUri(pairingUriInput) {
        case .success(let parsed):
            pairingErrorMessage = nil
            do {
                try await onPaired(parsed)
                onDismiss()
            } catch {
                pairingErrorMessage = CaliberAsyncActionStateMachine.redactErrorMessage(
                    error.localizedDescription
                )
                throw error
            }
        case .failure:
            let message = scanner.lastErrorMessage
                ?? CaliberQrScannerStateMachine.pairingUriFormatErrorMessage
            pairingErrorMessage = message
            throw CaliberQrPairingValidationError(message: message)
        }
    }

    private func dismissAndStopCamera() {
        scanner.handleDismiss()
        pairAction.cancelAndReset()
        onDismiss()
    }

    private func mapScenePhase(_ phase: ScenePhase) -> CaliberScenePhaseKind {
        switch phase {
        case .active:
            return .active
        case .inactive:
            return .inactive
        case .background:
            return .background
        @unknown default:
            return .inactive
        }
    }
}
#endif

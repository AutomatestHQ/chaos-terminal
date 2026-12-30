// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "CaliberTerminalKit",
    platforms: [
        .iOS(.v15),
        .macOS(.v12),
    ],
    products: [
        .library(name: "CaliberTerminalKit", targets: ["CaliberTerminalKit"]),
        .library(name: "ChaosTerminalApp", targets: ["ChaosTerminalApp"]),
    ],
    targets: [
        .target(name: "CaliberTerminalKit", path: "Sources"),
        .target(
            name: "ChaosTerminalApp",
            dependencies: ["CaliberTerminalKit"],
            path: "App/ChaosTerminalApp"
        ),
        .testTarget(
            name: "CaliberTerminalKitTests",
            dependencies: ["CaliberTerminalKit"],
            path: "Tests/CaliberTerminalKitTests"
        ),
    ]
)

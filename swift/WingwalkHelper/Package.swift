// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "WingwalkHelper",
    platforms: [
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "WingwalkHelperCore",
            targets: ["WingwalkHelperCore"]
        ),
        .executable(
            name: "wingwalk-helper",
            targets: ["wingwalk-helper"]
        ),
    ],
    targets: [
        .target(
            name: "WingwalkHelperCore",
            path: "Sources/WingwalkHelperCore",
            linkerSettings: [
                .linkedFramework("CoreMedia"),
                .linkedFramework("Foundation"),
                .linkedFramework("Speech"),
            ]
        ),
        .executableTarget(
            name: "wingwalk-helper",
            dependencies: ["WingwalkHelperCore"],
            path: "Sources/wingwalk-helper",
            linkerSettings: [
                .linkedFramework("AppKit"),
                .linkedFramework("AVFoundation"),
                .linkedFramework("Carbon"),
                .linkedFramework("CoreImage"),
                .linkedFramework("CoreMedia"),
                .linkedFramework("CoreVideo"),
                .linkedFramework("Foundation"),
                .linkedFramework("ImageIO"),
                .linkedFramework("ScreenCaptureKit"),
                .linkedFramework("Speech"),
                .linkedFramework("UniformTypeIdentifiers"),
                .linkedFramework("VideoToolbox"),
                .linkedFramework("WebKit"),
            ]
        ),
        .testTarget(
            name: "WingwalkHelperCoreTests",
            dependencies: ["WingwalkHelperCore"],
            path: "Tests/WingwalkHelperCoreTests",
            swiftSettings: [
                .unsafeFlags([
                    "-F", "/Library/Developer/CommandLineTools/Library/Developer/Frameworks",
                ]),
            ],
            linkerSettings: [
                .unsafeFlags([
                    "-F", "/Library/Developer/CommandLineTools/Library/Developer/Frameworks",
                    "-Xlinker", "-rpath",
                    "-Xlinker", "/Library/Developer/CommandLineTools/Library/Developer/Frameworks",
                    "-Xlinker", "-rpath",
                    "-Xlinker", "/Library/Developer/CommandLineTools/Library/Developer/usr/lib",
                ]),
            ]
        ),
    ]
)

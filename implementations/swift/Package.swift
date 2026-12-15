// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "aezero-swift",
    platforms: [.macOS(.v13)],
    targets: [
        .target(name: "AEZCore", path: "Sources/AEZCore"),
        .executableTarget(name: "aezero", dependencies: ["AEZCore"], path: "Sources/aezero"),
        .executableTarget(name: "aezero-selftest", dependencies: ["AEZCore"], path: "Sources/aezero-selftest"),
    ]
)

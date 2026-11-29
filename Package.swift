// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "SlopTrapObjC",
    platforms: [.macOS(.v12), .iOS(.v15), .tvOS(.v15)],
    products: [
        .library(name: "SlopTrapObjC", targets: ["SlopTrapObjC"]),
    ],
    targets: [
        .target(
            name: "SlopTrapObjC",
            path: "Sources",
            publicHeadersPath: "."
        ),
        .testTarget(
            name: "SlopTrapObjCTests",
            dependencies: ["SlopTrapObjC"],
            path: "Tests",
            exclude: ["st_crypto_test.c"]
        ),
    ]
)

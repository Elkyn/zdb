// swift-tools-version: 5.9
import PackageDescription
import Foundation

let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let zdbStaticLib = packageDir.appendingPathComponent("../../zig-out/lib/libzdb.a").standardizedFileURL.path
let ffiIncludeDir = packageDir.appendingPathComponent("../../ffi/include").standardizedFileURL.path
let cltFrameworksDir = "/Library/Developer/CommandLineTools/Library/Developer/Frameworks"
let cltUsrLibDir = "/Library/Developer/CommandLineTools/Library/Developer/usr/lib"
let hasCltTesting = FileManager.default.fileExists(atPath: "\(cltFrameworksDir)/Testing.framework")

var testSwiftFlags = ["-Xcc", "-I\(ffiIncludeDir)"]
var testLinkerFlags: [LinkerSetting] = []
if hasCltTesting {
    testSwiftFlags.append(contentsOf: ["-F", cltFrameworksDir])
    testLinkerFlags.append(.unsafeFlags([
        "-F", cltFrameworksDir,
        "-Xlinker", "-rpath", "-Xlinker", cltFrameworksDir,
        "-Xlinker", "-rpath", "-Xlinker", cltUsrLibDir,
    ]))
}

let package = Package(
    name: "ZDB",
    platforms: [
        .macOS(.v14),
        .iOS(.v16),
    ],
    products: [
        .library(
            name: "ZDB",
            targets: ["ZDB"]
        ),
    ],
    targets: [
        .target(
            name: "CZDB",
            dependencies: [],
            path: "Sources/CZDB",
            publicHeadersPath: "include",
            cSettings: [
                .unsafeFlags(["-I\(ffiIncludeDir)"]),
            ]
        ),
        .target(
            name: "ZDB",
            dependencies: ["CZDB"],
            path: "Sources/ZDB",
            swiftSettings: [
                .unsafeFlags(["-Xcc", "-I\(ffiIncludeDir)"]),
            ],
            linkerSettings: [
                .unsafeFlags([zdbStaticLib]),
            ]
        ),
        .testTarget(
            name: "ZDBTests",
            dependencies: ["ZDB"],
            path: "Tests/ZDBTests",
            swiftSettings: [
                .unsafeFlags(testSwiftFlags),
            ],
            linkerSettings: testLinkerFlags
        ),
    ]
)

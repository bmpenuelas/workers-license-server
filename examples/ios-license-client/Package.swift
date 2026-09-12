// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "WorkersLicenseClient",
    platforms: [.iOS(.v15), .macOS(.v12)],
    products: [.library(name: "WorkersLicenseClient", targets: ["WorkersLicenseClient"])],
    targets: [
        .target(name: "WorkersLicenseClient"),
        .testTarget(name: "WorkersLicenseClientTests", dependencies: ["WorkersLicenseClient"]),
    ]
)

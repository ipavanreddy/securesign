// swift-tools-version:5.9
import PackageDescription

// SetuSign iOS SDK (reference). The signing core is pure Swift; token access
// uses CryptoTokenKit (USB-C CCID) with an External Accessory / BLE fallback for
// the cases where iOS restricts direct USB smart-card access.
let package = Package(
    name: "SetuSign",
    platforms: [.iOS(.v16)],
    products: [
        .library(name: "SetuSign", targets: ["SetuSign"]),
    ],
    targets: [
        .target(
            name: "SetuSign",
            // ASN.1 / CMS in production via swift-certificates + swift-asn1.
            dependencies: []
        ),
    ]
)

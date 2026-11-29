import authenticator_bridgeFFI

@main
struct SwiftBridgeSmoke {
    static func main() throws {
        precondition(platformMessage() == "Hello from the shared Rust authenticator core")
        let parameters = TotpParameters(digits: 8, periodSeconds: 30, algorithm: .sha1)
        let code = try generateTotpCode(
            secretBase32: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", // gitleaks:allow - public RFC 6238 Appendix B fixture
            unixTimeSeconds: 59,
            parameters: parameters,
        )
        precondition(code == "94287082")
        print("Swift bridge returned the expected message and synthetic TOTP code.")
    }
}

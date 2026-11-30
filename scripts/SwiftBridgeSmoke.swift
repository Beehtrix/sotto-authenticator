import Foundation
import authenticator_bridgeFFI

@main
struct SwiftBridgeSmoke {
    static func main() throws {
        precondition(platformMessage() == "Hello from the shared Rust authenticator core")
        let parameters = TotpParameters(digits: 8, periodSeconds: 30, algorithm: .sha1)
        let code = try generateTotpCode(
            secretBase32: Data("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".utf8), // gitleaks:allow - public RFC 6238 Appendix B fixture
            unixTimeSeconds: 59,
            parameters: parameters,
        )
        precondition(code == "94287082")
        do {
            let malformed = Data("MZXW6YTBMZXW6YT!".utf8)
            _ = try generateTotpCode(secretBase32: malformed, unixTimeSeconds: 59, parameters: parameters)
            preconditionFailure("Swift bridge accepted a malformed Base32 suffix.")
        } catch TotpError.InvalidSecretEncoding {
            print("Swift bridge returned the expected synthetic TOTP code and rejected a malformed Base32 suffix.")
        }
    }
}

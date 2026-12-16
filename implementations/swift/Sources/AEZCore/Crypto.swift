import CryptoKit
import Foundation
import Security

public enum B64URL {
    public static func encode(_ d: Data) -> String {
        d.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    public static func decode(_ s: String) -> Data? {
        guard s.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }) else { return nil }
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        let rem = t.count % 4
        if rem == 1 { return nil }
        if rem > 0 { t += String(repeating: "=", count: 4 - rem) }
        guard let d = Data(base64Encoded: t) else { return nil }
        // Require the canonical (unpadded, no stray bits) encoding.
        return encode(d) == s ? d : nil
    }
}

public enum Hex {
    public static func encode(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
    public static func decode(_ s: String) -> Data? {
        let s = s.trimmingCharacters(in: .whitespacesAndNewlines)
        guard s.count % 2 == 0 else { return nil }
        var out = Data()
        var idx = s.startIndex
        while idx < s.endIndex {
            let n = s.index(idx, offsetBy: 2)
            guard let b = UInt8(s[idx..<n], radix: 16) else { return nil }
            out.append(b); idx = n
        }
        return out
    }
}

public func sha256Hex(_ d: Data) -> String { Hex.encode(Data(SHA256.hash(data: d))) }

/// digest(doc) (SPEC 1.4): over the complete document, including `sig`.
public func digest(_ doc: JSON) -> String { "sha256:" + sha256Hex(doc.canonicalBytes) }

public func isDigest(_ s: String) -> Bool {
    guard s.hasPrefix("sha256:") else { return false }
    let h = s.dropFirst(7)
    return h.count == 64 && h.allSatisfy { ("0"..."9").contains($0) || ("a"..."f").contains($0) }
}

public struct KeyPair {
    public let priv: Curve25519.Signing.PrivateKey

    public init(seed: Data) throws { priv = try Curve25519.Signing.PrivateKey(rawRepresentation: seed) }
    public static func generate() -> (KeyPair, Data) {
        let k = Curve25519.Signing.PrivateKey()
        let seed = k.rawRepresentation
        return (try! KeyPair(seed: seed), seed)
    }

    public var publicRaw: Data { priv.publicKey.rawRepresentation }

    /// Signs with the platform library (CryptoKit). Its signatures are valid Ed25519 but randomized, so
    /// they do not reproduce RFC 8032 bytes; SPEC 9 does not require that.
    public func signBytes(_ message: Data) throws -> Data {
        let out = try priv.signature(for: message)
        guard Ed25519.verify(publicKey: [UInt8](publicRaw), signature: [UInt8](out), message: [UInt8](message)) else {
            throw AEZError("SIGNING_FAILED", "signature did not pass strict verification")
        }
        return out
    }
    public var keyId: String { keyIdFor(publicRaw) }

    /// Signs `doc` (SPEC 1.3): input is the canonical form without `sig`.
    public func sign(_ doc: JSON) throws -> JSON {
        let input = doc.removing("sig").canonicalBytes
        let s = try signBytes(input)
        return doc.removing("sig").setting("sig", .obj([
            "alg": .string("ed25519"), "key": .string(keyId), "value": .string(B64URL.encode(s)),
        ]))
    }
}

public func keyIdFor(_ raw: Data) -> String { "aez:ed25519:" + B64URL.encode(raw) }

/// True if the 32-byte little-endian scalar is less than L (SPEC 1.3).
public func scalarIsReduced(_ s: [UInt8]) -> Bool {
    s.count == 32 && Ed25519.cmp(Ed25519.fromBytesLE(s), Ed25519.L) < 0
}

/// SPEC 1.3 rules for an encoded point (public key A or signature R): canonical y and not of small order.
public func publicKeyEncodingIsCanonical(_ raw: [UInt8]) -> Bool { Ed25519.encodingAcceptable(raw) }

public func publicKey(fromId id: String) -> Curve25519.Signing.PublicKey? {
    guard id.hasPrefix("aez:ed25519:"), let raw = B64URL.decode(String(id.dropFirst(12))), raw.count == 32,
          publicKeyEncodingIsCanonical([UInt8](raw)) else { return nil }
    return try? Curve25519.Signing.PublicKey(rawRepresentation: raw)
}

/// Verifies `doc.sig` (SPEC 1.3). If `expectedKey` is given, `sig.key` must equal it exactly.
/// Rejects non-canonical base64url, a signature scalar S >= L, and non-canonical public keys.
public func verifySig(_ doc: JSON, expectedKey: String?) -> Bool {
    guard let sig = doc["sig"], Schema.sigFormatValid(sig),
          let key = sig["key"]?.stringValue, let val = sig["value"]?.stringValue,
          let sigBytes = B64URL.decode(val), sigBytes.count == 64,
          let pk = publicKey(fromId: key) else { return false }
    if let e = expectedKey, e != key { return false }
    let message = doc.removing("sig").canonicalBytes
    // Two gates: the strict rules and cofactorless equation of SPEC 1.3 checked here, and the platform verifier.
    return Ed25519.verify(publicKey: [UInt8](pk.rawRepresentation), signature: [UInt8](sigBytes), message: [UInt8](message))
        && pk.isValidSignature(sigBytes, for: message)
}

public func randomId(_ n: Int = 16) -> String {
    var b = [UInt8](repeating: 0, count: n)
    _ = SecRandomCopyBytes(kSecRandomDefault, n, &b)
    return B64URL.encode(Data(b))
}

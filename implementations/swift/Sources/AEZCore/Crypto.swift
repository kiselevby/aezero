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
    let seed: [UInt8]

    public init(seed: Data) throws {
        priv = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        self.seed = [UInt8](seed)
    }
    public static func generate() -> (KeyPair, Data) {
        let k = Curve25519.Signing.PrivateKey()
        let seed = k.rawRepresentation
        return (try! KeyPair(seed: seed), seed)
    }

    public var publicRaw: Data { priv.publicKey.rawRepresentation }

    /// Deterministic RFC 8032 signature, checked against the platform verifier before use.
    public func signBytes(_ message: Data) throws -> Data {
        let (pub, sig) = Ed25519.sign(seed: seed, message: [UInt8](message))
        let out = Data(sig)
        guard Data(pub) == publicRaw, priv.publicKey.isValidSignature(out, for: message) else {
            throw AEZError("SIGNING_FAILED", "deterministic signature did not verify")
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

/// Group order L = 2^252 + 27742317777372353535851937790883648493, little-endian.
let ed25519L: [UInt8] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
]

/// True if the 32-byte little-endian scalar is less than L (SPEC 1.3).
public func scalarIsReduced(_ s: [UInt8]) -> Bool {
    guard s.count == 32 else { return false }
    for i in stride(from: 31, through: 0, by: -1) where s[i] != ed25519L[i] { return s[i] < ed25519L[i] }
    return false // equal to L
}

/// True if `raw` is a canonical encoding of a curve point's y coordinate and sign (SPEC 1.3):
/// y < p = 2^255 - 19, and the sign bit is not set when x = 0 (y = 1 or y = p - 1).
/// Whether the point is on the curve is left to the platform verifier, which rejects it otherwise.
public func publicKeyEncodingIsCanonical(_ raw: [UInt8]) -> Bool {
    guard raw.count == 32 else { return false }
    let middleAllFF = raw[1...30].allSatisfy { $0 == 0xff }
    let top = raw[31] & 0x7f
    let sign = raw[31] & 0x80 != 0
    // y >= p  <=>  y in [p, 2^255): low byte >= 0xed, bytes 1...30 = 0xff, top byte (without sign) = 0x7f.
    if middleAllFF, top == 0x7f, raw[0] >= 0xed { return false }
    if sign {
        let isOne = raw[0] == 1 && raw[1...30].allSatisfy { $0 == 0 } && top == 0
        let isPMinusOne = raw[0] == 0xec && middleAllFF && top == 0x7f
        if isOne || isPMinusOne { return false }
    }
    return true
}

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
          scalarIsReduced([UInt8](sigBytes[32..<64])),
          let pk = publicKey(fromId: key) else { return false }
    if let e = expectedKey, e != key { return false }
    return pk.isValidSignature(sigBytes, for: doc.removing("sig").canonicalBytes)
}

public func randomId(_ n: Int = 16) -> String {
    var b = [UInt8](repeating: 0, count: n)
    _ = SecRandomCopyBytes(kSecRandomDefault, n, &b)
    return B64URL.encode(Data(b))
}

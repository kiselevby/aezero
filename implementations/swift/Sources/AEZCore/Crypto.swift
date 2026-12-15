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
    public var keyId: String { keyIdFor(publicRaw) }

    /// Signs `doc` (SPEC 1.3): input is the canonical form without `sig`.
    public func sign(_ doc: JSON) throws -> JSON {
        let input = doc.removing("sig").canonicalBytes
        let s = try priv.signature(for: input)
        return doc.removing("sig").setting("sig", .obj([
            "alg": .string("ed25519"), "key": .string(keyId), "value": .string(B64URL.encode(s)),
        ]))
    }
}

public func keyIdFor(_ raw: Data) -> String { "aez:ed25519:" + B64URL.encode(raw) }

public func publicKey(fromId id: String) -> Curve25519.Signing.PublicKey? {
    guard id.hasPrefix("aez:ed25519:"), let raw = B64URL.decode(String(id.dropFirst(12))), raw.count == 32 else { return nil }
    return try? Curve25519.Signing.PublicKey(rawRepresentation: raw)
}

/// Verifies `doc.sig`. If `expectedKey` is given, `sig.key` must equal it.
public func verifySig(_ doc: JSON, expectedKey: String?) -> Bool {
    guard let sig = doc["sig"], sig["alg"]?.stringValue == "ed25519",
          let key = sig["key"]?.stringValue, let val = sig["value"]?.stringValue,
          let sigBytes = B64URL.decode(val), sigBytes.count == 64,
          let pk = publicKey(fromId: key) else { return false }
    if let e = expectedKey, e != key { return false }
    return pk.isValidSignature(sigBytes, for: doc.removing("sig").canonicalBytes)
}

public func randomId(_ n: Int = 16) -> String {
    var b = [UInt8](repeating: 0, count: n)
    _ = SecRandomCopyBytes(kSecRandomDefault, n, &b)
    return B64URL.encode(Data(b))
}

import CryptoKit
import Foundation

/// Deterministic Ed25519 signing exactly as RFC 8032 section 5.1.6, so that signatures reproduce
/// `vectors.json` byte for byte. The platform library randomizes its signatures and is used only to verify.
///
/// Arithmetic is plain schoolbook multi-precision over 32-bit limbs. It is not constant time. That is
/// acceptable here only because this signer is local and unisolated anyway (SPEC 3.6); an isolated signer
/// should use a constant-time implementation.
enum Ed25519 {
    typealias Limbs = [UInt64] // little-endian, each limb < 2^32

    // MARK: multi-precision helpers

    static func trim(_ a: Limbs) -> Limbs {
        var a = a
        while a.count > 1, a.last == 0 { a.removeLast() }
        return a
    }

    static func fromBytesLE(_ b: [UInt8]) -> Limbs {
        var out = Limbs(repeating: 0, count: (b.count + 3) / 4)
        for (i, x) in b.enumerated() { out[i / 4] |= UInt64(x) << (8 * UInt64(i % 4)) }
        return trim(out)
    }

    static func toBytesLE(_ a: Limbs, count: Int) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: count)
        for i in 0..<count where i / 4 < a.count { out[i] = UInt8((a[i / 4] >> (8 * UInt64(i % 4))) & 0xff) }
        return out
    }

    static func fromDecimal(_ s: String) -> Limbs {
        var r: Limbs = [0]
        for c in s.utf8 { r = add(mul(r, [10]), [UInt64(c - 48)]) }
        return r
    }

    static func cmp(_ a: Limbs, _ b: Limbs) -> Int {
        let a = trim(a), b = trim(b)
        if a.count != b.count { return a.count < b.count ? -1 : 1 }
        for i in stride(from: a.count - 1, through: 0, by: -1) where a[i] != b[i] { return a[i] < b[i] ? -1 : 1 }
        return 0
    }

    static func add(_ a: Limbs, _ b: Limbs) -> Limbs {
        let n = max(a.count, b.count)
        var out = Limbs(repeating: 0, count: n + 1)
        var carry: UInt64 = 0
        for i in 0..<n {
            let s = (i < a.count ? a[i] : 0) + (i < b.count ? b[i] : 0) + carry
            out[i] = s & 0xffff_ffff; carry = s >> 32
        }
        out[n] = carry
        return trim(out)
    }

    /// a - b, requires a >= b.
    static func sub(_ a: Limbs, _ b: Limbs) -> Limbs {
        var out = a
        var borrow: Int64 = 0
        for i in 0..<a.count {
            var d = Int64(a[i]) - Int64(i < b.count ? b[i] : 0) - borrow
            if d < 0 { d += 1 << 32; borrow = 1 } else { borrow = 0 }
            out[i] = UInt64(d)
        }
        return trim(out)
    }

    static func mul(_ a: Limbs, _ b: Limbs) -> Limbs {
        var out = Limbs(repeating: 0, count: a.count + b.count + 1)
        for i in 0..<a.count where a[i] != 0 {
            var carry: UInt64 = 0
            for j in 0..<b.count {
                let t = a[i] * b[j] + out[i + j] + carry // < 2^64
                out[i + j] = t & 0xffff_ffff; carry = t >> 32
            }
            var k = i + b.count
            while carry != 0 { let t = out[k] + carry; out[k] = t & 0xffff_ffff; carry = t >> 32; k += 1 }
        }
        return trim(out)
    }

    static func bitLength(_ a: Limbs) -> Int {
        let a = trim(a)
        guard let top = a.last, top != 0 else { return 0 }
        return (a.count - 1) * 32 + (64 - top.leadingZeroBitCount)
    }

    static func bit(_ a: Limbs, _ i: Int) -> Bool { i / 32 < a.count && (a[i / 32] >> UInt64(i % 32)) & 1 == 1 }

    static func shiftLeft1(_ a: Limbs) -> Limbs {
        var out = Limbs(repeating: 0, count: a.count + 1)
        var carry: UInt64 = 0
        for i in 0..<a.count { let t = (a[i] << 1) | carry; out[i] = t & 0xffff_ffff; carry = t >> 32 }
        out[a.count] = carry
        return trim(out)
    }

    /// a mod m by binary long division (used for the few reductions modulo L).
    static func mod(_ a: Limbs, _ m: Limbs) -> Limbs {
        var r: Limbs = [0]
        for i in stride(from: bitLength(a) - 1, through: 0, by: -1) {
            r = shiftLeft1(r)
            if bit(a, i) { r[0] |= 1 }
            if cmp(r, m) >= 0 { r = sub(r, m) }
        }
        return r
    }

    // MARK: field GF(2^255 - 19)

    static let p: Limbs = sub(shiftLeftBits([1], 255), [19])
    static let twoP: Limbs = add(p, p)
    static let L: Limbs = add(shiftLeftBits([1], 252), fromDecimal("27742317777372353535851937790883648493"))
    static let d: Limbs = fromDecimal("37095705934669439343138083508754565189542113879843219016388785533085940283555")
    static let d2: Limbs = fmul(d, [2])
    static let baseX: Limbs = fromDecimal("15112221349535400772501151409588531511454012693041857206046113283949847762202")
    static let baseY: Limbs = fromDecimal("46316835694926478169428394003475163141307993866256225615783033603165251855960")

    static func shiftLeftBits(_ a: Limbs, _ n: Int) -> Limbs {
        var r = a
        for _ in 0..<n { r = shiftLeft1(r) }
        return r
    }

    /// Reduction modulo p using 2^255 = 19 (mod p).
    static func modP(_ x: Limbs) -> Limbs {
        var x = trim(x)
        while bitLength(x) > 255 {
            var lo = Limbs(x.prefix(8)); while lo.count < 8 { lo.append(0) }
            lo[7] &= 0x7fff_ffff
            // hi = x >> 255
            var hi = Limbs(repeating: 0, count: max(x.count - 7, 1))
            for i in 0..<hi.count {
                let a = 7 + i < x.count ? x[7 + i] >> 31 : 0
                let b = 8 + i < x.count ? (x[8 + i] << 1) & 0xffff_ffff : 0
                hi[i] = a | b
            }
            x = add(trim(lo), mul(trim(hi), [19]))
        }
        while cmp(x, p) >= 0 { x = sub(x, p) }
        return x
    }

    static func fadd(_ a: Limbs, _ b: Limbs) -> Limbs { modP(add(a, b)) }
    static func fsub(_ a: Limbs, _ b: Limbs) -> Limbs { modP(sub(add(a, twoP), b)) }
    static func fmul(_ a: Limbs, _ b: Limbs) -> Limbs { modP(mul(a, b)) }

    static func finv(_ a: Limbs) -> Limbs { // a^(p-2)
        let e = sub(p, [2])
        var r: Limbs = [1]
        for i in stride(from: bitLength(e) - 1, through: 0, by: -1) {
            r = fmul(r, r)
            if bit(e, i) { r = fmul(r, a) }
        }
        return r
    }

    // MARK: points, extended coordinates (RFC 8032 5.1.4)

    struct Point { var x, y, z, t: Limbs }

    static let identity = Point(x: [0], y: [1], z: [1], t: [0])
    static let base = Point(x: baseX, y: baseY, z: [1], t: fmul(baseX, baseY))

    static func padd(_ p1: Point, _ p2: Point) -> Point {
        let a = fmul(fsub(p1.y, p1.x), fsub(p2.y, p2.x))
        let b = fmul(fadd(p1.y, p1.x), fadd(p2.y, p2.x))
        let c = fmul(fmul(p1.t, d2), p2.t)
        let dd = fmul(fmul(p1.z, [2]), p2.z)
        let e = fsub(b, a), f = fsub(dd, c), g = fadd(dd, c), h = fadd(b, a)
        return Point(x: fmul(e, f), y: fmul(g, h), z: fmul(f, g), t: fmul(e, h))
    }

    static func scalarMult(_ k: Limbs, _ pt: Point) -> Point {
        var q = identity
        for i in stride(from: bitLength(k) - 1, through: 0, by: -1) {
            q = padd(q, q)
            if bit(k, i) { q = padd(q, pt) }
        }
        return q
    }

    static func encode(_ pt: Point) -> [UInt8] {
        let zi = finv(pt.z)
        let x = fmul(pt.x, zi), y = fmul(pt.y, zi)
        var out = toBytesLE(y, count: 32)
        if bit(x, 0) { out[31] |= 0x80 }
        return out
    }

    // MARK: signing (RFC 8032 5.1.6)

    static func sha512(_ parts: [UInt8]...) -> [UInt8] {
        var h = SHA512()
        for p in parts { h.update(data: p) }
        return [UInt8](h.finalize())
    }

    /// Returns the 32-byte public key and the 64-byte signature of `message` under `seed`.
    static func sign(seed: [UInt8], message: [UInt8]) -> (publicKey: [UInt8], signature: [UInt8]) {
        let h = sha512(seed)
        var aBytes = Array(h[0..<32])
        aBytes[0] &= 248; aBytes[31] &= 127; aBytes[31] |= 64
        let a = fromBytesLE(aBytes)
        let pub = encode(scalarMult(a, base))
        let r = mod(fromBytesLE(sha512(Array(h[32..<64]), message)), L)
        let rEnc = encode(scalarMult(r, base))
        let k = mod(fromBytesLE(sha512(rEnc, pub, message)), L)
        let s = mod(add(r, mul(k, a)), L)
        return (pub, rEnc + toBytesLE(s, count: 32))
    }
}

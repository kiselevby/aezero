import CryptoKit
import Foundation

/// Ed25519 arithmetic over GF(2^255 - 19), used for strict verification (SPEC 1.3) and, in the self-test
/// only, to reproduce the RFC 8032 signatures of `vectors.json` from their published seeds.
///
/// The arithmetic is plain schoolbook multi-precision over 32-bit limbs and is NOT constant time. It is
/// therefore only applied to public data: public keys, signatures and messages. Signing with secret keys
/// uses the platform library (CryptoKit).
public enum Ed25519 {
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

    // MARK: field GF(2^255 - 19), four 64-bit limbs, values kept below 2^256 (2^256 = 38 mod p)

    typealias FE = [UInt64] // exactly 4 limbs, little-endian

    static let p: Limbs = sub(shiftLeftBits([1], 255), [19])
    static let L: Limbs = add(shiftLeftBits([1], 252), fromDecimal("27742317777372353535851937790883648493"))
    static let pFE: FE = fe(p)
    static let d: FE = fe(fromDecimal("37095705934669439343138083508754565189542113879843219016388785533085940283555"))
    static let d2: FE = fadd(d, d)
    static let baseX: FE = fe(fromDecimal("15112221349535400772501151409588531511454012693041857206046113283949847762202"))
    static let baseY: FE = fe(fromDecimal("46316835694926478169428394003475163141307993866256225615783033603165251855960"))
    static let zero: FE = [0, 0, 0, 0]
    static let one: FE = [1, 0, 0, 0]

    static func shiftLeftBits(_ a: Limbs, _ n: Int) -> Limbs {
        var r = a
        for _ in 0..<n { r = shiftLeft1(r) }
        return r
    }

    /// From a multi-precision value below 2^256.
    static func fe(_ a: Limbs) -> FE {
        var out: FE = zero
        for i in 0..<4 {
            let lo = 2 * i < a.count ? a[2 * i] : 0, hi = 2 * i + 1 < a.count ? a[2 * i + 1] : 0
            out[i] = lo | (hi << 32)
        }
        return out
    }

    static func feFromBytes(_ b: [UInt8]) -> FE {
        var out: FE = zero
        for (i, x) in b.prefix(32).enumerated() { out[i / 8] |= UInt64(x) << (8 * UInt64(i % 8)) }
        return out
    }

    static func feToBytes(_ a: FE) -> [UInt8] {
        let r = freeze(a)
        var out = [UInt8](repeating: 0, count: 32)
        for i in 0..<32 { out[i] = UInt8((r[i / 8] >> (8 * UInt64(i % 8))) & 0xff) }
        return out
    }

    /// Adds 38 * c to r (c small), folding any carry out of 2^256 back in.
    static func fold(_ r: inout FE, _ c: UInt64) {
        var carry = c &* 38
        var i = 0
        while carry != 0 {
            if i == 4 { i = 0; carry = carry &* 38; continue }
            let (s, o) = r[i].addingReportingOverflow(carry)
            r[i] = s; carry = o ? 1 : 0; i += 1
        }
    }

    static func fadd(_ a: FE, _ b: FE) -> FE {
        var r: FE = zero
        var carry: UInt64 = 0
        for i in 0..<4 {
            let (s1, o1) = a[i].addingReportingOverflow(b[i])
            let (s2, o2) = s1.addingReportingOverflow(carry)
            r[i] = s2; carry = (o1 ? 1 : 0) + (o2 ? 1 : 0)
        }
        fold(&r, carry)
        return r
    }

    static func fsub(_ a: FE, _ b: FE) -> FE {
        var r: FE = zero
        var borrow: UInt64 = 0
        for i in 0..<4 {
            let (s1, o1) = a[i].subtractingReportingOverflow(b[i])
            let (s2, o2) = s1.subtractingReportingOverflow(borrow)
            r[i] = s2; borrow = (o1 ? 1 : 0) + (o2 ? 1 : 0)
        }
        // A borrow means the value is r - 2^256 = r - 38 (mod p); repeat while that borrows too.
        while borrow != 0 {
            var b2: UInt64 = 38 * borrow
            borrow = 0
            for i in 0..<4 {
                let (s, o) = r[i].subtractingReportingOverflow(b2)
                r[i] = s; b2 = o ? 1 : 0
                if b2 == 0 { break }
            }
            if b2 != 0 { borrow = 1 }
        }
        return r
    }

    static func fmul(_ a: FE, _ b: FE) -> FE {
        var t = [UInt64](repeating: 0, count: 8)
        for i in 0..<4 {
            var carry: UInt64 = 0
            for j in 0..<4 {
                let (hi, lo) = a[i].multipliedFullWidth(by: b[j])
                let (s1, c1) = lo.addingReportingOverflow(t[i + j])
                let (s2, c2) = s1.addingReportingOverflow(carry)
                t[i + j] = s2
                carry = hi &+ (c1 ? 1 : 0) &+ (c2 ? 1 : 0)
            }
            t[i + 4] = carry
        }
        var r: FE = zero
        var carry: UInt64 = 0
        for i in 0..<4 {
            let (hi, lo) = t[i + 4].multipliedFullWidth(by: 38)
            let (s1, c1) = t[i].addingReportingOverflow(lo)
            let (s2, c2) = s1.addingReportingOverflow(carry)
            r[i] = s2
            carry = hi &+ (c1 ? 1 : 0) &+ (c2 ? 1 : 0)
        }
        fold(&r, carry)
        return r
    }

    /// The unique representative below p.
    static func freeze(_ a: FE) -> FE {
        var r = a
        while !lessThanP(r) {
            var borrow: UInt64 = 0
            for i in 0..<4 {
                let (s1, o1) = r[i].subtractingReportingOverflow(pFE[i])
                let (s2, o2) = s1.subtractingReportingOverflow(borrow)
                r[i] = s2; borrow = (o1 ? 1 : 0) + (o2 ? 1 : 0)
            }
        }
        return r
    }

    static func lessThanP(_ a: FE) -> Bool {
        for i in stride(from: 3, through: 0, by: -1) where a[i] != pFE[i] { return a[i] < pFE[i] }
        return false
    }

    static func feEqual(_ a: FE, _ b: FE) -> Bool { freeze(a) == freeze(b) }
    static func feIsOdd(_ a: FE) -> Bool { freeze(a)[0] & 1 == 1 }

    static func fpow(_ a: FE, _ e: Limbs) -> FE {
        var r = one
        for i in stride(from: bitLength(e) - 1, through: 0, by: -1) {
            r = fmul(r, r)
            if bit(e, i) { r = fmul(r, a) }
        }
        return r
    }

    static func finv(_ a: FE) -> FE { fpow(a, sub(p, [2])) }

    // MARK: points, extended coordinates (RFC 8032 5.1.4)

    struct Point { var x, y, z, t: FE }

    static let identity = Point(x: zero, y: one, z: one, t: zero)
    static let base = Point(x: baseX, y: baseY, z: one, t: fmul(baseX, baseY))

    static func padd(_ p1: Point, _ p2: Point) -> Point {
        let a = fmul(fsub(p1.y, p1.x), fsub(p2.y, p2.x))
        let b = fmul(fadd(p1.y, p1.x), fadd(p2.y, p2.x))
        let c = fmul(fmul(p1.t, d2), p2.t)
        let zz = fmul(p1.z, p2.z)
        let dd = fadd(zz, zz)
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
        var out = feToBytes(y)
        if feIsOdd(x) { out[31] |= 0x80 }
        return out
    }

    // MARK: decoding (RFC 8032 5.1.3) and strictness rules (SPEC 1.3)

    static let sqrtM1: FE = fpow(fe([2]), shiftRight2(sub(p, [1]))) // 2^((p-1)/4)

    static func shiftRight2(_ a: Limbs) -> Limbs { shiftRight1(shiftRight1(a)) }

    /// The y coordinates (sign bit cleared, little-endian) of the points of order 1, 2, 4 and 8.
    static let smallOrderY: [[UInt8]] = {
        func hex(_ s: String) -> [UInt8] {
            var out: [UInt8] = []; var it = s.makeIterator()
            while let a = it.next(), let b = it.next() { out.append(UInt8(String([a, b]), radix: 16)!) }
            return out
        }
        return [
            [UInt8](repeating: 0, count: 32), // y = 0 (order 4)
            [1] + [UInt8](repeating: 0, count: 31), // y = 1 (identity)
            toBytesLE(sub(p, [1]), count: 32), // y = p - 1 (order 2)
            hex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
            hex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
        ]
    }()

    /// SPEC 1.3: with the sign bit cleared, y < p, and the point is not of small order.
    public static func encodingAcceptable(_ enc: [UInt8]) -> Bool {
        guard enc.count == 32 else { return false }
        var y = enc; y[31] &= 0x7f
        if cmp(fromBytesLE(y), p) >= 0 { return false }
        return !smallOrderY.contains(y)
    }

    /// Decodes a point (RFC 8032 5.1.3), or nil if it is not on the curve or not canonical.
    static func decode(_ enc: [UInt8]) -> Point? {
        guard enc.count == 32 else { return nil }
        let sign = enc[31] & 0x80 != 0
        var yb = enc; yb[31] &= 0x7f
        guard cmp(fromBytesLE(yb), p) < 0 else { return nil }
        let y = feFromBytes(yb)
        let y2 = fmul(y, y)
        let u = fsub(y2, one), v = fadd(fmul(d, y2), one)
        let v3 = fmul(fmul(v, v), v), v7 = fmul(fmul(v3, v3), v)
        var x = fmul(fmul(u, v3), fpow(fmul(u, v7), shiftRight2(shiftRight1(sub(p, [5])))))
        let vx2 = fmul(v, fmul(x, x))
        if feEqual(vx2, u) {
        } else if feEqual(vx2, fsub(zero, u)) {
            x = fmul(x, sqrtM1)
        } else { return nil }
        if feEqual(x, zero) && sign { return nil }
        if feIsOdd(x) != sign { x = fsub(zero, x) }
        return Point(x: x, y: y, z: one, t: fmul(x, y))
    }

    static func shiftRight1(_ a: Limbs) -> Limbs {
        var out = a
        for i in 0..<a.count { out[i] = (a[i] >> 1) | (i + 1 < a.count ? (a[i + 1] & 1) << 31 : 0) }
        return trim(out)
    }

    // MARK: verification (SPEC 1.3)

    /// Strict verification: S < L; A and R canonical and not of small order; cofactorless equation
    /// [S]B = R + [k]A, compared on encodings.
    public static func verify(publicKey a: [UInt8], signature: [UInt8], message: [UInt8]) -> Bool {
        guard a.count == 32, signature.count == 64 else { return false }
        let rEnc = Array(signature[0..<32]), sBytes = Array(signature[32..<64])
        let s = fromBytesLE(sBytes)
        guard cmp(s, L) < 0, encodingAcceptable(a), encodingAcceptable(rEnc),
              let aPt = decode(a), let rPt = decode(rEnc) else { return false }
        let k = mod(fromBytesLE(sha512(rEnc, a, message)), L)
        return encode(scalarMult(s, base)) == encode(padd(rPt, scalarMult(k, aPt)))
    }

    // MARK: reference signing (RFC 8032 5.1.6), for test vectors only

    static func sha512(_ parts: [UInt8]...) -> [UInt8] {
        var h = SHA512()
        for p in parts { h.update(data: p) }
        return [UInt8](h.finalize())
    }

    /// Deterministic RFC 8032 signature. NOT constant time: the self-test uses it with the published
    /// test-vector seeds only, to show that the vector signatures follow RFC 8032. Never use it with a
    /// secret key.
    public static func referenceSignForTestVectors(seed: [UInt8], message: [UInt8]) -> [UInt8] {
        let h = sha512(seed)
        var aBytes = Array(h[0..<32])
        aBytes[0] &= 248; aBytes[31] &= 127; aBytes[31] |= 64
        let a = fromBytesLE(aBytes)
        let pub = encode(scalarMult(a, base))
        let r = mod(fromBytesLE(sha512(Array(h[32..<64]), message)), L)
        let rEnc = encode(scalarMult(r, base))
        let k = mod(fromBytesLE(sha512(rEnc, pub, message)), L)
        let s = mod(add(r, mul(k, a)), L)
        return rEnc + toBytesLE(s, count: 32)
    }

    /// Test helper: the public key [a]B + T for the secret scalar of `seed`, with T of order 8.
    public static func mixedOrderPublicKeyForTests(seed: [UInt8]) -> [UInt8]? {
        let h = sha512(seed)
        var aBytes = Array(h[0..<32])
        aBytes[0] &= 248; aBytes[31] &= 127; aBytes[31] |= 64
        guard let t = decode(smallOrderY[3]) else { return nil }
        return encode(padd(scalarMult(fromBytesLE(aBytes), base), t))
    }

    /// Test helper: the cofactored equation [8][S]B = [8]R + [8][k]A (no strictness rules).
    public static func verifyCofactoredForTests(publicKey a: [UInt8], signature: [UInt8], message: [UInt8]) -> Bool {
        guard a.count == 32, signature.count == 64, let aPt = decode(a), let rPt = decode(Array(signature[0..<32])) else { return false }
        let k = mod(fromBytesLE(sha512(Array(signature[0..<32]), a, message)), L)
        let lhs = scalarMult([8], scalarMult(fromBytesLE(Array(signature[32..<64])), base))
        let rhs = scalarMult([8], padd(rPt, scalarMult(k, aPt)))
        return encode(lhs) == encode(rhs)
    }

    /// Test helper: a public key with an order-8 component (A = [a]B + T) and a signature under it that
    /// satisfies only the cofactored equation. A strict verifier must reject it.
    public static func mixedOrderForgeryForTests(seed: [UInt8], message: [UInt8]) -> (publicKey: [UInt8], signature: [UInt8])? {
        let h = sha512(seed)
        var aBytes = Array(h[0..<32])
        aBytes[0] &= 248; aBytes[31] &= 127; aBytes[31] |= 64
        let a = fromBytesLE(aBytes)
        guard let t = decode(smallOrderY[3]) else { return nil }
        let pub = encode(padd(scalarMult(a, base), t))
        let r = mod(fromBytesLE(sha512(Array(h[32..<64]), message)), L)
        let rEnc = encode(scalarMult(r, base))
        let k = mod(fromBytesLE(sha512(rEnc, pub, message)), L)
        guard k[0] % 8 != 0 else { return nil } // then the torsion term vanishes; caller tries another message
        let s = mod(add(r, mul(k, a)), L)
        return (pub, rEnc + toBytesLE(s, count: 32))
    }
}

import Foundation

/// Arbitrary-precision non-negative decimal amounts (SPEC 1.5), held as digit strings.
public enum Amount {
    public static func isValid(_ s: String) -> Bool {
        guard !s.isEmpty, s.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }) else { return false }
        return s == "0" || s.first != "0"
    }

    /// -1, 0, 1. Inputs must be valid amounts.
    public static func compare(_ a: String, _ b: String) -> Int {
        if a.count != b.count { return a.count < b.count ? -1 : 1 }
        if a == b { return 0 }
        return a < b ? -1 : 1 // same length, ASCII digits: lexicographic == numeric
    }

    public static func add(_ a: String, _ b: String) -> String {
        let x = Array(a.utf8.reversed()), y = Array(b.utf8.reversed())
        var out: [UInt8] = []
        var carry = 0
        for i in 0..<max(x.count, y.count) {
            let d = (i < x.count ? Int(x[i]) - 48 : 0) + (i < y.count ? Int(y[i]) - 48 : 0) + carry
            out.append(UInt8(d % 10 + 48)); carry = d / 10
        }
        if carry > 0 { out.append(UInt8(carry + 48)) }
        return normalize(String(decoding: out.reversed(), as: UTF8.self))
    }

    /// a - b, requires a >= b.
    public static func sub(_ a: String, _ b: String) -> String {
        precondition(compare(a, b) >= 0)
        let x = Array(a.utf8.reversed()), y = Array(b.utf8.reversed())
        var out: [UInt8] = []
        var borrow = 0
        for i in 0..<x.count {
            var d = Int(x[i]) - 48 - (i < y.count ? Int(y[i]) - 48 : 0) - borrow
            if d < 0 { d += 10; borrow = 1 } else { borrow = 0 }
            out.append(UInt8(d + 48))
        }
        return normalize(String(decoding: out.reversed(), as: UTF8.self))
    }

    static func normalize(_ s: String) -> String {
        let t = s.drop(while: { $0 == "0" })
        return t.isEmpty ? "0" : String(t)
    }
}

/// RFC 3339 UTC timestamps ending in Z (SPEC 1.5), as (seconds, nanoseconds) since the epoch.
public struct Timestamp: Comparable {
    public let seconds: Int64
    public let nanos: Int64

    public init(seconds: Int64, nanos: Int64 = 0) { self.seconds = seconds; self.nanos = nanos }

    public static func < (a: Timestamp, b: Timestamp) -> Bool {
        a.seconds != b.seconds ? a.seconds < b.seconds : a.nanos < b.nanos
    }

    public static func parse(_ s: String) -> Timestamp? {
        let b = Array(s.utf8)
        func num(_ r: Range<Int>) -> Int64? {
            guard r.upperBound <= b.count, b[r].allSatisfy({ $0 >= 48 && $0 <= 57 }) else { return nil }
            return Int64(String(decoding: b[r], as: UTF8.self))
        }
        guard b.count >= 20, b[4] == 45, b[7] == 45, b[10] == 84, b[13] == 58, b[16] == 58, b.last == 90,
              let y = num(0..<4), let mo = num(5..<7), let d = num(8..<10),
              let h = num(11..<13), let mi = num(14..<16), let se = num(17..<19) else { return nil }
        var nanos: Int64 = 0
        if b.count > 20 {
            guard b[19] == 46 else { return nil }
            let frac = 20..<(b.count - 1)
            guard frac.count >= 1, frac.count <= 9, let f = num(frac) else { return nil }
            nanos = f * Int64(pow(10.0, Double(9 - frac.count)))
        } else if b[19] != 90 { return nil }
        guard (1...12).contains(mo), d >= 1, d <= daysIn(y, mo), h < 24, mi < 60, se < 60 else { return nil }
        let days = daysFromCivil(y, mo, d)
        return Timestamp(seconds: days * 86400 + h * 3600 + mi * 60 + se, nanos: nanos)
    }

    public static func now() -> Timestamp {
        let t = Date().timeIntervalSince1970
        return Timestamp(seconds: Int64(t.rounded(.down)))
    }

    public func adding(seconds s: Int64) -> Timestamp { Timestamp(seconds: seconds + s, nanos: nanos) }

    /// Formats as YYYY-MM-DDTHH:MM:SSZ (fractional part dropped).
    public var string: String {
        let days = Int64((Double(seconds) / 86400).rounded(.down))
        let rem = seconds - days * 86400
        let (y, m, d) = Timestamp.civilFromDays(days)
        return String(format: "%04lld-%02lld-%02lldT%02lld:%02lld:%02lldZ", y, m, d, rem / 3600, (rem % 3600) / 60, rem % 60)
    }

    static func isLeap(_ y: Int64) -> Bool { (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 }
    static func daysIn(_ y: Int64, _ m: Int64) -> Int64 {
        [31, isLeap(y) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][Int(m - 1)]
    }

    static func daysFromCivil(_ y0: Int64, _ m: Int64, _ d: Int64) -> Int64 {
        let y = m <= 2 ? y0 - 1 : y0
        let era = (y >= 0 ? y : y - 399) / 400
        let yoe = y - era * 400
        let doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy
        return era * 146097 + doe - 719468
    }

    static func civilFromDays(_ z0: Int64) -> (Int64, Int64, Int64) {
        let z = z0 + 719468
        let era = (z >= 0 ? z : z - 146096) / 146097
        let doe = z - era * 146097
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365
        let y = yoe + era * 400
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
        let mp = (5 * doy + 2) / 153
        let d = doy - (153 * mp + 2) / 5 + 1
        let m = mp < 10 ? mp + 3 : mp - 9
        return (m <= 2 ? y + 1 : y, m, d)
    }
}

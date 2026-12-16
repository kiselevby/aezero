import Foundation

/// JSON value restricted to the aezero/1 value space (SPEC 1.1):
/// strings, booleans, null, arrays, objects and safe integers.
public indirect enum JSON: Equatable {
    case null
    case bool(Bool)
    case int(Int64)
    /// A number outside the aezero/1 value space, kept as its source lexeme. Only produced by
    /// `parseLenient`, which exists to load test-vector files; strict parsing never yields it.
    case number(String)
    case string(String)
    case array([JSON])
    case object([(String, JSON)])

    public static func == (a: JSON, b: JSON) -> Bool {
        switch (a, b) {
        case (.null, .null): return true
        case let (.bool(x), .bool(y)): return x == y
        case let (.int(x), .int(y)): return x == y
        case let (.number(x), .number(y)): return x == y
        case let (.string(x), .string(y)): return x == y
        case let (.array(x), .array(y)): return x == y
        case let (.object(x), .object(y)):
            guard x.count == y.count else { return false }
            let sx = x.sorted { utf16Less($0.0, $1.0) }
            let sy = y.sorted { utf16Less($0.0, $1.0) }
            for (p, q) in zip(sx, sy) where p.0 != q.0 || p.1 != q.1 { return false }
            return true
        default: return false
        }
    }

    // MARK: accessors

    public subscript(key: String) -> JSON? {
        if case let .object(members) = self {
            for (k, v) in members where k == key { return v }
        }
        return nil
    }

    public var stringValue: String? { if case let .string(s) = self { return s }; return nil }
    public var intValue: Int64? { if case let .int(i) = self { return i }; return nil }
    public var boolValue: Bool? { if case let .bool(b) = self { return b }; return nil }
    public var arrayValue: [JSON]? { if case let .array(a) = self { return a }; return nil }
    public var objectValue: [(String, JSON)]? { if case let .object(o) = self { return o }; return nil }
    public var isNull: Bool { if case .null = self { return true }; return false }

    /// Returns a copy of an object with `key` set (replacing an existing member).
    public func setting(_ key: String, _ value: JSON) -> JSON {
        guard case var .object(members) = self else { return self }
        if let i = members.firstIndex(where: { $0.0 == key }) { members[i].1 = value } else { members.append((key, value)) }
        return .object(members)
    }

    /// Returns a copy of an object without `key`.
    public func removing(_ key: String) -> JSON {
        guard case let .object(members) = self else { return self }
        return .object(members.filter { $0.0 != key })
    }

    // MARK: canonical form (SPEC 1.2)

    public var canonical: String {
        var out = ""
        writeCanonical(into: &out)
        return out
    }

    public var canonicalBytes: Data { Data(canonical.utf8) }

    func writeCanonical(into out: inout String) {
        switch self {
        case .null: out += "null"
        case let .bool(b): out += b ? "true" : "false"
        case let .int(i): out += String(i)
        case let .number(n): out += n
        case let .string(s): JSON.writeString(s, into: &out)
        case let .array(a):
            out += "["
            for (i, v) in a.enumerated() { if i > 0 { out += "," }; v.writeCanonical(into: &out) }
            out += "]"
        case let .object(members):
            out += "{"
            let sorted = members.sorted { utf16Less($0.0, $1.0) }
            for (i, m) in sorted.enumerated() {
                if i > 0 { out += "," }
                JSON.writeString(m.0, into: &out)
                out += ":"
                m.1.writeCanonical(into: &out)
            }
            out += "}"
        }
    }

    /// String escaping as in ECMAScript JSON.stringify.
    static func writeString(_ s: String, into out: inout String) {
        out += "\""
        for u in s.unicodeScalars {
            switch u {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "\u{08}": out += "\\b"
            case "\u{0C}": out += "\\f"
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            default:
                if u.value < 0x20 {
                    out += String(format: "\\u%04x", u.value)
                } else {
                    out.unicodeScalars.append(u)
                }
            }
        }
        out += "\""
    }

    // MARK: parsing

    public static func parse(_ data: Data) throws -> JSON {
        try parse(data, lenient: false)
    }

    /// Accepts any JSON number (kept as `.number`). For loading test-vector files only.
    public static func parseLenient(_ data: Data) throws -> JSON { try parse(data, lenient: true) }

    static func parse(_ data: Data, lenient: Bool) throws -> JSON {
        var p = Parser(bytes: [UInt8](data))
        p.lenient = lenient
        p.skipWS()
        let v = try p.value(depth: 0)
        p.skipWS()
        guard p.i == p.bytes.count else { throw JSONError.syntax("trailing data") }
        return v
    }

    public static func parse(_ s: String) throws -> JSON { try parse(Data(s.utf8)) }
}

public func utf16Less(_ a: String, _ b: String) -> Bool {
    var ia = a.utf16.makeIterator(), ib = b.utf16.makeIterator()
    while true {
        switch (ia.next(), ib.next()) {
        case (nil, nil): return false
        case (nil, _): return true
        case (_, nil): return false
        case let (x?, y?): if x != y { return x < y }
        }
    }
}

public enum JSONError: Error, CustomStringConvertible {
    case syntax(String)
    public var description: String { if case let .syntax(s) = self { return "JSON: " + s }; return "JSON" }
}

struct Parser {
    let bytes: [UInt8]
    var i = 0
    var lenient = false
    static let maxSafe: Int64 = 9_007_199_254_740_991

    init(bytes: [UInt8]) { self.bytes = bytes }

    mutating func skipWS() {
        while i < bytes.count, [0x20, 0x09, 0x0A, 0x0D].contains(bytes[i]) { i += 1 }
    }

    mutating func expect(_ lit: String) throws {
        for b in lit.utf8 {
            guard i < bytes.count, bytes[i] == b else { throw JSONError.syntax("expected \(lit)") }
            i += 1
        }
    }

    mutating func value(depth: Int) throws -> JSON {
        guard depth < 64 else { throw JSONError.syntax("too deep") }
        guard i < bytes.count else { throw JSONError.syntax("unexpected end") }
        switch bytes[i] {
        case UInt8(ascii: "n"): try expect("null"); return .null
        case UInt8(ascii: "t"): try expect("true"); return .bool(true)
        case UInt8(ascii: "f"): try expect("false"); return .bool(false)
        case UInt8(ascii: "\""): return .string(try string())
        case UInt8(ascii: "["):
            i += 1; skipWS()
            var arr: [JSON] = []
            if i < bytes.count, bytes[i] == UInt8(ascii: "]") { i += 1; return .array(arr) }
            while true {
                skipWS(); arr.append(try value(depth: depth + 1)); skipWS()
                guard i < bytes.count else { throw JSONError.syntax("unterminated array") }
                if bytes[i] == UInt8(ascii: ",") { i += 1; continue }
                if bytes[i] == UInt8(ascii: "]") { i += 1; return .array(arr) }
                throw JSONError.syntax("bad array")
            }
        case UInt8(ascii: "{"):
            i += 1; skipWS()
            var members: [(String, JSON)] = []
            var seen = Set<String>()
            if i < bytes.count, bytes[i] == UInt8(ascii: "}") { i += 1; return .object(members) }
            while true {
                skipWS()
                guard i < bytes.count, bytes[i] == UInt8(ascii: "\"") else { throw JSONError.syntax("expected key") }
                let k = try string()
                // Duplicate keys are rejected (SPEC 1.1). Compare by code units.
                let norm = String(decoding: Array(k.utf16), as: UTF16.self)
                if seen.contains(norm) { throw JSONError.syntax("duplicate key") }
                seen.insert(norm)
                skipWS(); try expect(":"); skipWS()
                members.append((k, try value(depth: depth + 1)))
                skipWS()
                guard i < bytes.count else { throw JSONError.syntax("unterminated object") }
                if bytes[i] == UInt8(ascii: ",") { i += 1; continue }
                if bytes[i] == UInt8(ascii: "}") { i += 1; return .object(members) }
                throw JSONError.syntax("bad object")
            }
        default:
            if lenient {
                let start = i
                if let v = try? integer() { return .int(v) }
                i = start
                let numChars = Set("+-0123456789.eE".utf8)
                while i < bytes.count, numChars.contains(bytes[i]) { i += 1 }
                guard i > start else { throw JSONError.syntax("bad value") }
                return .number(String(decoding: bytes[start..<i], as: UTF8.self))
            }
            return .int(try integer())
        }
    }

    mutating func integer() throws -> Int64 {
        let start = i
        if i < bytes.count, bytes[i] == UInt8(ascii: "-") { i += 1 }
        let digitsStart = i
        while i < bytes.count, bytes[i] >= 0x30, bytes[i] <= 0x39 { i += 1 }
        guard i > digitsStart else { throw JSONError.syntax("bad value") }
        if i < bytes.count, [UInt8(ascii: "."), UInt8(ascii: "e"), UInt8(ascii: "E")].contains(bytes[i]) {
            throw JSONError.syntax("non-integer number")
        }
        if i - digitsStart > 1, bytes[digitsStart] == 0x30 { throw JSONError.syntax("leading zero") }
        guard i - digitsStart <= 16, let v = Int64(String(decoding: bytes[start..<i], as: UTF8.self)),
              v >= -Parser.maxSafe, v <= Parser.maxSafe else { throw JSONError.syntax("integer out of range") }
        if v == 0, bytes[start] == UInt8(ascii: "-") { throw JSONError.syntax("negative zero") }
        return v
    }

    mutating func hex4() throws -> UInt16 {
        guard i + 4 <= bytes.count, let v = UInt16(String(decoding: bytes[i..<i + 4], as: UTF8.self), radix: 16)
        else { throw JSONError.syntax("bad \\u escape") }
        i += 4
        return v
    }

    mutating func string() throws -> String {
        i += 1 // opening quote
        var units: [UInt16] = []
        var raw: [UInt8] = []
        func flushRaw() throws {
            if raw.isEmpty { return }
            guard let s = String(bytes: raw, encoding: .utf8) else { throw JSONError.syntax("invalid UTF-8") }
            units.append(contentsOf: s.utf16)
            raw.removeAll()
        }
        while true {
            guard i < bytes.count else { throw JSONError.syntax("unterminated string") }
            let b = bytes[i]
            if b == UInt8(ascii: "\"") { i += 1; break }
            if b < 0x20 { throw JSONError.syntax("control character in string") }
            if b == UInt8(ascii: "\\") {
                try flushRaw()
                i += 1
                guard i < bytes.count else { throw JSONError.syntax("bad escape") }
                let e = bytes[i]; i += 1
                switch e {
                case UInt8(ascii: "\""): units.append(0x22)
                case UInt8(ascii: "\\"): units.append(0x5C)
                case UInt8(ascii: "/"): units.append(0x2F)
                case UInt8(ascii: "b"): units.append(0x08)
                case UInt8(ascii: "f"): units.append(0x0C)
                case UInt8(ascii: "n"): units.append(0x0A)
                case UInt8(ascii: "r"): units.append(0x0D)
                case UInt8(ascii: "t"): units.append(0x09)
                case UInt8(ascii: "u"): units.append(try hex4())
                default: throw JSONError.syntax("bad escape")
                }
            } else {
                raw.append(b); i += 1
            }
        }
        try flushRaw()
        // Lone surrogates cannot be represented; reject them.
        var it = units.makeIterator()
        var dec = UTF16()
        var out = String.UnicodeScalarView()
        loop: while true {
            switch dec.decode(&it) {
            case let .scalarValue(s): out.append(s)
            case .emptyInput: break loop
            case .error: throw JSONError.syntax("lone surrogate")
            }
        }
        return String(out)
    }
}

// MARK: Foundation bridge for vectors / pretty output

extension JSON {
    public static func obj(_ pairs: KeyValuePairs<String, JSON>) -> JSON {
        .object(pairs.map { ($0.key, $0.value) })
    }
}

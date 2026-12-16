import Foundation

/// Document parsing and field validation (SPEC 1.1, schemas.json).
///
/// Patterns are checked by hand rather than with a regular-expression engine, so a pattern is always a
/// full-string match and a trailing newline never matches (SPEC 1.1).
public enum Schema {
    public static let knownTypes: Set<String> = [
        "aezero/identity", "aezero/policy", "aezero/intent", "aezero/approval", "aezero/request",
        "aezero/receipt", "aezero/operator-request",
    ]

    // MARK: character classes

    static func isB64(_ c: UInt8) -> Bool {
        (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39) || c == 0x2d || c == 0x5f
    }
    static func isLowerAlnumDash(_ c: UInt8) -> Bool { (c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39) || c == 0x2d }
    static func isAlnum(_ c: UInt8) -> Bool { (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39) }

    static func all(_ b: ArraySlice<UInt8>, _ f: (UInt8) -> Bool) -> Bool { b.allSatisfy(f) }

    // MARK: $defs

    /// `^aez:ed25519:[A-Za-z0-9_-]{43}$`
    public static func isKey(_ s: String) -> Bool {
        let b = Array(s.utf8)
        return s.hasPrefix("aez:ed25519:") && b.count == 12 + 43 && all(b[12...], isB64)
    }

    /// `^sha256:[0-9a-f]{64}$`
    public static func isDigestString(_ s: String) -> Bool { isDigest(s) && s.utf8.count == 71 }

    /// `^[A-Za-z0-9_-]{22,128}$`
    public static func isId(_ s: String) -> Bool {
        let b = Array(s.utf8)
        return (22...128).contains(b.count) && all(b[...], isB64)
    }

    /// `^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$`
    public static func isNetwork(_ s: String) -> Bool {
        let b = Array(s.utf8)
        guard let c = b.firstIndex(of: 0x3a) else { return false }
        let ns = b[..<c], ref = b[(c + 1)...]
        return (3...8).contains(ns.count) && all(ns, isLowerAlnumDash)
            && (1...32).contains(ref.count) && all(ref) { isAlnum($0) || $0 == 0x2d || $0 == 0x5f }
    }

    /// `^(native|<network>/[-a-z0-9]{3,8}:[-.%a-zA-Z0-9]{1,128})$`
    public static func isAsset(_ s: String) -> Bool {
        if s == "native" { return true }
        let b = Array(s.utf8)
        guard let slash = b.firstIndex(of: 0x2f) else { return false }
        guard isNetwork(String(decoding: b[..<slash], as: UTF8.self)) else { return false }
        let rest = b[(slash + 1)...]
        guard let c = rest.firstIndex(of: 0x3a) else { return false }
        let ns = rest[..<c], ref = rest[(c + 1)...]
        return (3...8).contains(ns.count) && all(ns, isLowerAlnumDash)
            && (1...128).contains(ref.count) && all(ref) { isAlnum($0) || $0 == 0x2d || $0 == 0x2e || $0 == 0x25 }
    }

    /// `^(0|[1-9][0-9]{0,77})$`
    public static func isAmount(_ s: String) -> Bool { Amount.isValid(s) && s.utf8.count <= 78 }

    /// `^YYYY-MM-DDTHH:MM:SSZ$`, and a real calendar date and time.
    public static func isTime(_ s: String) -> Bool { Timestamp.parse(s) != nil }

    /// `^[A-Za-z0-9:._-]{1,128}$`
    public static func isAddress(_ s: String) -> Bool {
        let b = Array(s.utf8)
        return (1...128).contains(b.count) && all(b[...]) { isAlnum($0) || [0x3a, 0x2e, 0x5f, 0x2d].contains($0) }
    }

    /// A string of 1 to 2048 characters (JSON Schema counts Unicode code points).
    public static func isText(_ s: String) -> Bool { (1...2048).contains(s.unicodeScalars.count) }

    // MARK: validation helpers

    struct Invalid: Error { let field: String }

    static func object(_ v: JSON?, _ field: String) throws -> JSON {
        guard let v = v, v.objectValue != nil else { throw Invalid(field: field) }
        return v
    }

    static func string(_ doc: JSON, _ key: String, _ check: (String) -> Bool, required: Bool = true) throws {
        guard let v = doc[key] else { if required { throw Invalid(field: key) }; return }
        guard let s = v.stringValue, check(s) else { throw Invalid(field: key) }
    }

    static func array(_ doc: JSON, _ key: String, max: Int, required: Bool = true, _ item: (JSON) throws -> Void) throws {
        guard let v = doc[key] else { if required { throw Invalid(field: key) }; return }
        guard let a = v.arrayValue, a.count <= max else { throw Invalid(field: key) }
        for x in a { try item(x) }
    }

    static func header(_ doc: JSON, _ type: String) throws {
        guard doc["type"]?.stringValue == type else { throw Invalid(field: "type") }
        guard doc["v"]?.intValue == 1 else { throw Invalid(field: "v") }
    }

    static func sig(_ v: JSON?, required: Bool) throws {
        guard let v = v else { if required { throw Invalid(field: "sig") }; return }
        // Only the shape is checked here. The formats of `alg`, `key` and `value` (schemas.json $defs/sig) are
        // checked by signature verification, which is stricter: vectors.json expects a padded `value` to be
        // rejected at the signature stage, not at parsing (see SPEC_ISSUES.md, draft 0.3).
        _ = try object(v, "sig")
    }

    /// The schemas.json format of a `sig` member. Used by signature verification.
    public static func sigFormatValid(_ v: JSON?) -> Bool {
        guard let s = v, s.objectValue != nil, s["alg"]?.stringValue == "ed25519",
              let k = s["key"]?.stringValue, isKey(k),
              let val = s["value"]?.stringValue, val.utf8.count == 86, val.utf8.allSatisfy(isB64) else { return false }
        return true
    }

    static func wallet(_ w: JSON) throws {
        let w = try object(w, "wallets")
        try string(w, "network", isNetwork)
        try string(w, "address", isAddress)
        try string(w, "adapter", isText)
    }

    // MARK: per-type validation

    static func identity(_ d: JSON) throws {
        try header(d, "aezero/identity")
        try string(d, "id", isKey)
        guard let seq = d["seq"]?.intValue, seq >= 0 else { throw Invalid(field: "seq") }
        try string(d, "created", isTime)
        guard let op = d["operator"] else { throw Invalid(field: "operator") }
        if !op.isNull { guard let s = op.stringValue, isKey(s) else { throw Invalid(field: "operator") } }
        try array(d, "wallets", max: 256, wallet)
        try sig(d["sig"], required: true)
    }

    static func policy(_ d: JSON) throws {
        try header(d, "aezero/policy")
        try string(d, "agent", isKey)
        try string(d, "issued", isTime)
        try string(d, "expires", isTime)
        guard d["mainnet"]?.boolValue != nil else { throw Invalid(field: "mainnet") }
        try array(d, "networks", max: 256) { guard let s = $0.stringValue, isNetwork(s) else { throw Invalid(field: "networks") } }
        try array(d, "limits", max: 256) { l in
            let l = try object(l, "limits")
            try string(l, "network", isNetwork)
            try string(l, "asset", isAsset)
            try string(l, "maxPerPayment", isAmount)
            try string(l, "maxPerPeriod", isAmount)
            guard let ps = l["periodSeconds"]?.intValue, ps >= 1 else { throw Invalid(field: "periodSeconds") }
            try string(l, "approvalAbove", isAmount, required: false)
        }
        try array(d, "payees", max: 256) { guard let s = $0.stringValue, s == "*" || isAddress(s) else { throw Invalid(field: "payees") } }
        try sig(d["sig"], required: true)
    }

    static func intent(_ d: JSON) throws {
        try header(d, "aezero/intent")
        try string(d, "id", isId)
        try string(d, "agent", isKey)
        try string(d, "request", isDigestString)
        try string(d, "network", isNetwork)
        try string(d, "asset", isAsset)
        try string(d, "amount", isAmount)
        try string(d, "payTo", isAddress)
        try string(d, "created", isTime)
        try sig(d["sig"], required: true)
    }

    static func approval(_ d: JSON) throws {
        try header(d, "aezero/approval")
        try string(d, "intent", isDigestString)
        try string(d, "expires", isTime)
        try sig(d["sig"], required: true)
    }

    static func request(_ d: JSON) throws {
        try header(d, "aezero/request")
        try string(d, "id", isId)
        try string(d, "network", isNetwork)
        try string(d, "asset", isAsset)
        try string(d, "amount", isAmount)
        try string(d, "payTo", isAddress)
        try string(d, "expires", isTime)
        try string(d, "memo", isText, required: false)
        try string(d, "payee", isKey, required: false)
        try sig(d["sig"], required: false)
    }

    static func receipt(_ d: JSON) throws {
        try header(d, "aezero/receipt")
        try string(d, "request", isDigestString)
        try string(d, "payer", isKey)
        let st = try object(d["settlement"], "settlement")
        try string(st, "network", isNetwork)
        try string(st, "tx", isAddress, required: false)
        try string(st, "from", isAddress, required: false)
        try string(st, "nonce", isAddress, required: false)
        try string(d, "created", isTime)
        try sig(d["sig"], required: true)
    }

    static func operatorRequest(_ d: JSON) throws {
        try header(d, "aezero/operator-request")
        guard let kind = d["kind"]?.stringValue else { throw Invalid(field: "kind") }
        try string(d, "agent", isKey)
        try string(d, "created", isTime)
        try sig(d["sig"], required: true)
        // Properties are validated whenever present, whatever the kind (schemas.json "properties").
        if let i = d["intent"] { try intent(i) }
        try array(d, "reasons", max: 16, required: false) { guard let s = $0.stringValue, isText(s) else { throw Invalid(field: "reasons") } }
        try string(d, "network", isNetwork, required: false)
        try string(d, "asset", isAsset, required: false)
        try string(d, "address", isAddress, required: false)
        try string(d, "amount", isAmount, required: false)
        try string(d, "reason", isText, required: false)
        if let dr = d["draft"] { _ = try object(dr, "draft") }
        try array(d, "wallets", max: 256, required: false, wallet)
        // The kind decides which extra fields are required (schemas.json "oneOf").
        let required: [String]
        switch kind {
        case "approval": required = ["intent", "reasons"]
        case "funding": required = ["network", "asset", "address", "amount", "reason"]
        case "mandate": required = ["draft", "wallets"]
        default: throw Invalid(field: "kind")
        }
        for k in required where d[k] == nil { throw Invalid(field: k) }
    }

    // MARK: public entry points

    /// Validates a parsed document of any known type. Throws `AEZError("INVALID_DOCUMENT")`.
    public static func validate(_ doc: JSON, expectedType: String? = nil) throws {
        guard doc.objectValue != nil, let type = doc["type"]?.stringValue else {
            throw AEZError("INVALID_DOCUMENT", "not an aezero document")
        }
        guard knownTypes.contains(type) else { throw AEZError("INVALID_DOCUMENT", "unknown type") }
        if let e = expectedType, e != type { throw AEZError("INVALID_DOCUMENT", "expected \(e)") }
        guard doc["v"]?.intValue == 1 else { throw AEZError("INVALID_DOCUMENT", "unsupported version") }
        do {
            switch type {
            case "aezero/identity": try identity(doc)
            case "aezero/policy": try policy(doc)
            case "aezero/intent": try intent(doc)
            case "aezero/approval": try approval(doc)
            case "aezero/request": try request(doc)
            case "aezero/receipt": try receipt(doc)
            case "aezero/operator-request": try operatorRequest(doc)
            default: throw Invalid(field: "type")
            }
        } catch let e as Invalid {
            throw AEZError("INVALID_DOCUMENT", "invalid field \(e.field)")
        }
    }

    public static func isValid(_ doc: JSON, _ type: String) -> Bool { (try? validate(doc, expectedType: type)) != nil }

    /// Parses raw text strictly (SPEC 1.1) and validates it. This is the "parse" stage of SPEC 9.
    public static func parse(_ data: Data, expectedType: String? = nil) throws -> JSON {
        let doc: JSON
        do { doc = try JSON.parse(data) } catch { throw AEZError("INVALID_DOCUMENT", "\(error)") }
        try validate(doc, expectedType: expectedType)
        return doc
    }

    /// The "signature" stage of SPEC 9: checks the signature with the key the document type requires
    /// (1.3). `operatorKey` is needed for policies and approvals; without it, only `sig.key` is used.
    public static func verifySignature(_ doc: JSON, operatorKey: String? = nil) -> Bool {
        switch doc["type"]?.stringValue {
        case "aezero/identity": return str(doc, "id").map { verifySig(doc, expectedKey: $0) } ?? false
        case "aezero/intent", "aezero/operator-request":
            guard let a = str(doc, "agent"), verifySig(doc, expectedKey: a) else { return false }
            if let i = doc["intent"] { return str(i, "agent") == a && verifySig(i, expectedKey: a) }
            return true
        case "aezero/receipt": return str(doc, "payer").map { verifySig(doc, expectedKey: $0) } ?? false
        case "aezero/policy", "aezero/approval":
            return verifySig(doc, expectedKey: operatorKey ?? str(doc["sig"], "key"))
        case "aezero/request":
            // 4.1: payee and sig together or not at all; if present, sig valid for payee.
            let hasPayee = doc["payee"] != nil, hasSig = doc["sig"] != nil
            if !hasPayee && !hasSig { return true }
            guard hasPayee, hasSig, let p = str(doc, "payee") else { return false }
            return verifySig(doc, expectedKey: p)
        default: return false
        }
    }
}

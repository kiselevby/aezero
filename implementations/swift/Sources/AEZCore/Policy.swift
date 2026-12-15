import Foundation

public struct Decision: Equatable {
    public let decision: String // allow | approval-required | deny
    public let reasons: [String]
    public static let allow = Decision(decision: "allow", reasons: [])
    static func deny(_ r: String) -> Decision { Decision(decision: "deny", reasons: [r]) }
    static func approval(_ r: String) -> Decision { Decision(decision: "approval-required", reasons: [r]) }
    public var json: JSON { .obj(["decision": .string(decision), "reasons": .array(reasons.map { .string($0) })]) }
}

func isType(_ doc: JSON, _ type: String) -> Bool {
    doc["type"]?.stringValue == type && doc["v"]?.intValue == 1
}

func str(_ doc: JSON?, _ k: String) -> String? { doc?[k]?.stringValue }

/// Field-format checks for an intent (schemas.json).
func intentWellFormed(_ i: JSON) -> Bool {
    guard isType(i, "aezero/intent"),
          let id = str(i, "id"), id.count >= 22, B64URLchars(id),
          str(i, "agent") != nil, let r = str(i, "request"), isDigest(r),
          str(i, "network") != nil, str(i, "asset") != nil, str(i, "payTo") != nil,
          let a = str(i, "amount"), Amount.isValid(a),
          let c = str(i, "created"), Timestamp.parse(c) != nil else { return false }
    return true
}

func B64URLchars(_ s: String) -> Bool { s.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") } }

/// Validates a policy document's structure. Signature and agent checks are separate.
func policyWellFormed(_ p: JSON) -> Bool {
    guard isType(p, "aezero/policy"), str(p, "agent") != nil,
          let iss = str(p, "issued"), Timestamp.parse(iss) != nil,
          let exp = str(p, "expires"), Timestamp.parse(exp) != nil,
          p["mainnet"]?.boolValue != nil,
          let nets = p["networks"]?.arrayValue, nets.allSatisfy({ $0.stringValue != nil }),
          let payees = p["payees"]?.arrayValue, payees.allSatisfy({ $0.stringValue != nil }),
          let limits = p["limits"]?.arrayValue else { return false }
    for l in limits {
        guard str(l, "network") != nil, str(l, "asset") != nil,
              let a = str(l, "maxPerPayment"), Amount.isValid(a),
              let b = str(l, "maxPerPeriod"), Amount.isValid(b),
              let ps = l["periodSeconds"]?.intValue, ps >= 1 else { return false }
        if let ap = l["approvalAbove"] { guard let s = ap.stringValue, Amount.isValid(s) else { return false } }
    }
    return true
}

/// Checks that a policy is valid for the identity at `now` (5.3 step 1).
public func policyValid(_ policy: JSON?, identity: JSON, now: Timestamp) -> Bool {
    guard let p = policy, policyWellFormed(p),
          let op = str(identity, "operator"), verifySig(p, expectedKey: op),
          str(p, "agent") == str(identity, "id"),
          let iss = Timestamp.parse(str(p, "issued")!), let exp = Timestamp.parse(str(p, "expires")!),
          iss <= now, now <= exp else { return false }
    return true
}

/// Ledger helpers (SPEC 7).
public enum LedgerView {
    /// Intent ids that have been resolved (a later `payment` or `aborted` entry).
    static func resolvedIntentIds(_ ledger: [JSON]) -> Set<String> {
        var s = Set<String>()
        for e in ledger where ["payment", "aborted"].contains(str(e, "kind") ?? "") {
            if let id = str(e["intent"], "id") { s.insert(id) }
        }
        return s
    }

    /// Unresolved `pending` entries.
    public static func unresolvedPending(_ ledger: [JSON]) -> [JSON] {
        let resolved = resolvedIntentIds(ledger)
        return ledger.filter { e in
            guard str(e, "kind") == "pending" else { return false }
            guard let id = str(e["intent"], "id") else { return true }
            return !resolved.contains(id)
        }
    }

    /// Sum of `payment` and unresolved `pending` amounts for network/asset with `at` after `since`.
    public static func spent(_ ledger: [JSON], network: String, asset: String, since: Timestamp) -> String {
        var total = "0"
        let counted = ledger.filter { str($0, "kind") == "payment" } + unresolvedPending(ledger)
        for e in counted {
            guard let i = e["intent"], str(i, "network") == network, str(i, "asset") == asset else { continue }
            // An unreadable time counts (fail safe).
            if let at = str(e, "at"), let t = Timestamp.parse(at), !(since < t) { continue }
            if let a = str(i, "amount"), Amount.isValid(a) { total = Amount.add(total, a) }
        }
        return total
    }
}

/// Policy evaluation, SPEC 5.3. `testnets` lists the networks classified as testnet;
/// every other network is mainnet (4.2: unknown classification is mainnet).
public func evaluate(identity: JSON, policy: JSON?, intent: JSON, ledger: [JSON], now: Timestamp,
                     testnets: Set<String>) -> Decision {
    // 0. intent signature and agent
    guard let agentId = str(identity, "id"), intentWellFormed(intent),
          verifySig(intent, expectedKey: agentId), str(intent, "agent") == agentId
    else { return .deny("INVALID_INTENT") }
    // 1. policy
    guard policyValid(policy, identity: identity, now: now), let p = policy else { return .deny("NO_POLICY") }
    let network = str(intent, "network")!, asset = str(intent, "asset")!, amount = str(intent, "amount")!
    let payTo = str(intent, "payTo")!
    // 2. mainnet
    if !testnets.contains(network), p["mainnet"]?.boolValue != true { return .deny("MAINNET_DISABLED") }
    // 3. network
    let nets = p["networks"]!.arrayValue!.compactMap { $0.stringValue }
    if !nets.contains(network) { return .deny("NETWORK_NOT_ALLOWED") }
    // 4. limits entry (first match)
    guard let limit = p["limits"]!.arrayValue!.first(where: { str($0, "network") == network && str($0, "asset") == asset })
    else { return .deny("ASSET_NOT_ALLOWED") }
    // 5. per payment
    if Amount.compare(amount, str(limit, "maxPerPayment")!) > 0 { return .deny("OVER_PAYMENT_LIMIT") }
    // 6. per period
    let since = now.adding(seconds: -limit["periodSeconds"]!.intValue!)
    let spent = LedgerView.spent(ledger, network: network, asset: asset, since: since)
    if Amount.compare(Amount.add(spent, amount), str(limit, "maxPerPeriod")!) > 0 { return .deny("OVER_PERIOD_LIMIT") }
    // 7. payees
    let payees = p["payees"]!.arrayValue!.compactMap { $0.stringValue }
    if payees != ["*"], !payees.contains(payTo) { return .approval("PAYEE_NOT_ALLOWED") }
    // 8. approval threshold
    if let above = str(limit, "approvalAbove"), Amount.compare(amount, above) > 0 { return .approval("OVER_APPROVAL_THRESHOLD") }
    return .allow
}

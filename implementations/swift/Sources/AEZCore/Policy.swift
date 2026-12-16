import Foundation

public struct Decision: Equatable {
    public let decision: String // allow | approval-required | deny
    public let reasons: [String]
    public static let allow = Decision(decision: "allow", reasons: [])
    static func deny(_ r: String) -> Decision { Decision(decision: "deny", reasons: [r]) }
    public var json: JSON { .obj(["decision": .string(decision), "reasons": .array(reasons.map { .string($0) })]) }
}

func isType(_ doc: JSON, _ type: String) -> Bool {
    doc["type"]?.stringValue == type && doc["v"]?.intValue == 1
}

func str(_ doc: JSON?, _ k: String) -> String? { doc?[k]?.stringValue }

/// Checks that a mandate is schema-valid, signed by the identity's operator, for this agent, and that
/// `now` is in `[issued, expires)` (SPEC 3.3 step 1, 1.5).
public func policyValid(_ policy: JSON?, identity: JSON, now: Timestamp) -> Bool {
    guard let p = policy, policySignedForAgent(p, identity: identity),
          let iss = Timestamp.parse(str(p, "issued")!), let exp = Timestamp.parse(str(p, "expires")!),
          iss <= now, now < exp else { return false }
    return true
}

/// Schema-valid, signed by the identity's (non-null) operator, and naming this agent. Time is not checked.
public func policySignedForAgent(_ p: JSON, identity: JSON) -> Bool {
    guard Schema.isValid(p, "aezero/policy"), let op = str(identity, "operator"), verifySig(p, expectedKey: op),
          str(p, "agent") == str(identity, "id") else { return false }
    return true
}

/// A fee as recorded in the ledger: `{ asset, amount }`, optionally with `network`.
public struct Fee {
    public let network: String?
    public let asset: String
    public let amount: String

    public init(network: String?, asset: String, amount: String) { self.network = network; self.asset = asset; self.amount = amount }

    public init?(_ v: JSON?) {
        guard let v = v, let a = str(v, "asset"), let n = str(v, "amount"), Amount.isValid(n) else { return nil }
        network = str(v, "network"); asset = a; amount = n
    }
}

/// Ledger helpers (SPEC 3.5).
public enum LedgerView {
    /// Unresolved `pending` entries: no later `payment` or `aborted` entry has the same `intent.id`.
    /// A `pending` entry without an intent id can never be resolved and stays unresolved.
    public static func unresolvedPending(_ ledger: [JSON]) -> [JSON] {
        var resolvedAfter: [String: Int] = [:] // intent id -> index of the last resolving entry
        for (n, e) in ledger.enumerated() where ["payment", "aborted"].contains(str(e, "kind") ?? "") {
            if let id = str(e["intent"], "id") { resolvedAfter[id] = n }
        }
        return ledger.enumerated().filter { n, e in
            guard str(e, "kind") == "pending" else { return false }
            guard let id = str(e["intent"], "id"), let r = resolvedAfter[id] else { return true }
            return r < n
        }.map { $0.1 }
    }

    /// True if the entry's time is after `since`. An unreadable time counts (fail safe).
    static func inWindow(_ e: JSON, since: Timestamp) -> Bool {
        guard let at = str(e, "at"), let t = Timestamp.parse(at) else { return true }
        return since < t
    }

    /// `spent` of SPEC 3.3 step 6: amounts and fees of spending entries (3.5) for `network` and `asset`
    /// with `at` after `since`. Spending entries: `payment`, unresolved `pending`, and `fee` entries;
    /// fees recorded on `payment`, `pending` and `received` entries also count.
    public static func spent(_ ledger: [JSON], network: String, asset: String, since: Timestamp) -> String {
        var total = "0"
        func add(_ a: String?) { if let a = a, Amount.isValid(a) { total = Amount.add(total, a) } }
        func addFee(_ f: Fee?, defaultNetwork: String?) {
            guard let f = f, (f.network ?? defaultNetwork) == network, f.asset == asset else { return }
            add(f.amount)
        }
        let pending = unresolvedPending(ledger)
        for e in pending where inWindow(e, since: since) {
            let i = e["intent"]
            if str(i, "network") == network, str(i, "asset") == asset { add(str(i, "amount")) }
            addFee(Fee(e["fee"]), defaultNetwork: str(i, "network"))
        }
        for e in ledger where inWindow(e, since: since) {
            switch str(e, "kind") {
            case "payment":
                let i = e["intent"]
                if str(i, "network") == network, str(i, "asset") == asset { add(str(i, "amount")) }
                addFee(Fee(e["fee"]), defaultNetwork: str(i, "network"))
            case "fee":
                if str(e, "network") == network, str(e, "asset") == asset { add(str(e, "amount")) }
            case "received":
                addFee(Fee(e["fee"]), defaultNetwork: str(e, "network"))
            default: break
            }
        }
        return total
    }
}

/// The limits entry for a network and asset: the first match (SPEC 3.2).
public func limitEntry(_ policy: JSON, network: String, asset: String) -> JSON? {
    policy["limits"]?.arrayValue?.first { str($0, "network") == network && str($0, "asset") == asset }
}

/// Mandate evaluation, SPEC 3.3. `testnets` lists the networks classified as testnet; every other
/// network is mainnet (1.5). `isolated` is true only when the signer's isolation is verified (3.6).
public func evaluate(identity: JSON, policy: JSON?, intent: JSON, ledger: [JSON], now: Timestamp,
                     testnets: Set<String>, isolated: Bool) -> Decision {
    // 0. intent schema, signature and agent
    guard let agentId = str(identity, "id"), Schema.isValid(intent, "aezero/intent"),
          verifySig(intent, expectedKey: agentId), str(intent, "agent") == agentId
    else { return .deny("INVALID_INTENT") }
    // 1. mandate
    guard policyValid(policy, identity: identity, now: now), let p = policy else { return .deny("NO_POLICY") }
    let network = str(intent, "network")!, asset = str(intent, "asset")!, amount = str(intent, "amount")!
    let payTo = str(intent, "payTo")!
    // 2. mainnet: needs both the mandate flag and verified isolation
    if !testnets.contains(network), p["mainnet"]?.boolValue != true || !isolated { return .deny("MAINNET_DISABLED") }
    // 3. network
    let nets = p["networks"]!.arrayValue!.compactMap { $0.stringValue }
    if !nets.contains(network) { return .deny("NETWORK_NOT_ALLOWED") }
    // 4. limits entry (first match)
    guard let limit = limitEntry(p, network: network, asset: asset) else { return .deny("ASSET_NOT_ALLOWED") }
    // 5. per payment
    if Amount.compare(amount, str(limit, "maxPerPayment")!) > 0 { return .deny("OVER_PAYMENT_LIMIT") }
    // 6. per period
    let since = now.adding(seconds: -limit["periodSeconds"]!.intValue!)
    let spent = LedgerView.spent(ledger, network: network, asset: asset, since: since)
    if Amount.compare(Amount.add(spent, amount), str(limit, "maxPerPeriod")!) > 0 { return .deny("OVER_PERIOD_LIMIT") }
    // 7 and 8: every approval reason that applies, in order
    var reasons: [String] = []
    let payees = p["payees"]!.arrayValue!.compactMap { $0.stringValue }
    if payees != ["*"], !payees.contains(payTo) { reasons.append("PAYEE_NOT_ALLOWED") }
    if let above = str(limit, "approvalAbove"), Amount.compare(amount, above) > 0 { reasons.append("OVER_APPROVAL_THRESHOLD") }
    if !reasons.isEmpty { return Decision(decision: "approval-required", reasons: reasons) }
    return .allow
}

/// The fee rule of SPEC 3.2, checked after evaluation (4.4 `FEES_NOT_ALLOWED`).
///
/// `maxFee` is the adapter's maximum fee for the action, or nil / "0" when the action cannot pay a fee.
/// If it can, the mandate must have a limits entry for the fee's network and asset, and the fee (plus the
/// payment amount when it is in the same asset) must fit under both `maxPerPayment` and what remains of
/// `maxPerPeriod`. Returns true when the action is allowed.
public func feesAllowed(policy: JSON, ledger: [JSON], now: Timestamp, network: String, maxFee: Fee?,
                        paymentAsset: String?, paymentAmount: String?) -> Bool {
    guard let fee = maxFee, fee.amount != "0" else { return true }
    let feeNetwork = fee.network ?? network
    guard let limit = limitEntry(policy, network: feeNetwork, asset: fee.asset),
          let perPayment = str(limit, "maxPerPayment"), let perPeriod = str(limit, "maxPerPeriod"),
          let period = limit["periodSeconds"]?.intValue else { return false }
    var outflow = fee.amount
    if feeNetwork == network, paymentAsset == fee.asset, let a = paymentAmount { outflow = Amount.add(outflow, a) }
    if Amount.compare(outflow, perPayment) > 0 { return false }
    let spent = LedgerView.spent(ledger, network: feeNetwork, asset: fee.asset, since: now.adding(seconds: -period))
    return Amount.compare(Amount.add(spent, outflow), perPeriod) <= 0
}

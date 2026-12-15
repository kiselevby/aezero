import Foundation

/// Networks this implementation has a trusted adapter for, and their classification.
public let supportedTestnets: Set<String> = [SimNet.network]

public enum Agent {
    // MARK: wallet (SPEC 4.1)

    public static func createWallet(home: Home, statePath: String) throws -> JSON {
        try home.lock(); defer { home.unlock() }
        try home.checkPermissions()
        var id = try home.identity()
        let network = SimNet.network
        let kp: KeyPair
        if let w = home.wallet(id, network: network) {
            kp = try home.walletKey(network)
            guard str(w, "address") == SimNet.address(publicRaw: kp.publicRaw) else {
                throw AEZError("INVALID_IDENTITY", "wallet address does not match key")
            }
        } else {
            let (k, seed) = KeyPair.generate()
            try Home.writeSecret(home.walletKeyPath(network), seed)
            kp = k
            let w: JSON = .obj(["network": .string(network), "address": .string(SimNet.address(publicRaw: kp.publicRaw)),
                                "adapter": .string(SimNet.adapterName)])
            id = id.setting("wallets", .array((id["wallets"]?.arrayValue ?? []) + [w]))
                .setting("seq", .int(id["seq"]!.intValue! + 1))
            try home.saveIdentity(id)
        }
        let addr = SimNet.address(publicRaw: kp.publicRaw)
        let bal = try SimNet.load(statePath).balance(addr, "native")
        return .obj(["network": .string(network), "address": .string(addr), "adapter": .string(SimNet.adapterName),
                     "balance": .string(bal)])
    }

    // MARK: operator (SPEC 3.1)

    public static func setOperator(home: Home, operatorKey: String) throws -> JSON {
        guard publicKey(fromId: operatorKey) != nil else { throw AEZError("INVALID_KEY", "not an aez:ed25519 key") }
        try home.lock(); defer { home.unlock() }
        try home.checkPermissions()
        var id = try home.identity()
        if let cur = str(id, "operator") {
            if cur == operatorKey { return id }
            throw AEZError("OPERATOR_IMMUTABLE", "operator is already set; rotating it requires a new identity")
        }
        id = id.setting("operator", .string(operatorKey)).setting("seq", .int(id["seq"]!.intValue! + 1))
        try home.saveIdentity(id)
        return try home.identity()
    }

    public static func installPolicy(home: Home, policy: JSON, now: Timestamp) throws -> JSON {
        try home.lock(); defer { home.unlock() }
        try home.checkPermissions()
        let id = try home.identity()
        guard str(id, "operator") != nil else { throw AEZError("NO_OPERATOR", "identity has no operator") }
        guard policyWellFormed(policy), verifySig(policy, expectedKey: str(id, "operator")),
              str(policy, "agent") == str(id, "id")
        else { throw AEZError("INVALID_POLICY", "policy not signed by the operator for this agent") }
        try Home.writeAtomic(home.policyPath, Data((policy.canonical + "\n").utf8), mode: 0o644)
        return .obj(["installed": .bool(true), "digest": .string(digest(policy)),
                     "currentlyValid": .bool(policyValid(policy, identity: id, now: now))])
    }

    // MARK: request (SPEC 6.1)

    public static func makeRequest(home: Home, amount: String, ttl: Int64, memo: String?, now: Timestamp) throws -> JSON {
        guard Amount.isValid(amount) else { throw AEZError("INVALID_AMOUNT", "amount must be a decimal string") }
        guard ttl > 0 else { throw AEZError("INVALID_TTL", "ttl must be positive") }
        try home.lock(); defer { home.unlock() }
        try home.checkPermissions()
        let id = try home.identity()
        _ = try home.ledger()
        guard let w = home.wallet(id, network: SimNet.network), let payTo = str(w, "address") else {
            throw AEZError("NO_WALLET", "no wallet on \(SimNet.network)")
        }
        var doc: JSON = .obj([
            "type": .string("aezero/request"), "v": .int(1), "id": .string(randomId()),
            "network": .string(SimNet.network), "asset": .string("native"), "amount": .string(amount),
            "payTo": .string(payTo), "expires": .string(now.adding(seconds: ttl).string),
            "payee": .string(str(id, "id")!),
        ])
        if let m = memo { doc = doc.setting("memo", .string(m)) }
        let signed = try home.identityKey().sign(doc)
        try home.append(.obj(["at": .string(now.string), "kind": .string("issued"), "request": signed]))
        return signed
    }

    // MARK: input extraction (SPEC 2.3, 6.5)

    /// Accepts a bare request or a 402 body. Only the request document is taken from a 402 body.
    public static func extractRequest(_ input: JSON) throws -> JSON {
        if isType(input, "aezero/request") { return input }
        if let ext = input["extensions"]?["aezero"], let r = ext["request"] {
            guard ext["protocol"]?.stringValue == "aezero/1" else { throw AEZError("INVALID_REQUEST", "unsupported protocol") }
            return r
        }
        throw AEZError("INVALID_REQUEST", "no aezero request found")
    }

    static func requestWellFormed(_ r: JSON) -> Bool {
        guard isType(r, "aezero/request"), let id = str(r, "id"), id.count >= 22, id.count <= 128, B64URLchars(id),
              str(r, "network") != nil, str(r, "asset") != nil, let a = str(r, "amount"), Amount.isValid(a),
              let p = str(r, "payTo"), !p.isEmpty, let e = str(r, "expires"), Timestamp.parse(e) != nil else { return false }
        if let m = r["memo"], m.stringValue == nil { return false }
        return true
    }

    // MARK: reconciliation (SPEC 6.2)

    /// Resolves unresolved `pending` entries by looking up their reference from the agent's own address.
    static func reconcile(home: Home, identity: JSON, statePath: String, now: Timestamp) throws {
        let ledger = try home.ledger()
        for e in LedgerView.unresolvedPending(ledger) {
            guard let intent = e["intent"], let net = str(intent, "network"), supportedTestnets.contains(net),
                  let w = home.wallet(identity, network: net), let from = str(w, "address"),
                  let ref = str(intent, "request"), let iid = str(intent, "id") else { continue }
            if let (tx, _) = try SimNet.lookup(statePath: statePath, reference: ref, from: from) {
                let receipt = try makeReceipt(home: home, identity: identity, request: ref, network: net, tx: tx, now: now)
                try home.append(.obj(["at": .string(now.string), "kind": .string("payment"), "intent": intent,
                                      "settlement": .obj(["network": .string(net), "tx": .string(tx)]),
                                      "receipt": receipt]))
            } else {
                // aezsim lookups are final: nothing was transferred.
                try home.append(.obj(["at": .string(now.string), "kind": .string("aborted"),
                                      "intent": .obj(["id": .string(iid)]), "reason": .string("NOT_FOUND_ON_NETWORK")]))
            }
        }
    }

    static func makeReceipt(home: Home, identity: JSON, request: String, network: String, tx: String, now: Timestamp) throws -> JSON {
        try home.identityKey().sign(.obj([
            "type": .string("aezero/receipt"), "v": .int(1), "request": .string(request),
            "payer": .string(str(identity, "id")!),
            "settlement": .obj(["network": .string(network), "tx": .string(tx)]), "created": .string(now.string),
        ]))
    }

    // MARK: pay (SPEC 6.2)

    static func refused(_ code: String) -> JSON { .obj(["status": .string("refused"), "reasons": .array([.string(code)])]) }

    public static func pay(home: Home, statePath: String, input: JSON, now: Timestamp) -> JSON {
        do {
            try home.lock()
        } catch let e as AEZError { return refused(e.code) } catch { return refused("CORRUPTED_STATE") }
        defer { home.unlock() }
        do {
            // Local state first: fail closed.
            try home.checkPermissions()
            let identity = try home.identity()
            _ = try home.ledger()
            let policy: JSON?
            do { policy = try home.policy() } catch { throw AEZError("CORRUPTED_STATE", "policy unreadable") }

            // 1. Validate the request.
            let request = try extractRequest(input)
            guard requestWellFormed(request) else { return refused("INVALID_REQUEST") }
            if let payee = str(request, "payee") {
                if !verifySig(request, expectedKey: payee) { return refused("INVALID_REQUEST_SIGNATURE") }
            } else if request["payee"] != nil || request["sig"] != nil {
                return refused("INVALID_REQUEST_SIGNATURE")
            }
            if Timestamp.parse(str(request, "expires")!)! < now { return refused("REQUEST_EXPIRED") }

            // Resolve earlier interrupted payments before looking at this one.
            try reconcile(home: home, identity: identity, statePath: statePath, now: now)
            let ledger = try home.ledger()
            let rd = digest(request)
            if ledger.contains(where: { str($0, "kind") == "payment" && str($0["intent"], "request") == rd }) {
                return refused("DUPLICATE_PAYMENT")
            }
            if LedgerView.unresolvedPending(ledger).contains(where: { str($0["intent"], "request") == rd }) {
                return refused("PAYMENT_PENDING")
            }

            // 2. Network.
            let network = str(request, "network")!
            guard supportedTestnets.contains(network) else { return refused("NO_ADAPTER") }
            guard let w = home.wallet(identity, network: network), let from = str(w, "address") else { return refused("NO_WALLET") }
            let wkey = try home.walletKey(network)
            guard SimNet.address(publicRaw: wkey.publicRaw) == from else { return refused("INVALID_IDENTITY") }

            // 3. Intent and evaluation.
            let intent = try home.identityKey().sign(.obj([
                "type": .string("aezero/intent"), "v": .int(1), "id": .string(randomId()),
                "agent": .string(str(identity, "id")!), "request": .string(rd), "network": .string(network),
                "asset": .string(str(request, "asset")!), "amount": .string(str(request, "amount")!),
                "payTo": .string(str(request, "payTo")!), "created": .string(now.string),
            ]))
            let d = evaluate(identity: identity, policy: policy, intent: intent, ledger: ledger, now: now,
                             testnets: supportedTestnets)
            let reasons = JSON.array(d.reasons.map { .string($0) })
            if d.decision == "deny" { return .obj(["status": .string("deny"), "reasons": reasons]) }
            if d.decision == "approval-required" {
                return .obj(["status": .string("approval-required"), "reasons": reasons,
                             "approvalRequest": .obj(["type": .string("aezero/approval-request"), "v": .int(1),
                                                      "intent": intent, "reasons": reasons])])
            }

            // Balance check: ask for funds instead of paying.
            let asset = str(request, "asset")!, amount = str(request, "amount")!
            let bal = try SimNet.load(statePath).balance(from, asset)
            if Amount.compare(bal, amount) < 0 {
                let fr = try home.identityKey().sign(.obj([
                    "type": .string("aezero/funding-request"), "v": .int(1), "agent": .string(str(identity, "id")!),
                    "network": .string(network), "asset": .string(asset), "address": .string(from),
                    "amount": .string(Amount.sub(amount, bal)), "reason": .string("Payment for request " + rd),
                    "created": .string(now.string),
                ]))
                return .obj(["status": .string("funding-required"), "reasons": .array([.string("INSUFFICIENT_FUNDS")]),
                             "fundingRequest": fr])
            }

            // 4. Pending first, then transfer.
            try home.append(.obj(["at": .string(now.string), "kind": .string("pending"), "intent": intent]))
            if ProcessInfo.processInfo.environment["AEZERO_TEST_CRASH"] == "before-transfer" { exit(70) }
            let tx: String
            do {
                tx = try SimNet.transfer(statePath: statePath, wallet: wkey, to: str(request, "payTo")!, asset: asset,
                                         amount: amount, reference: rd)
            } catch let f as SimNet.Failure where f != .unreadableState {
                try home.append(.obj(["at": .string(now.string), "kind": .string("aborted"),
                                      "intent": .obj(["id": intent["id"]!]), "reason": .string("\(f)")]))
                return .obj(["status": .string("aborted"), "reasons": .array([.string("NOT_TRANSFERRED")])])
            } catch {
                return .obj(["status": .string("unresolved"), "reasons": .array([.string("OUTCOME_UNKNOWN")])])
            }
            if ProcessInfo.processInfo.environment["AEZERO_TEST_CRASH"] == "after-transfer" { exit(70) }

            // 5. Payment entry and receipt.
            let receipt = try makeReceipt(home: home, identity: identity, request: rd, network: network, tx: tx, now: now)
            try home.append(.obj(["at": .string(now.string), "kind": .string("payment"), "intent": intent,
                                  "settlement": .obj(["network": .string(network), "tx": .string(tx)]),
                                  "receipt": receipt]))
            return .obj(["status": .string("paid"), "receipt": receipt])
        } catch let e as AEZError {
            return refused(e.code)
        } catch {
            return refused("CORRUPTED_STATE")
        }
    }

    // MARK: verify (SPEC 6.4)

    static func fail(_ code: String) -> JSON { .obj(["ok": .bool(false), "code": .string(code)]) }

    public static func verify(home: Home, statePath: String, receipt: JSON, now: Timestamp) -> JSON {
        do { try home.lock() } catch let e as AEZError { return fail(e.code) } catch { return fail("CORRUPTED_STATE") }
        defer { home.unlock() }
        do {
            try home.checkPermissions()
            _ = try home.identity()
            let ledger = try home.ledger()
            guard isType(receipt, "aezero/receipt"), let rd = str(receipt, "request"), isDigest(rd),
                  let payer = str(receipt, "payer"), let net = str(receipt["settlement"], "network"),
                  let tx = str(receipt["settlement"], "tx"), let c = str(receipt, "created"), Timestamp.parse(c) != nil
            else { return fail("INVALID_RECEIPT") }
            // 1. signature by payer
            guard verifySig(receipt, expectedKey: payer) else { return fail("INVALID_RECEIPT_SIGNATURE") }
            // 2. a request this payee issued, on the same network
            guard let issued = ledger.first(where: { str($0, "kind") == "issued" && $0["request"].map(digest) == rd }),
                  let req = issued["request"] else { return fail("UNKNOWN_REQUEST") }
            guard str(req, "network") == net else { return fail("NETWORK_MISMATCH") }
            guard supportedTestnets.contains(net) else { return fail("NO_ADAPTER") }
            // 3. on-network confirmation
            guard let rec = try SimNet.confirm(statePath: statePath, tx: tx) else { return fail("TX_NOT_FOUND") }
            guard str(rec, "to") == str(req, "payTo"), str(rec, "asset") == str(req, "asset") else {
                return fail("SETTLEMENT_MISMATCH")
            }
            guard let amt = str(rec, "amount"), Amount.isValid(amt), Amount.compare(amt, str(req, "amount")!) >= 0 else {
                return fail("UNDERPAID")
            }
            // 4. reference binding
            guard str(rec, "reference") == rd else { return fail("REFERENCE_MISMATCH") }
            // 5. replay protection
            if ledger.contains(where: { str($0, "kind") == "received" && (str($0, "request") == rd || str($0, "tx") == tx) }) {
                return fail("REPLAYED")
            }
            try home.append(.obj(["at": .string(now.string), "kind": .string("received"), "request": .string(rd),
                                  "tx": .string(tx), "receipt": receipt]))
            return .obj(["ok": .bool(true)])
        } catch let e as AEZError {
            return fail(e.code)
        } catch {
            return fail("CORRUPTED_STATE")
        }
    }
}

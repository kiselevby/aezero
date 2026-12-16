import Foundation

/// Networks this implementation has an adapter for. Their classification is part of the code (the
/// signer's protected configuration, SPEC 1.5): all of them are testnets. Any other network is mainnet.
public let supportedTestnets: Set<String> = [SimNet.network]

/// This signer runs in the caller's own account and has no isolation mechanism, so its isolation is
/// never verified (SPEC 3.6). Evaluation therefore refuses every mainnet network.
public let isolationVerified = false

public enum Agent {
    static func line(_ now: Timestamp, _ kind: String, _ fields: KeyValuePairs<String, JSON>) -> JSON {
        .object([("at", .string(now.string)), ("kind", .string(kind))] + fields.map { ($0.key, $0.value) })
    }

    // MARK: status (SPEC 3.6 verification report)

    public static func status(home: Home, now: Timestamp) throws -> JSON {
        try home.lock(); defer { home.unlock() }
        let (identity, ledger, policy) = try home.loadState(now: now)
        var mandate: JSON = .null
        if let p = policy {
            mandate = .obj(["digest": .string(digest(p)), "issued": p["issued"] ?? .null, "expires": p["expires"] ?? .null,
                            "currentlyValid": .bool(policyValid(p, identity: identity, now: now))])
        }
        return .obj([
            "id": identity["id"]!, "operator": identity["operator"] ?? .null,
            // SPEC 3.6: isolation is reported together with the authority summary (identity, operator, mandate).
            "isolation": .string(isolationVerified ? "verified" : "unverified"),
            "clock": .string("caller-supplied --now accepted (test hook of an unisolated signer)"),
            "isolationChecks": .obj([
                "separateIdentity": .bool(false), "stateNotWritableByCaller": .bool(false),
                "clockNotSettableByCaller": .bool(false),
            ]),
            "networks": .object(supportedTestnets.sorted().map { ($0, .string("testnet")) }),
            "mandate": mandate,
            "ledgerEntries": .int(Int64(ledger.count)),
            "unresolvedPending": .int(Int64(LedgerView.unresolvedPending(ledger).count)),
        ])
    }

    // MARK: wallet (SPEC 2.2)

    public static func createWallet(home: Home, statePath: String, now: Timestamp) throws -> JSON {
        try home.lock(); defer { home.unlock() }
        var (id, _, _) = try home.loadState(now: now)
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

    // MARK: operator (SPEC 2.1)

    public static func setOperator(home: Home, operatorKey: String, now: Timestamp) throws -> JSON {
        guard Schema.isKey(operatorKey), publicKey(fromId: operatorKey) != nil else {
            throw AEZError("INVALID_KEY", "not an aez:ed25519 key")
        }
        try home.lock(); defer { home.unlock() }
        var (id, _, _) = try home.loadState(now: now)
        if let cur = str(id, "operator") {
            if cur == operatorKey { return id }
            throw AEZError("OPERATOR_IMMUTABLE", "operator is already set; rotating it requires a new identity")
        }
        id = id.setting("operator", .string(operatorKey)).setting("seq", .int(id["seq"]!.intValue! + 1))
        try home.saveIdentity(id)
        return try home.identity()
    }

    // MARK: mandate installation (SPEC 3.2)

    /// SPEC 3.2: `INVALID_POLICY` unless schema-valid, signed by the identity's operator, for this agent and
    /// current (`now` in `[issued, expires)`); `STALE_MANDATE` unless its `issued` is later than that of the
    /// installed mandate, expired or not.
    public static func installPolicy(home: Home, policy: JSON, now: Timestamp) throws -> JSON {
        try home.lock(); defer { home.unlock() }
        let (id, _, current) = try home.loadState(now: now)
        guard str(id, "operator") != nil else { throw AEZError("NO_OPERATOR", "identity has no operator") }
        guard policySignedForAgent(policy, identity: id) else {
            throw AEZError("INVALID_POLICY", "mandate not signed by the operator for this agent")
        }
        guard policyValid(policy, identity: id, now: now) else {
            throw AEZError("INVALID_POLICY", "mandate is not current")
        }
        if let cur = current {
            guard let curIssued = str(cur, "issued").flatMap(Timestamp.parse) else {
                throw AEZError("CORRUPTED_STATE", "installed mandate unreadable")
            }
            guard curIssued < Timestamp.parse(str(policy, "issued")!)! else {
                throw AEZError("STALE_MANDATE", "mandate is not newer than the installed one")
            }
        }
        try Home.writeAtomic(home.policyPath, Data((policy.canonical + "\n").utf8), mode: 0o644)
        return .obj(["installed": .bool(true), "digest": .string(digest(policy)), "currentlyValid": .bool(true)])
    }

    // MARK: operator requests (SPEC 3.4)

    static func operatorRequest(home: Home, identity: JSON, kind: String, fields: [(String, JSON)], now: Timestamp) throws -> JSON {
        let doc = JSON.object([("type", .string("aezero/operator-request")), ("v", .int(1)), ("kind", .string(kind)),
                               ("agent", identity["id"]!)] + fields + [("created", .string(now.string))])
        let signed = try home.identityKey().sign(doc)
        try Schema.validate(signed, expectedType: "aezero/operator-request")
        return signed
    }

    /// Kind `mandate`: proposes a mandate for the operator to review and sign. `draft` holds the mandate
    /// fields without `type`, `v` and `sig`; `draft.agent`, when present, must equal this identity (3.4).
    public static func mandateRequest(home: Home, draft: JSON, now: Timestamp) throws -> JSON {
        guard case let .object(fields) = draft else { throw AEZError("INVALID_DRAFT", "draft must be an object") }
        try home.lock(); defer { home.unlock() }
        let (id, _, _) = try home.loadState(now: now)
        let d = JSON.object(fields.filter { !["type", "v", "sig"].contains($0.0) })
        if let a = d["agent"] { guard a.stringValue == str(id, "id") else { throw AEZError("INVALID_DRAFT", "draft names another agent") } }
        return try operatorRequest(home: home, identity: id, kind: "mandate",
                                   fields: [("draft", d), ("wallets", id["wallets"] ?? .array([]))], now: now)
    }

    // MARK: payment terms (SPEC 4.1)

    public static func makeRequest(home: Home, amount: String, ttl: Int64, memo: String?, now: Timestamp) throws -> JSON {
        guard Schema.isAmount(amount) else { throw AEZError("INVALID_AMOUNT", "amount must be a decimal string") }
        guard ttl > 0 else { throw AEZError("INVALID_TTL", "ttl must be positive") }
        if let m = memo, !Schema.isText(m) { throw AEZError("INVALID_MEMO", "memo must be 1 to 2048 characters") }
        try home.lock(); defer { home.unlock() }
        let (id, _, _) = try home.loadState(now: now)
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
        try home.append(line(now, "issued", ["request": signed]))
        return signed
    }

    // MARK: reconciliation (SPEC 4.4)

    /// Resolves unresolved `pending` entries by looking up their reference from the agent's own address.
    static func reconcile(home: Home, identity: JSON, statePath: String, now: Timestamp) throws {
        let ledger = try home.ledger()
        for e in LedgerView.unresolvedPending(ledger) {
            guard let intent = e["intent"], let net = str(intent, "network"), supportedTestnets.contains(net),
                  let w = home.wallet(identity, network: net), let from = str(w, "address"),
                  let ref = str(intent, "request"), let iid = str(intent, "id") else { continue }
            if let (tx, _) = try SimNet.lookup(statePath: statePath, reference: SimNet.reference(request: ref), from: from) {
                let receipt = try makeReceipt(home: home, identity: identity, request: ref, network: net, tx: tx, now: now)
                try home.append(line(now, "payment", ["intent": intent, "receipt": receipt, "fee": SimNet.noFee]))
            } else {
                // aezsim lookups are final: nothing was transferred.
                try home.append(line(now, "aborted", ["intent": .obj(["id": .string(iid)]),
                                                      "reason": .string("NOT_FOUND_ON_NETWORK")]))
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

    // MARK: pay (SPEC 4.4)

    static func refused(_ code: String) -> JSON { .obj(["status": .string("refused"), "reasons": .array([.string(code)])]) }

    /// Pays the payment terms in `input` (raw bytes of a plain `aezero/request` document).
    public static func pay(home: Home, statePath: String, input: Data, now: Timestamp) -> JSON {
        do {
            try home.lock()
        } catch let e as AEZError { return refused(e.code) } catch { return refused("CORRUPTED_STATE") }
        defer { home.unlock() }
        do {
            // Refusals in the order of the table in 4.4: local state first (fail closed).
            let (identity, _, policy) = try home.loadState(now: now)

            // 1. Validate the terms.
            let request: JSON
            do { request = try Schema.parse(input, expectedType: "aezero/request") } catch { return refused("INVALID_REQUEST") }
            if !Schema.verifySignature(request) { return refused("INVALID_REQUEST_SIGNATURE") }
            if !(now < Timestamp.parse(str(request, "expires")!)!) { return refused("REQUEST_EXPIRED") }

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

            // 2. Network: adapter and wallet.
            let network = str(request, "network")!
            guard supportedTestnets.contains(network) else { return refused("NO_ADAPTER") }
            guard let w = home.wallet(identity, network: network), let from = str(w, "address") else { return refused("NO_WALLET") }
            let wkey = try home.walletKey(network)
            guard SimNet.address(publicRaw: wkey.publicRaw) == from else { return refused("INVALID_IDENTITY") }

            // 3. Intent and evaluation.
            let asset = str(request, "asset")!, amount = str(request, "amount")!
            let intent = try home.identityKey().sign(.obj([
                "type": .string("aezero/intent"), "v": .int(1), "id": .string(randomId()),
                "agent": .string(str(identity, "id")!), "request": .string(rd), "network": .string(network),
                "asset": .string(asset), "amount": .string(amount),
                "payTo": .string(str(request, "payTo")!), "created": .string(now.string),
            ]))
            let d = evaluate(identity: identity, policy: policy, intent: intent, ledger: ledger, now: now,
                             testnets: supportedTestnets, isolated: isolationVerified)
            let reasons = JSON.array(d.reasons.map { .string($0) })
            if d.decision == "deny" { return .obj(["status": .string("deny"), "reasons": reasons]) }
            if d.decision == "approval-required" {
                let req = try operatorRequest(home: home, identity: identity, kind: "approval",
                                              fields: [("intent", intent), ("reasons", reasons)], now: now)
                return .obj(["status": .string("approval-required"), "reasons": reasons, "intent": intent,
                             "operatorRequest": req])
            }

            // After evaluation: fees under the mandate (3.2). aezsim reports no fee.
            guard feesAllowed(policy: policy, identity: identity, ledger: ledger, now: now, network: network,
                              maxFee: SimNet.maxFee, paymentAsset: asset, paymentAmount: amount)
            else { return refused("FEES_NOT_ALLOWED") }

            // Balance check: ask the operator for funds instead of paying.
            let bal = try SimNet.load(statePath).balance(from, asset)
            if Amount.compare(bal, amount) < 0 {
                let fr = try operatorRequest(home: home, identity: identity, kind: "funding", fields: [
                    ("network", .string(network)), ("asset", .string(asset)), ("address", .string(from)),
                    ("amount", .string(amount)), ("reason", .string("Balance \(bal) is below the payment amount for terms \(rd)")),
                ], now: now)
                return .obj(["status": .string("funding-required"), "reasons": .array([.string("INSUFFICIENT_FUNDS")]),
                             "operatorRequest": fr])
            }

            // 4. Pending first, then transfer.
            try home.append(line(now, "pending", ["intent": intent, "maxFee": SimNet.maxFeeJSON]))
            if ProcessInfo.processInfo.environment["AEZERO_TEST_CRASH"] == "before-transfer" { exit(70) }
            let tx: String
            do {
                tx = try SimNet.transfer(statePath: statePath, wallet: wkey, to: str(request, "payTo")!, asset: asset,
                                         amount: amount, reference: SimNet.reference(request: rd))
            } catch let f as SimNet.Failure where f != .unreadableState {
                try home.append(line(now, "aborted", ["intent": .obj(["id": intent["id"]!]), "reason": .string("\(f)")]))
                return .obj(["status": .string("aborted"), "reasons": .array([.string("NOT_TRANSFERRED")])])
            } catch {
                return .obj(["status": .string("unresolved"), "reasons": .array([.string("OUTCOME_UNKNOWN")])])
            }
            if ProcessInfo.processInfo.environment["AEZERO_TEST_CRASH"] == "after-transfer" { exit(70) }

            // 5. Payment entry with receipt and fee.
            let receipt = try makeReceipt(home: home, identity: identity, request: rd, network: network, tx: tx, now: now)
            try home.append(line(now, "payment", ["intent": intent, "receipt": receipt, "fee": SimNet.noFee]))
            return .obj(["status": .string("paid"), "receipt": receipt])
        } catch let e as AEZError {
            return refused(e.code)
        } catch {
            return refused("CORRUPTED_STATE")
        }
    }

    // MARK: verify (SPEC 4.6)

    /// `code` is the informative code of 4.6; `detail` says which check failed.
    static func fail(_ code: String, _ detail: String? = nil) -> JSON {
        .obj(["ok": .bool(false), "code": .string(code), "detail": .string(detail ?? code)])
    }

    public static func verify(home: Home, statePath: String, receipt input: Data, now: Timestamp) -> JSON {
        do { try home.lock() } catch let e as AEZError { return fail(e.code) } catch { return fail("CORRUPTED_STATE") }
        defer { home.unlock() }
        do {
            let (_, ledger, _) = try home.loadState(now: now)
            // 1. format and signature by payer
            let receipt: JSON
            do { receipt = try Schema.parse(input, expectedType: "aezero/receipt") } catch {
                return fail("INVALID_RECEIPT", "FORMAT")
            }
            guard Schema.verifySignature(receipt) else { return fail("INVALID_RECEIPT", "SIGNATURE") }
            let rd = str(receipt, "request")!, payer = str(receipt, "payer")!
            let settlement = receipt["settlement"]!, net = str(settlement, "network")!
            // 2. terms this payee issued, on the same network (expiry is not checked here)
            guard let issued = ledger.first(where: { str($0, "kind") == "issued" && $0["request"].map(digest) == rd }),
                  let req = issued["request"] else { return fail("UNKNOWN_REQUEST") }
            guard str(req, "network") == net else { return fail("UNKNOWN_REQUEST", "NETWORK_MISMATCH") }
            guard supportedTestnets.contains(net) else { return fail("NO_ADAPTER") }
            // 3. on-network confirmation by our own adapter
            guard let tx = str(settlement, "tx") else { return fail("NOT_SETTLED", "NO_TRANSACTION") }
            guard let rec = try SimNet.confirm(statePath: statePath, tx: tx) else { return fail("NOT_SETTLED", "TX_NOT_FOUND") }
            guard str(rec, "to") == str(req, "payTo"), str(rec, "asset") == str(req, "asset") else {
                return fail("NOT_SETTLED", "SETTLEMENT_MISMATCH")
            }
            guard let amt = str(rec, "amount"), Amount.isValid(amt), Amount.compare(amt, str(req, "amount")!) >= 0 else {
                return fail("NOT_SETTLED", "UNDERPAID")
            }
            // 4. reference: aezsim cannot bind the payer, so the payment is anonymous and the reference is the digest
            let reference = SimNet.reference(request: rd)
            guard str(rec, "reference") == reference else { return fail("WRONG_REFERENCE") }
            // 5. replay
            if ledger.contains(where: { str($0, "kind") == "received" && (str($0, "request") == rd || str($0, "tx") == tx) }) {
                return fail("REPLAY")
            }
            // 6. aezsim transactions are final when recorded.
            try home.append(line(now, "received", [
                "request": .string(rd), "tx": .string(tx), "reference": .string(reference), "payer": .string(payer),
                "bound": .bool(SimNet.bindsPayer), "fee": SimNet.noFee, "network": .string(net),
            ]))
            // An anonymous payment's `payer` is not proof of who paid (4.6).
            return .obj(["ok": .bool(true), "bound": .bool(SimNet.bindsPayer), "request": .string(rd), "tx": .string(tx)])
        } catch let e as AEZError {
            return fail(e.code)
        } catch {
            return fail("CORRUPTED_STATE")
        }
    }
}

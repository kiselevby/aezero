import Foundation

/// The aezsim:testnet adapter (SPEC Appendix B). Classified as testnet. It cannot bind the payer, so its
/// payments are anonymous (4.2), and it charges no fees.
public enum SimNet {
    public static let network = "aezsim:testnet"
    public static let adapterName = "sim-ledger"
    public static let bindsPayer = false
    /// Maximum fee before acting (SPEC 6 "Report fees"): none on this network.
    public static let maxFee: Fee? = nil
    /// `maxFee` as written on `pending` ledger entries (SPEC 3.5): `null`.
    public static let maxFeeJSON: JSON = .null
    /// The fee paid, as recorded on ledger entries: `null`, since no fee is ever paid (SPEC 3.5).
    public static let noFee: JSON = .null

    /// The reference of 4.2. Without payer binding it is `digest(terms)`.
    public static func reference(request: String) -> String { request }

    public enum Failure: Error { case badReference, insufficientBalance, badAmount, unreadableState }

    public static func address(publicRaw: Data) -> String {
        "aezsim1" + String(sha256Hex(publicRaw).prefix(40))
    }

    public struct State {
        public var balances: [(String, JSON)]
        public var txs: [(String, JSON)]
        var extra: JSON // the whole document, to preserve unknown members

        public func balance(_ address: String, _ asset: String) -> String {
            let k = address + "|" + asset
            return balances.first(where: { $0.0 == k })?.1.stringValue ?? "0"
        }

        mutating func setBalance(_ address: String, _ asset: String, _ v: String) {
            let k = address + "|" + asset
            if let i = balances.firstIndex(where: { $0.0 == k }) { balances[i].1 = .string(v) } else { balances.append((k, .string(v))) }
        }

        public func tx(_ id: String) -> JSON? { txs.first(where: { $0.0 == id })?.1 }
    }

    /// A missing state file is an empty network.
    public static func load(_ path: String) throws -> State {
        guard FileManager.default.fileExists(atPath: path) else {
            return State(balances: [], txs: [], extra: .object([]))
        }
        guard let data = FileManager.default.contents(atPath: path), let doc = try? JSON.parse(data),
              let b = (doc["balances"] ?? .object([])).objectValue, let t = (doc["txs"] ?? .object([])).objectValue
        else { throw Failure.unreadableState }
        return State(balances: b, txs: t, extra: doc)
    }

    public static func save(_ s: State, _ path: String) throws {
        let doc = s.extra.setting("balances", .object(s.balances)).setting("txs", .object(s.txs))
        let tmp = path + ".tmp-\(getpid())"
        try Data((doc.canonical + "\n").utf8).write(to: URL(fileURLWithPath: tmp))
        guard rename(tmp, path) == 0 else { throw Failure.unreadableState }
    }

    /// Faucet (tests only).
    public static func mint(statePath: String, address: String, asset: String, amount: String) throws -> String {
        guard Amount.isValid(amount) else { throw Failure.badAmount }
        var s = try load(statePath)
        let nb = Amount.add(s.balance(address, asset), amount)
        s.setBalance(address, asset, nb)
        try save(s, statePath)
        return nb
    }

    /// Transfer. Returns the transaction id. Throws only when nothing was transferred.
    public static func transfer(statePath: String, wallet: KeyPair, to: String, asset: String, amount: String,
                                reference: String) throws -> String {
        guard isDigest(reference) else { throw Failure.badReference }
        guard Amount.isValid(amount) else { throw Failure.badAmount }
        var s = try load(statePath)
        let from = address(publicRaw: wallet.publicRaw)
        let bal = s.balance(from, asset)
        guard Amount.compare(bal, amount) >= 0 else { throw Failure.insufficientBalance }
        let body: JSON = .obj([
            "type": .string("aezsim/transfer"), "v": .int(1), "from": .string(from), "to": .string(to),
            "asset": .string(asset), "amount": .string(amount), "reference": .string(reference),
            "nonce": .int(Int64(s.txs.count)),
        ])
        let signed = try wallet.sign(body)
        let tx = String(digest(signed).dropFirst(7))
        s.setBalance(from, asset, Amount.sub(bal, amount))
        s.setBalance(to, asset, Amount.add(s.balance(to, asset), amount))
        s.txs.append((tx, .obj([
            "from": .string(from), "to": .string(to), "asset": .string(asset),
            "amount": .string(amount), "reference": .string(reference),
        ])))
        try save(s, statePath)
        return tx
    }

    /// Confirm: what the network recorded for `tx`, or nil. A missing entry is final.
    public static func confirm(statePath: String, tx: String) throws -> JSON? {
        try load(statePath).tx(tx)
    }

    /// Look up the settling transaction for `reference` sent from `from`. "Not found" is final.
    public static func lookup(statePath: String, reference: String, from: String) throws -> (String, JSON)? {
        try load(statePath).txs.first { str($0.1, "from") == from && str($0.1, "reference") == reference }
    }
}

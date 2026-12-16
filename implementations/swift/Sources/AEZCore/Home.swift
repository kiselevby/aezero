import Foundation

public struct AEZError: Error {
    public let code: String
    public let message: String
    public init(_ code: String, _ message: String = "") { self.code = code; self.message = message }
}

/// Signer state directory and ledger (SPEC 3.5, 3.6).
///
/// This is a local, unisolated signer: it runs in the caller's own account, so it cannot hold the
/// isolation properties of SPEC 3.6 and always reports `isolation: "unverified"`.
public final class Home {
    public let root: String
    var lockFd: Int32 = -1

    public init(_ root: String) { self.root = root }

    public var identityPath: String { root + "/identity.json" }
    public var policyPath: String { root + "/policy.json" }
    public var ledgerPath: String { root + "/ledger.jsonl" }
    public var secretsDir: String { root + "/secrets" }
    public var identityKeyPath: String { secretsDir + "/identity.key" }
    public var walletsDir: String { secretsDir + "/wallets" }
    public func walletKeyPath(_ network: String) -> String {
        walletsDir + "/" + network.replacingOccurrences(of: ":", with: "-") + ".key"
    }

    // MARK: files

    static func writeAtomic(_ path: String, _ data: Data, mode: mode_t) throws {
        let tmp = path + ".tmp-\(getpid())"
        let fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, mode)
        guard fd >= 0 else { throw AEZError("IO_ERROR", "cannot write file") }
        fchmod(fd, mode)
        let ok = data.withUnsafeBytes { write(fd, $0.baseAddress, data.count) } == data.count
        fsync(fd); close(fd)
        guard ok, rename(tmp, path) == 0 else { unlink(tmp); throw AEZError("IO_ERROR", "cannot write file") }
    }

    static func writeSecret(_ path: String, _ seed: Data) throws {
        try writeAtomic(path, Data((Hex.encode(seed) + "\n").utf8), mode: 0o600)
    }

    func readJSONFile(_ path: String) throws -> JSON {
        guard let d = FileManager.default.contents(atPath: path) else { throw AEZError("CORRUPTED_STATE", "cannot read file") }
        do { return try JSON.parse(d) } catch { throw AEZError("CORRUPTED_STATE", "cannot parse file") }
    }

    // MARK: lock (serialization, SPEC 3.6 I5, 4.4, 4.6)

    /// Exclusive advisory lock. The kernel releases it if the process dies, so stale locks cannot occur.
    public func lock(timeoutSeconds: Double = 15) throws {
        let fd = open(root + "/.lock", O_RDWR | O_CREAT, 0o600)
        guard fd >= 0 else { throw AEZError("CORRUPTED_STATE", "cannot open lock") }
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while flock(fd, LOCK_EX | LOCK_NB) != 0 {
            if Date() > deadline { close(fd); throw AEZError("SIGNER_BUSY", "lock timeout") }
            usleep(20_000)
        }
        lockFd = fd
    }

    public func unlock() { if lockFd >= 0 { flock(lockFd, LOCK_UN); close(lockFd); lockFd = -1 } }

    // MARK: init

    public func create(now: Timestamp) throws -> JSON {
        let fm = FileManager.default
        if fm.fileExists(atPath: identityPath) || fm.fileExists(atPath: identityKeyPath) {
            throw AEZError("HOME_EXISTS", "an identity already exists in this home")
        }
        try fm.createDirectory(atPath: root, withIntermediateDirectories: true)
        chmod(root, 0o700)
        mkdir(secretsDir, 0o700); chmod(secretsDir, 0o700)
        mkdir(walletsDir, 0o700); chmod(walletsDir, 0o700)
        let (kp, seed) = KeyPair.generate()
        try Home.writeSecret(identityKeyPath, seed)
        let doc: JSON = .obj([
            "type": .string("aezero/identity"), "v": .int(1), "id": .string(kp.keyId), "seq": .int(0),
            "created": .string(now.string), "operator": .null, "wallets": .array([]),
        ])
        let signed = try kp.sign(doc)
        try Home.writeAtomic(ledgerPath, Data(), mode: 0o600)
        try Home.writeAtomic(identityPath, Data((signed.canonical + "\n").utf8), mode: 0o644)
        return signed
    }

    // MARK: checks

    /// nil if missing; false if a symlink or if group/others have any of the bits in `forbidden`.
    static func modeOK(_ path: String, forbidden: mode_t = 0o077) -> Bool? {
        var st = stat()
        guard lstat(path, &st) == 0 else { return nil }
        if (st.st_mode & S_IFMT) == S_IFLNK { return false }
        return (st.st_mode & forbidden) == 0
    }

    /// INSECURE_STATE (SPEC 4.4, 3.6) if secret state is accessible to group or others, or if any other
    /// state that affects evaluation (home directory, identity, mandate, ledger) is writable by them.
    /// Missing secret files are CORRUPTED_STATE.
    public func checkPermissions() throws {
        for p in [secretsDir, identityKeyPath] {
            guard let ok = Home.modeOK(p) else { throw AEZError("CORRUPTED_STATE", "missing secret file") }
            if !ok { throw AEZError("INSECURE_STATE", "secret files must not be accessible by other users") }
        }
        if Home.modeOK(walletsDir) == false { throw AEZError("INSECURE_STATE", "wallets directory mode") }
        for f in (try? FileManager.default.contentsOfDirectory(atPath: walletsDir)) ?? [] {
            if Home.modeOK(walletsDir + "/" + f) == false { throw AEZError("INSECURE_STATE", "wallet key mode") }
        }
        for p in [root, identityPath, ledgerPath, policyPath] where Home.modeOK(p, forbidden: 0o022) == false {
            throw AEZError("INSECURE_STATE", "signer state must not be writable by other users")
        }
    }

    /// CLOCK_ROLLBACK (SPEC 3.6 I6) if `now` is earlier than the latest `at` in the ledger.
    public static func checkClock(_ ledger: [JSON], now: Timestamp) throws {
        for e in ledger {
            if let at = str(e, "at"), let t = Timestamp.parse(at), now < t {
                throw AEZError("CLOCK_ROLLBACK", "the clock is earlier than the latest ledger entry")
            }
        }
    }

    /// Loads and checks all signer state in the order of the refusal table of SPEC 4.4:
    /// CORRUPTED_STATE, INVALID_IDENTITY, INSECURE_STATE, CLOCK_ROLLBACK. Call with the lock held.
    public func loadState(now: Timestamp) throws -> (identity: JSON, ledger: [JSON], policy: JSON?) {
        // Completely readable state first (fail closed).
        let idDoc = try readJSONFile(identityPath)
        let kp = try identityKey()
        let ledger = try self.ledger()
        let policy = try self.policy()
        let identity = try checkIdentity(idDoc, kp)
        try checkPermissions()
        try Home.checkClock(ledger, now: now)
        return (identity, ledger, policy)
    }

    func readSeed(_ path: String) throws -> KeyPair {
        guard let d = FileManager.default.contents(atPath: path), let s = String(data: d, encoding: .utf8),
              let seed = Hex.decode(s), seed.count == 32, let kp = try? KeyPair(seed: seed)
        else { throw AEZError("CORRUPTED_STATE", "cannot read key") }
        return kp
    }

    public func identityKey() throws -> KeyPair { try readSeed(identityKeyPath) }

    /// Loads identity.json and checks its self-signature against the local key.
    public func identity() throws -> JSON {
        try checkIdentity(readJSONFile(identityPath), identityKey())
    }

    func checkIdentity(_ doc: JSON, _ kp: KeyPair) throws -> JSON {
        guard Schema.isValid(doc, "aezero/identity"), let id = str(doc, "id"), id == kp.keyId,
              verifySig(doc, expectedKey: id)
        else { throw AEZError("INVALID_IDENTITY", "identity document invalid or does not match key") }
        return doc
    }

    public func saveIdentity(_ doc: JSON) throws {
        let signed = try identityKey().sign(doc)
        try Home.writeAtomic(identityPath, Data((signed.canonical + "\n").utf8), mode: 0o644)
    }

    public func walletKey(_ network: String) throws -> KeyPair { try readSeed(walletKeyPath(network)) }

    public func wallet(_ identity: JSON, network: String) -> JSON? {
        identity["wallets"]?.arrayValue?.first { str($0, "network") == network }
    }

    // MARK: ledger

    /// Reads the whole ledger, failing closed on any defect (SPEC 3.5).
    public func ledger() throws -> [JSON] {
        guard let d = FileManager.default.contents(atPath: ledgerPath) else {
            throw AEZError("CORRUPTED_STATE", "ledger missing")
        }
        if d.isEmpty { return [] }
        guard d.last == 0x0A else { throw AEZError("CORRUPTED_STATE", "torn ledger line") }
        var out: [JSON] = []
        for line in d.split(separator: 0x0A, omittingEmptySubsequences: false).dropLast() {
            guard let e = try? JSON.parse(Data(line)), e.objectValue != nil, str(e, "kind") != nil,
                  let at = str(e, "at"), Timestamp.parse(at) != nil
            else { throw AEZError("CORRUPTED_STATE", "unreadable ledger line") }
            out.append(e)
        }
        return out
    }

    public func append(_ entry: JSON) throws {
        let line = Data((entry.canonical + "\n").utf8)
        let fd = open(ledgerPath, O_WRONLY | O_APPEND)
        guard fd >= 0 else { throw AEZError("CORRUPTED_STATE", "ledger missing") }
        defer { close(fd) }
        let n = line.withUnsafeBytes { write(fd, $0.baseAddress, line.count) }
        guard n == line.count, fsync(fd) == 0 else { throw AEZError("IO_ERROR", "ledger write failed") }
    }

    /// The installed mandate, or nil. An unreadable file is CORRUPTED_STATE.
    public func policy() throws -> JSON? {
        guard FileManager.default.fileExists(atPath: policyPath) else { return nil }
        return try readJSONFile(policyPath)
    }
}

import Foundation

public struct AEZError: Error {
    public let code: String
    public let message: String
    public init(_ code: String, _ message: String = "") { self.code = code; self.message = message }
}

/// Agent home directory (SPEC 3.2) and ledger (SPEC 7).
public final class Home {
    public let root: String
    var lockFd: Int32 = -1

    public init(_ root: String) { self.root = root }

    public var identityPath: String { root + "/identity.json" }
    public var trustPath: String { root + "/trust.json" }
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

    // MARK: lock (atomicity per agent, SPEC 6.2 / 6.4)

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
        mkdir(secretsDir, 0o700); chmod(secretsDir, 0o700)
        mkdir(walletsDir, 0o700); chmod(walletsDir, 0o700)
        let (kp, seed) = KeyPair.generate()
        try Home.writeSecret(identityKeyPath, seed)
        let doc: JSON = .obj([
            "type": .string("aezero/identity"), "v": .int(1), "id": .string(kp.keyId), "seq": .int(0),
            "created": .string(now.string), "operator": .null, "wallets": .array([]),
        ])
        let signed = try kp.sign(doc)
        try Home.writeAtomic(trustPath, Data((JSON.obj(["type": .string("aezero/trust"), "v": .int(1), "artifacts": .array([])]).canonical + "\n").utf8), mode: 0o644)
        try Home.writeAtomic(ledgerPath, Data(), mode: 0o600)
        try Home.writeAtomic(identityPath, Data((signed.canonical + "\n").utf8), mode: 0o644)
        return signed
    }

    // MARK: checks

    static func modeOK(_ path: String) -> Bool? {
        var st = stat()
        guard lstat(path, &st) == 0 else { return nil }
        if (st.st_mode & S_IFMT) == S_IFLNK { return false }
        return (st.st_mode & 0o077) == 0
    }

    /// INSECURE_PERMISSIONS if any secret file or directory is accessible by group or others.
    public func checkPermissions() throws {
        for p in [secretsDir, identityKeyPath] {
            guard let ok = Home.modeOK(p) else { throw AEZError("CORRUPTED_STATE", "missing secret file") }
            if !ok { throw AEZError("INSECURE_PERMISSIONS", "secret files must not be accessible by other users") }
        }
        if Home.modeOK(walletsDir) == false { throw AEZError("INSECURE_PERMISSIONS", "wallets directory mode") }
        for f in (try? FileManager.default.contentsOfDirectory(atPath: walletsDir)) ?? [] {
            if Home.modeOK(walletsDir + "/" + f) == false { throw AEZError("INSECURE_PERMISSIONS", "wallet key mode") }
        }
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
        let doc = try readJSONFile(identityPath)
        let kp = try identityKey()
        guard isType(doc, "aezero/identity"), let id = str(doc, "id"), id == kp.keyId,
              verifySig(doc, expectedKey: id), doc["seq"]?.intValue != nil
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

    /// Reads the whole ledger, failing closed on any defect (SPEC 7).
    public func ledger() throws -> [JSON] {
        guard let d = FileManager.default.contents(atPath: ledgerPath) else {
            throw AEZError("CORRUPTED_STATE", "ledger missing")
        }
        if d.isEmpty { return [] }
        guard d.last == 0x0A else { throw AEZError("CORRUPTED_STATE", "torn ledger line") }
        var out: [JSON] = []
        for line in d.split(separator: 0x0A, omittingEmptySubsequences: false).dropLast() {
            guard let e = try? JSON.parse(Data(line)), e.objectValue != nil, str(e, "kind") != nil, str(e, "at") != nil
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

    public func policy() throws -> JSON? {
        guard FileManager.default.fileExists(atPath: policyPath) else { return nil }
        return try readJSONFile(policyPath)
    }
}

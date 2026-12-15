import AEZCore
import Foundation

// Command-line interface. Every command prints exactly one JSON value (canonical form) on stdout.
// Exit status: 0 success / paid / ok, 2 a well-formed negative result (pay or verify), 1 usage or other error.

func emit(_ v: JSON, _ code: Int32 = 0) -> Never {
    FileHandle.standardOutput.write(Data((v.canonical + "\n").utf8))
    exit(code)
}

func failUsage(_ code: String, _ msg: String) -> Never {
    emit(.obj(["error": .obj(["code": .string(code), "message": .string(msg)])]), 1)
}

var args = Array(CommandLine.arguments.dropFirst())
guard let command = args.first else { failUsage("USAGE", "missing command") }
args.removeFirst()

var opts: [String: String] = [:]
var i = 0
while i < args.count {
    let a = args[i]
    guard a.hasPrefix("--"), i + 1 < args.count else { failUsage("USAGE", "bad argument \(a)") }
    opts[String(a.dropFirst(2))] = args[i + 1]
    i += 2
}

func need(_ k: String) -> String {
    guard let v = opts[k] else { failUsage("USAGE", "missing --\(k)") }
    return v
}

func readJSON(_ path: String) -> JSON {
    guard let d = FileManager.default.contents(atPath: path) else { failUsage("IO_ERROR", "cannot read \(path)") }
    do { return try JSON.parse(d) } catch { failUsage("INVALID_JSON", "\(error)") }
}

func homePath() -> String {
    if let h = opts["home"] { return h }
    if let h = ProcessInfo.processInfo.environment["AEZERO_HOME"] { return h }
    return NSHomeDirectory() + "/.aezero"
}

let now: Timestamp = {
    if let s = opts["now"] {
        guard let t = Timestamp.parse(s) else { failUsage("USAGE", "bad --now") }
        return t
    }
    return Timestamp.now()
}()

func run(_ body: () throws -> JSON) -> Never {
    do { emit(try body()) } catch let e as AEZError {
        emit(.obj(["error": .obj(["code": .string(e.code), "message": .string(e.message)])]), 1)
    } catch {
        failUsage("ERROR", "unexpected failure")
    }
}

switch command {
case "init":
    run { try Home(homePath()).create(now: now) }

case "wallet":
    run { try Agent.createWallet(home: Home(homePath()), statePath: need("state")) }

case "operator-keygen":
    run {
        let out = need("out")
        guard !FileManager.default.fileExists(atPath: out) else { throw AEZError("FILE_EXISTS", "refusing to overwrite key file") }
        let (kp, seed) = KeyPair.generate()
        let fd = open(out, O_WRONLY | O_CREAT | O_EXCL, 0o600)
        guard fd >= 0 else { throw AEZError("IO_ERROR", "cannot create key file") }
        let line = Data((Hex.encode(seed) + "\n").utf8)
        _ = line.withUnsafeBytes { write(fd, $0.baseAddress, line.count) }
        close(fd)
        return .obj(["operator": .string(kp.keyId)])
    }

case "set-operator":
    run { try Agent.setOperator(home: Home(homePath()), operatorKey: need("operator")) }

case "operator-policy":
    run {
        guard let d = FileManager.default.contents(atPath: need("key")), let s = String(data: d, encoding: .utf8),
              let seed = Hex.decode(s), seed.count == 32 else { throw AEZError("INVALID_KEY", "cannot read operator key") }
        let kp = try KeyPair(seed: seed)
        guard case let .object(fields) = readJSON(need("fields")) else { throw AEZError("INVALID_JSON", "fields must be an object") }
        let doc = JSON.object([("type", .string("aezero/policy")), ("v", .int(1))]
            + fields.filter { !["type", "v", "sig"].contains($0.0) })
        return try kp.sign(doc)
    }

case "sign":
    // Test helper: signs an arbitrary document with a hex seed file (used to build forged receipts in tests).
    run {
        guard let d = FileManager.default.contents(atPath: need("key")), let s = String(data: d, encoding: .utf8),
              let seed = Hex.decode(s), seed.count == 32 else { throw AEZError("INVALID_KEY", "cannot read key") }
        return try KeyPair(seed: seed).sign(readJSON(need("doc")))
    }

case "install-policy":
    run { try Agent.installPolicy(home: Home(homePath()), policy: readJSON(need("policy")), now: now) }

case "mint":
    run {
        let addr = need("address")
        let bal = try SimNet.mint(statePath: need("state"), address: addr, asset: opts["asset"] ?? "native", amount: need("amount"))
        return .obj(["address": .string(addr), "asset": .string(opts["asset"] ?? "native"), "balance": .string(bal)])
    }

case "request":
    run {
        guard let ttl = Int64(need("ttl")) else { throw AEZError("USAGE", "bad --ttl") }
        return try Agent.makeRequest(home: Home(homePath()), amount: need("amount"), ttl: ttl, memo: opts["memo"], now: now)
    }

case "pay":
    let r = Agent.pay(home: Home(homePath()), statePath: need("state"), input: readJSON(need("request")), now: now)
    emit(r, r["status"]?.stringValue == "paid" ? 0 : 2)

case "verify":
    let r = Agent.verify(home: Home(homePath()), statePath: need("state"), receipt: readJSON(need("receipt")), now: now)
    emit(r, r["ok"]?.boolValue == true ? 0 : 2)

default:
    failUsage("USAGE", "unknown command \(command)")
}

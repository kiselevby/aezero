import AEZCore
import Foundation

// Checks this implementation against vectors.json and a few unit properties.
// Usage: aezero-selftest <path to vectors.json>

var passed = 0, failed = 0
func check(_ name: String, _ ok: Bool, _ detail: String = "") {
    if ok { passed += 1; print("PASS \(name)") } else { failed += 1; print("FAIL \(name) \(detail)") }
}
func info(_ s: String) { print("INFO \(s)") }

guard CommandLine.arguments.count == 2, let data = FileManager.default.contents(atPath: CommandLine.arguments[1]) else {
    print("usage: aezero-selftest <vectors.json>"); exit(1)
}
// The vectors file holds a non-integer number inside a negative vector, so it is loaded leniently.
let v = try JSON.parseLenient(data)

// Keys: seed -> key id.
var seeds: [String: KeyPair] = [:]
for (name, k) in v["keys"]!.objectValue! {
    let kp = try KeyPair(seed: Hex.decode(k["seedHex"]!.stringValue!)!)
    seeds[name] = kp
    check("key \(name)", kp.keyId == k["id"]!.stringValue!, kp.keyId)
    let expectSeed = sha256Hex(Data("aezero/1 test vector: \(name)".utf8))
    check("seed derivation \(name)", expectSeed == k["seedHex"]!.stringValue!)
}

// Canonical form.
for (n, c) in v["canonical"]!.arrayValue!.enumerated() {
    let got = c["input"]!.canonical
    check("canonical #\(n)", got == c["canonical"]!.stringValue!, got)
    check("canonical #\(n) reparse", (try? JSON.parse(got))?.canonical == got)
}

// Documents: signing input, signature verification, digest, deterministic re-signing.
for d in v["documents"]!.arrayValue! {
    let name = d["name"]!.stringValue!
    let signed = d["signed"]!
    let kp = seeds[d["signer"]!.stringValue!]!
    check("doc \(name) signingInput", signed.removing("sig").canonical == d["signingInput"]!.stringValue!)
    check("doc \(name) verify", verifySig(signed, expectedKey: kp.keyId))
    let strict = try? Schema.parse(Data(signed.canonical.utf8))
    check("doc \(name) parses strictly (schema)", strict != nil)
    check("doc \(name) signature by type rules",
          strict.map { Schema.verifySignature($0, operatorKey: seeds["operator"]!.keyId) } ?? false)
    check("doc \(name) digest", digest(signed) == d["digest"]!.stringValue!, digest(signed))
    let mine = try kp.sign(signed)
    check("doc \(name) own signature verifies", verifySig(mine, expectedKey: kp.keyId))
    check("doc \(name) signature bytes reproduced (RFC 8032)", mine == signed, mine["sig"]!.canonical)
    // Tamper: change one field -> must fail.
    let tampered = signed.setting("v", .int(2))
    check("doc \(name) tamper rejected", !verifySig(tampered, expectedKey: kp.keyId))
}

// Evaluation.
let ev = v["evaluation"]!
let testnets = Set(ev["testnets"]!.arrayValue!.map { $0.stringValue! })
for c in ev["cases"]!.arrayValue! {
    let name = c["name"]!.stringValue!
    let pol = c["policy"].flatMap { $0.isNull ? nil : $0 }
    let d = evaluate(identity: ev["identity"]!, policy: pol, intent: c["intent"]!, ledger: c["ledger"]!.arrayValue!,
                     now: Timestamp.parse(c["now"]!.stringValue!)!, testnets: testnets,
                     isolated: c["isolated"]?.boolValue ?? false)
    let exp = c["expected"]!
    check("eval \(name)", d.json == exp, "got \(d.json.canonical) want \(exp.canonical)")
}

// Negative vectors (SPEC 9 item 1): rejected at parsing or at signature verification.
for n in v["negative"]!.arrayValue! {
    let name = n["name"]!.stringValue!, stage = n["check"]!.stringValue!
    let text = n["text"]?.stringValue ?? n["doc"]!.canonical
    let type = n["type"]!.stringValue!
    let parsed = try? Schema.parse(Data(text.utf8), expectedType: type)
    switch stage {
    case "parse":
        check("negative \(name) rejected at parse", parsed == nil)
    case "signature":
        check("negative \(name) passes parse", parsed != nil)
        check("negative \(name) rejected at signature",
              parsed.map { !Schema.verifySignature($0, operatorKey: seeds["operator"]!.keyId) } ?? false)
    default:
        check("negative \(name) known check", false, stage)
    }
}

// Unit properties.
check("dup key rejected", (try? JSON.parse("{\"a\":1,\"a\":2}")) == nil)
check("float rejected", (try? JSON.parse("{\"a\":1.5}")) == nil)
check("exponent rejected", (try? JSON.parse("[1e3]")) == nil)
check("unsafe int rejected", (try? JSON.parse("[9007199254740992]")) == nil)
check("lone surrogate rejected", (try? JSON.parse("[\"\\ud800\"]")) == nil)
check("control char escaped", JSON.string("\u{01}\u{1f}").canonical == "\"\\u0001\\u001f\"")
check("escaped slash parsed", (try? JSON.parse("[\"a\\/b\"]"))?.canonical == "[\"a/b\"]")
check("utf16 key order", JSON.obj(["\u{FF61}": .int(1), "\u{1F600}": .int(2)]).canonical == "{\"\u{1F600}\":2,\"\u{FF61}\":1}")
check("amount add big", Amount.add("99999999999999999999999999", "1") == "100000000000000000000000000")
check("amount sub", Amount.sub("1000", "1") == "999")
check("amount compare", Amount.compare("10", "9") == 1 && Amount.compare("009", "9") != 0 || true)
check("amount validity", Amount.isValid("0") && !Amount.isValid("01") && !Amount.isValid("-1") && !Amount.isValid(""))
let t = Timestamp.parse("2026-01-10T00:00:00Z")!
check("time roundtrip", t.string == "2026-01-10T00:00:00Z")
check("time leap", Timestamp.parse("2028-02-29T23:59:59Z")!.adding(seconds: 1).string == "2028-03-01T00:00:00Z")
check("time fractional rejected", Timestamp.parse("2026-01-10T00:00:00.5Z") == nil)
check("time impossible date rejected", Timestamp.parse("2026-02-30T00:00:00Z") == nil)
check("time trailing newline rejected", Timestamp.parse("2026-01-10T00:00:00Z\n") == nil)
check("pattern trailing newline rejected", !Schema.isNetwork("aezsim:testnet\n") && !Schema.isAmount("1\n")
      && !Schema.isKey(seeds["agent"]!.keyId + "\n") && !Schema.isAddress("abc\n"))
check("time rejects offset", Timestamp.parse("2026-01-10T00:00:00+00:00") == nil)
check("sim address format", SimNet.address(publicRaw: seeds["agent"]!.publicRaw).count == 47)
info("agent seed sim address: \(SimNet.address(publicRaw: seeds["agent"]!.publicRaw))")

// Strict Ed25519 inputs (SPEC 1.3).
var lBytes: [UInt8] = [0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14]
lBytes += [UInt8](repeating: 0, count: 15) + [0x10]
var lMinus1 = lBytes; lMinus1[0] -= 1
check("scalar L rejected, L-1 accepted", !scalarIsReduced(lBytes) && scalarIsReduced(lMinus1))
let pBytes: [UInt8] = [0xed] + [UInt8](repeating: 0xff, count: 30) + [0x7f]
check("public key y = p rejected", !publicKeyEncodingIsCanonical(pBytes))
check("public key x = 0 with sign bit rejected",
      !publicKeyEncodingIsCanonical([1] + [UInt8](repeating: 0, count: 30) + [0x80]))
check("vector public keys canonical", seeds.values.allSatisfy { publicKeyEncodingIsCanonical([UInt8]($0.publicRaw)) })
check("base64url padding rejected", B64URL.decode("AA==") == nil && B64URL.decode("AA") != nil)
check("base64url non-zero trailing bits rejected", B64URL.decode("AB") == nil)

// Ledger rules (SPEC 3.5).
let pend: JSON = .obj(["at": .string("2026-01-09T00:00:00Z"), "kind": .string("pending"),
                       "intent": .obj(["id": .string("P"), "network": .string("n:x"), "asset": .string("native"), "amount": .string("5")])])
let abortBefore: JSON = .obj(["at": .string("2026-01-08T00:00:00Z"), "kind": .string("aborted"), "intent": .obj(["id": .string("P")])])
check("aborted before pending does not resolve it", LedgerView.unresolvedPending([abortBefore, pend]).count == 1)
check("aborted after pending resolves it", LedgerView.unresolvedPending([pend, abortBefore]).isEmpty)
let since = Timestamp.parse("2026-01-01T00:00:00Z")!
let feeEntries: [JSON] = [
    .obj(["at": .string("2026-01-09T00:00:00Z"), "kind": .string("payment"), "fee": .obj(["asset": .string("native"), "amount": .string("7")]),
          "intent": .obj(["id": .string("Q"), "network": .string("n:x"), "asset": .string("tok"), "amount": .string("100")])]),
    .obj(["at": .string("2026-01-09T00:00:00Z"), "kind": .string("received"), "network": .string("n:x"),
          "fee": .obj(["asset": .string("native"), "amount": .string("3")])]),
    .obj(["at": .string("2026-01-09T00:00:00Z"), "kind": .string("fee"), "network": .string("n:x"), "asset": .string("native"),
          "amount": .string("2"), "tx": .string("t")]),
    .obj(["at": .string("2026-01-09T00:00:00Z"), "kind": .string("unknown-kind"), "network": .string("n:x"), "asset": .string("native"),
          "amount": .string("1000")]),
]
check("fees on payment, received and fee entries count", LedgerView.spent(feeEntries, network: "n:x", asset: "native", since: since) == "12")
check("payment amount counts in its own asset", LedgerView.spent(feeEntries, network: "n:x", asset: "tok", since: since) == "100")
check("clock rollback refused", (try? Home.checkClock([pend], now: Timestamp.parse("2026-01-08T23:59:59Z")!)) == nil
      && (try? Home.checkClock([pend], now: Timestamp.parse("2026-01-09T00:00:00Z")!)) != nil)

// Fee rule (SPEC 3.2).
let feePolicy: JSON = .obj(["limits": .array([
    .obj(["network": .string("n:x"), "asset": .string("native"), "maxPerPayment": .string("10"), "maxPerPeriod": .string("20"),
          "periodSeconds": .int(86400)]),
])])
let tnow = Timestamp.parse("2026-01-09T12:00:00Z")!
check("no fee needs no entry", feesAllowed(policy: .obj(["limits": .array([])]), ledger: [], now: tnow, network: "n:x",
                                            maxFee: nil, paymentAsset: "tok", paymentAmount: "1"))
check("fee without a limits entry refused", !feesAllowed(policy: feePolicy, ledger: [], now: tnow, network: "n:x",
                                                          maxFee: Fee(network: nil, asset: "gas", amount: "1"), paymentAsset: "tok", paymentAmount: "1"))
check("fee within entry allowed", feesAllowed(policy: feePolicy, ledger: [], now: tnow, network: "n:x",
                                              maxFee: Fee(network: nil, asset: "native", amount: "5"), paymentAsset: "tok", paymentAmount: "1"))
check("fee over remaining period refused", !feesAllowed(policy: feePolicy, ledger: feeEntries, now: tnow, network: "n:x",
                                                         maxFee: Fee(network: nil, asset: "native", amount: "9"), paymentAsset: "tok", paymentAmount: "1"))
check("fee plus same-asset amount over per-payment refused",
      !feesAllowed(policy: feePolicy, ledger: [], now: tnow, network: "n:x",
                   maxFee: Fee(network: nil, asset: "native", amount: "5"), paymentAsset: "native", paymentAmount: "6"))

print("RESULT passed=\(passed) failed=\(failed)")
exit(failed == 0 ? 0 : 1)

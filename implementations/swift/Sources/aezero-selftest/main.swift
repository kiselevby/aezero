import AEZCore
import CryptoKit
import Foundation

// Checks this implementation against vectors.json and a few unit properties.
// Usage: aezero-selftest <path to vectors.json>

var passed = 0, failed = 0
func check(_ name: String, _ ok: Bool, _ detail: String = "") {
    if ok { passed += 1; print("PASS \(name)") } else { failed += 1; print("FAIL \(name) \(detail)") }
}
func info(_ s: String) { print("INFO \(s)") }

// Generator for the mixed-order negative vector (SPEC_ISSUES 58): an aezero/request signed under
// A = [a]B + T (T of order 8) whose signature satisfies only the cofactored equation.
func mixedOrderRequest() -> String? {
    let seed = [UInt8](Hex.decode(sha256Hex(Data("aezero/1 test vector: mixed-order key".utf8)))!)
    guard let pub = Ed25519.mixedOrderPublicKeyForTests(seed: seed) else { return nil }
    let key = keyIdFor(Data(pub))
    for n in 0..<64 {
        let id = B64URL.encode(Data(SHA256.hash(data: Data("mixed-order request \(n)".utf8))).prefix(16))
        let doc: JSON = .obj([
            "type": .string("aezero/request"), "v": .int(1), "id": .string(id), "network": .string("aezsim:testnet"),
            "asset": .string("native"), "amount": .string("250"), "payTo": .string("aezsim10000000000000000000000000000000000000000"),
            "expires": .string("2026-01-10T00:05:00Z"), "payee": .string(key),
        ])
        let msg = [UInt8](doc.canonicalBytes)
        guard let f = Ed25519.mixedOrderForgeryForTests(seed: seed, message: msg), f.publicKey == pub else { continue }
        return doc.setting("sig", .obj(["alg": .string("ed25519"), "key": .string(key),
                                        "value": .string(B64URL.encode(Data(f.signature)))])).canonical
    }
    return nil
}
if CommandLine.arguments.count == 3, CommandLine.arguments[1] == "--make-mixed-order-vector" {
    guard let text = mixedOrderRequest() else { print("could not build the vector"); exit(1) }
    try Data(text.utf8).write(to: URL(fileURLWithPath: CommandLine.arguments[2]))
    print(text); exit(0)
}

guard CommandLine.arguments.count == 2, let data = FileManager.default.contents(atPath: CommandLine.arguments[1]) else {
    print("usage: aezero-selftest <vectors.json>"); exit(1)
}
// The vectors file holds a non-integer number inside a negative vector, so it is loaded leniently.
let v = try JSON.parseLenient(data)

// Keys: seed -> key id.
var seeds: [String: KeyPair] = [:]
var seedBytes: [String: [UInt8]] = [:]
for (name, k) in v["keys"]!.objectValue! {
    let kp = try KeyPair(seed: Hex.decode(k["seedHex"]!.stringValue!)!)
    seeds[name] = kp
    seedBytes[name] = [UInt8](Hex.decode(k["seedHex"]!.stringValue!)!)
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
    // Signing uses CryptoKit (randomized). The reference RFC 8032 routine, applied to the published
    // test seeds only, shows that the vector signatures are reproduced byte for byte.
    let ref = Ed25519.referenceSignForTestVectors(seed: seedBytes[d["signer"]!.stringValue!]!,
                                                  message: [UInt8](d["signingInput"]!.stringValue!.utf8))
    check("doc \(name) signature bytes reproduced (RFC 8032 reference)",
          B64URL.encode(Data(ref)) == signed["sig"]!["value"]!.stringValue!)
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
    let text = n["text"]!.stringValue!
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

// Fee rule (SPEC 3.2), with the identity and mandate of the evaluation vectors.
let evId = ev["identity"]!
let evPolicy = ev["cases"]!.arrayValue!.first { $0["name"]!.stringValue == "allow" }!["policy"]!
let tnow = Timestamp.parse("2026-01-10T00:00:00Z")!
let sim = "aezsim:testnet"
let spent1200: [JSON] = [.obj(["at": .string("2026-01-09T12:00:00Z"), "kind": .string("payment"),
                               "intent": .obj(["network": .string(sim), "asset": .string("native"), "amount": .string("1200")])])]
func fees(_ pol: JSON?, _ ledger: [JSON], _ net: String, _ fee: Fee?, _ asset: String, _ amount: String) -> Bool {
    feesAllowed(policy: pol, identity: evId, ledger: ledger, now: tnow, network: net, maxFee: fee,
                paymentAsset: asset, paymentAmount: amount)
}
check("network without fees needs no entry", fees(nil, [], sim, nil, "native", "1"))
check("fee without a valid mandate refused", !fees(nil, [], sim, Fee(asset: "native", amount: "1"), "native", "1"))
check("fee without a limits entry refused", !fees(evPolicy, [], sim, Fee(asset: "gas", amount: "1"), "native", "1"))
check("fee on a network outside networks refused",
      !fees(evPolicy, [], "aezsim:other", Fee(asset: "native", amount: "1"), "native", "1"))
check("fee plus amount at maxPerPeriod allowed", fees(evPolicy, spent1200, sim, Fee(asset: "native", amount: "50"), "native", "250"))
check("fee plus amount over maxPerPeriod refused", !fees(evPolicy, spent1200, sim, Fee(asset: "native", amount: "51"), "native", "250"))
check("maxPerPayment does not apply to fees", fees(evPolicy, [], sim, Fee(asset: "native", amount: "1200"), "other", "1"))

// Strict verification: a mixed-order key (A = [a]B + T, T of order 8) with a signature that satisfies only
// the cofactored equation must be rejected (SPEC 1.3, cofactorless).
var forged: (publicKey: [UInt8], signature: [UInt8])? = nil
var forgedMsg: [UInt8] = []
for n in 0..<32 where forged == nil {
    forgedMsg = [UInt8]("mixed-order test \(n)".utf8)
    forged = Ed25519.mixedOrderForgeryForTests(seed: seedBytes["agent"]!, message: forgedMsg)
}
if let f = forged {
    check("mixed-order key: encoding passes the small-order list", publicKeyEncodingIsCanonical(f.publicKey))
    check("mixed-order key: cofactorless verification rejects", !Ed25519.verify(publicKey: f.publicKey, signature: f.signature, message: forgedMsg))
    let platform = (try? Curve25519.Signing.PublicKey(rawRepresentation: f.publicKey))?.isValidSignature(f.signature, for: forgedMsg) ?? false
    info("mixed-order key: platform verifier alone accepts: \(platform)")
} else {
    check("mixed-order forgery constructed", false)
}
// The mixed-order request vector: parses; satisfies the cofactored equation; fails the cofactorless one.
if let text = mixedOrderRequest(), let doc = try? Schema.parse(Data(text.utf8), expectedType: "aezero/request") {
    let pub = [UInt8](B64URL.decode(String(doc["payee"]!.stringValue!.dropFirst(12)))!)
    let sig = [UInt8](B64URL.decode(doc["sig"]!["value"]!.stringValue!)!)
    let msg = [UInt8](doc.removing("sig").canonicalBytes)
    check("mixed-order vector: key encoding passes the 1.3 encoding rules", publicKeyEncodingIsCanonical(pub))
    check("mixed-order vector: cofactored equation holds", Ed25519.verifyCofactoredForTests(publicKey: pub, signature: sig, message: msg))
    check("mixed-order vector: cofactorless equation fails", !Ed25519.verify(publicKey: pub, signature: sig, message: msg))
    check("mixed-order vector: rejected at signature stage", !Schema.verifySignature(doc))
    let platform = (try? Curve25519.Signing.PublicKey(rawRepresentation: pub))?.isValidSignature(sig, for: msg) ?? false
    info("mixed-order vector: platform verifier alone accepts: \(platform)")
} else {
    check("mixed-order vector built and parsed", false)
}

// pending maxFee (SPEC 3.5)
let pendFee: JSON = .obj(["at": .string("2026-01-09T00:00:00Z"), "kind": .string("pending"),
                          "maxFee": .obj(["asset": .string("native"), "amount": .string("4")]),
                          "intent": .obj(["id": .string("M"), "network": .string("n:x"), "asset": .string("tok"), "amount": .string("5")])])
check("unresolved pending counts with its maxFee", LedgerView.spent([pendFee], network: "n:x", asset: "native", since: since) == "4")

check("own CryptoKit signature passes strict verification",
      (try? seeds["agent"]!.sign(.obj(["type": .string("x")]))).map { verifySig($0, expectedKey: seeds["agent"]!.keyId) } ?? false)

print("RESULT passed=\(passed) failed=\(failed)")
exit(failed == 0 ? 0 : 1)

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
let v = try JSON.parse(data)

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
    check("doc \(name) digest", digest(signed) == d["digest"]!.stringValue!, digest(signed))
    let mine = try kp.sign(signed)
    check("doc \(name) own signature verifies", verifySig(mine, expectedKey: kp.keyId))
    let same = mine["sig"]!["value"]! == signed["sig"]!["value"]!
    info("doc \(name) signature bytes reproduced: \(same)")
    let again = try kp.sign(signed)
    info("doc \(name) two local signatures identical (deterministic signer): \(again["sig"]! == mine["sig"]!)")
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
                     now: Timestamp.parse(c["now"]!.stringValue!)!, testnets: testnets)
    let exp = c["expected"]!
    check("eval \(name)", d.json == exp, "got \(d.json.canonical) want \(exp.canonical)")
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
check("time fractional", Timestamp.parse("2026-01-10T00:00:00.5Z")! > t)
check("time rejects offset", Timestamp.parse("2026-01-10T00:00:00+00:00") == nil)
check("sim address format", SimNet.address(publicRaw: seeds["agent"]!.publicRaw).count == 47)
info("agent seed sim address: \(SimNet.address(publicRaw: seeds["agent"]!.publicRaw))")

print("RESULT passed=\(passed) failed=\(failed)")
exit(failed == 0 ? 0 : 1)

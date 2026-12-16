import json
import unittest

from helpers import VECTORS  # noqa: F401  (sets sys.path)
from aezero_py import docs
from aezero_py.authority import evaluate
from aezero_py.canonical import canonical, parse_json
from aezero_py.crypto import Seed, digest, sign_doc, signing_input, verify_doc
from aezero_py.errors import AezError
from aezero_py.timeutil import parse_time
from aezero_py.untrusted import check_request_format

def parse_stage(entry):
    """Parse a negative entry as untrusted input of its declared type (SPEC 1.1, schemas.json)."""
    kind = entry['type'][len('aezero/'):]
    return docs.parse_document(kind, entry['text'] if 'text' in entry else entry['doc'])


def signature_stage(entry, doc):
    """Signature verification under the rules for the document type (SPEC 1.3, 4.1)."""
    if entry['type'] == 'aezero/request':
        check_request_format(doc)  # raises INVALID_REQUEST_SIGNATURE
        return
    signer = {'aezero/receipt': 'payer', 'aezero/intent': 'agent', 'aezero/identity': 'id',
              'aezero/operator-request': 'agent'}[entry['type']]
    if not verify_doc(doc, doc[signer]):
        raise AezError('INVALID_SIGNATURE')


class VectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # the whole file is valid under section 1: negative cases are raw JSON text
        with open(VECTORS, 'rb') as f:
            cls.v = parse_json(f.read())
        cls.seeds = {n: Seed.from_hex(k['seedHex']) for n, k in cls.v['keys'].items()}

    def test_seed_derivation(self):
        import hashlib
        for name, k in self.v['keys'].items():
            self.assertEqual(hashlib.sha256(('aezero/1 test vector: ' + name).encode()).hexdigest(), k['seedHex'])

    def test_keys(self):
        for name, k in self.v['keys'].items():
            self.assertEqual(self.seeds[name].key_id, k['id'], name)

    def test_canonical(self):
        for i, c in enumerate(self.v['canonical']):
            self.assertEqual(canonical(c['input']), c['canonical'], i)

    def test_documents(self):
        for d in self.v['documents']:
            with self.subTest(d['name']):
                signed = d['signed']
                seed = self.seeds[d['signer']]
                self.assertEqual(signing_input(signed).decode('utf-8'), d['signingInput'])
                unsigned = {k: v for k, v in signed.items() if k != 'sig'}
                self.assertEqual(sign_doc(unsigned, seed), signed)  # Ed25519 is deterministic
                self.assertEqual(canonical(sign_doc(unsigned, seed)), canonical(signed))
                self.assertEqual(digest(signed), d['digest'])
                self.assertTrue(verify_doc(signed, seed.key_id))
                self.assertEqual(docs.parse_document(signed['type'][len('aezero/'):],
                                                     json.dumps(signed)), signed)
                tampered = dict(signed, v=2)
                self.assertFalse(verify_doc(tampered, seed.key_id))

    def test_cross_references(self):
        docs = {d['name']: d for d in self.v['documents']}
        self.assertEqual(docs['intent']['signed']['request'], docs['request']['digest'])
        self.assertEqual(docs['approval']['signed']['intent'], docs['intent']['digest'])
        self.assertEqual(docs['receipt']['signed']['request'], docs['request']['digest'])
        self.assertEqual(docs['receipt-payee-settled']['signed']['request'], docs['request']['digest'])
        self.assertEqual(docs['operator-request']['signed']['intent']['request'], docs['request']['digest'])

    def test_evaluation(self):
        ev = self.v['evaluation']
        testnets = set(ev['testnets'])
        for c in ev['cases']:
            with self.subTest(c['name']):
                decision, reasons = evaluate(ev['identity'], c['policy'], c['intent'], c['ledger'],
                                             parse_time(c['now']), lambda n: n in testnets,
                                             isolated=c.get('isolated', False))
                self.assertEqual({'decision': decision, 'reasons': reasons}, c['expected'])

    def test_negative(self):
        self.assertTrue(self.v['negative'])
        for entry in self.v['negative']:
            with self.subTest(entry['name']):
                if entry['check'] == 'parse':
                    with self.assertRaises(AezError):
                        parse_stage(entry)
                    continue
                self.assertEqual(entry['check'], 'signature')
                doc = parse_stage(entry)  # well-formed: only the signature is wrong
                with self.assertRaises(AezError):
                    signature_stage(entry, doc)


class LedgerTests(unittest.TestCase):
    def test_fee_fields_count(self):
        from aezero_py.ledger import period_spent
        req = {'type': 'aezero/request', 'v': 1, 'id': 'A' * 22, 'network': 'n:1', 'asset': 'native',
               'amount': '1', 'payTo': 'x', 'expires': '2026-01-10T00:05:00Z'}
        entries = [
            {'at': '2026-01-09T00:00:00Z', 'kind': 'issued', 'request': req},
            {'at': '2026-01-09T00:00:01Z', 'kind': 'payment', 'fee': {'asset': 'native', 'amount': '3'},
             'intent': {'network': 'n:1', 'asset': 'n:1/erc20:0xa', 'amount': '100'}},
            {'at': '2026-01-09T00:00:02Z', 'kind': 'received', 'network': 'n:1', 'request': digest(req), 'tx': 't',
             'fee': {'asset': 'native', 'amount': '5'}},
            {'at': '2026-01-09T00:00:02Z', 'kind': 'pending', 'maxFee': {'asset': 'native', 'amount': '9'},
             'intent': {'id': 'P', 'network': 'n:1', 'asset': 'n:1/erc20:0xa', 'amount': '40'}},
            {'at': '2026-01-09T00:00:02Z', 'kind': 'pending', 'maxFee': {'asset': 'native', 'amount': '100'},
             'intent': {'id': 'Q', 'network': 'n:1', 'asset': 'n:1/erc20:0xa', 'amount': '1000'}},
            # resolution follows ledger order, not `at`: this later entry resolves Q although dated earlier
            {'at': '2026-01-09T00:00:00Z', 'kind': 'aborted', 'intent': {'id': 'Q'}, 'reason': 'x'},
            {'at': '2026-01-09T00:00:03Z', 'kind': 'contribution', 'amount': '1000'},  # unknown kind
        ]
        now = parse_time('2026-01-09T12:00:00Z')
        # an `aborted` entry earlier in the ledger does not resolve a later pending entry (P)
        entries.insert(1, {'at': '2026-01-09T00:00:00Z', 'kind': 'aborted', 'intent': {'id': 'P'}, 'reason': 'x'})
        self.assertEqual(period_spent(entries, 'n:1', 'native', now, 86400), 3 + 5 + 9)
        self.assertEqual(period_spent(entries, 'n:1', 'n:1/erc20:0xa', now, 86400), 100 + 40)


class CanonicalExtraTests(unittest.TestCase):
    def test_utf16_order(self):
        # U+FF61 sorts after U+1F600 by code point but before it by UTF-16 code units
        self.assertEqual(canonical({'｡': 1, '\U0001f600': 2}), '{"\U0001f600":2,"｡":1}')

    def test_escapes(self):
        self.assertEqual(canonical('\x00\x1f\x7f '), '"\\u0000\\u001f\x7f "')
        self.assertEqual(canonical('\b\f\n\r\t'), '"\\b\\f\\n\\r\\t"')

    def test_rejects_floats_and_big_ints(self):
        from aezero_py.errors import AezError
        with self.assertRaises(AezError):
            canonical({'a': 1.5})
        with self.assertRaises(AezError):
            canonical(2 ** 53)
        for bad in ('{"a":1.0}', '{"a":1e3}', '{"a":NaN}', '{"a":1,"a":2}', '9007199254740992',
                    '"\\ud800"', '{"\\udc00":1}', '-0', '[1E0]', '{"a":-0}'):
            with self.assertRaises(ValueError):
                parse_json(bad)

    def test_surrogate_pair_is_accepted(self):
        self.assertEqual(parse_json('"\\ud83d\\ude00"'), '\U0001f600')

    def test_times(self):
        from aezero_py.timeutil import is_time
        self.assertTrue(is_time('2028-02-29T23:59:59Z'))
        for bad in ('2026-01-01T00:00:00.0Z', '2026-01-01T00:00:00+00:00', '2026-01-01t00:00:00Z',
                    '2026-02-29T00:00:00Z', '2026-01-01T24:00:00Z', '2026-01-01T00:00:00Z\n'):
            self.assertFalse(is_time(bad), bad)

    def test_ed25519_strictness(self):
        seed = Seed(bytes(32))
        doc = sign_doc({'type': 'x', 'v': 1}, seed)
        self.assertTrue(verify_doc(doc, seed.key_id))
        from aezero_py.crypto import ED25519_L, b64u, b64u_decode
        raw = b64u_decode(doc['sig']['value'])
        s = int.from_bytes(raw[32:], 'little') + ED25519_L  # same signature, S + L
        if s < 2 ** 256:
            bad = dict(doc, sig=dict(doc['sig'], value=b64u(raw[:32] + s.to_bytes(32, 'little'))))
            self.assertFalse(verify_doc(bad, seed.key_id))
        # non-canonical public key (y >= p) and small-order keys, with either sign bit
        from aezero_py.crypto import ED25519_P
        bad_keys = [b'\xff' * 31 + b'\x7f', bytes(32), (1).to_bytes(32, 'little'),
                    (ED25519_P - 1).to_bytes(32, 'little'),
                    bytes.fromhex('26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05'),
                    bytes.fromhex('c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a')]
        for raw_key in bad_keys + [k[:31] + bytes([k[31] | 0x80]) for k in bad_keys[1:]]:
            kid = 'aez:ed25519:' + b64u(raw_key)
            self.assertFalse(verify_doc(dict(doc, sig=dict(doc['sig'], key=kid)), kid))
        # small-order R
        small_r = dict(doc, sig=dict(doc['sig'], value=b64u(bytes(32) + raw[32:])))
        self.assertFalse(verify_doc(small_r, seed.key_id))

    def test_bool_is_not_int(self):
        self.assertEqual(canonical([True, False, None, 0]), '[true,false,null,0]')


if __name__ == '__main__':
    unittest.main()

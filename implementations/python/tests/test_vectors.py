import json
import unittest

from helpers import VECTORS  # noqa: F401  (sets sys.path)
from aezero_py.authority import evaluate
from aezero_py.canonical import canonical, parse_json
from aezero_py.crypto import Seed, digest, sign_doc, signing_input, verify_doc
from aezero_py.timeutil import parse_time


class VectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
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
                tampered = dict(signed, v=2)
                self.assertFalse(verify_doc(tampered, seed.key_id))

    def test_cross_references(self):
        docs = {d['name']: d for d in self.v['documents']}
        self.assertEqual(docs['intent']['signed']['request'], docs['request']['digest'])
        self.assertEqual(docs['approval']['signed']['intent'], docs['intent']['digest'])
        self.assertEqual(docs['receipt']['signed']['request'], docs['request']['digest'])

    def test_evaluation(self):
        ev = self.v['evaluation']
        testnets = set(ev['testnets'])
        for c in ev['cases']:
            with self.subTest(c['name']):
                decision, reasons = evaluate(ev['identity'], c['policy'], c['intent'], c['ledger'],
                                             parse_time(c['now']), lambda n: n in testnets)
                self.assertEqual({'decision': decision, 'reasons': reasons}, c['expected'])
                # every case intent is validly signed by the agent
                self.assertTrue(verify_doc(c['intent'], ev['identity']['id']))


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
        for bad in ('{"a":1.0}', '{"a":1e3}', '{"a":NaN}', '{"a":1,"a":2}', '9007199254740992'):
            with self.assertRaises(ValueError):
                parse_json(bad)

    def test_bool_is_not_int(self):
        self.assertEqual(canonical([True, False, None, 0]), '[true,false,null,0]')


if __name__ == '__main__':
    unittest.main()

import datetime
import json
import os
import unittest

from helpers import NOW, World, policy_fields
from aezero_py import authority, docs, untrusted
from aezero_py.adapters.aezsim import NETWORK, AezsimAdapter
from aezero_py.crypto import Seed, digest, sign_doc, verify_doc
from aezero_py.errors import AezError
from aezero_py.exchange import Signer
from aezero_py.identity import Home
from aezero_py.wallet import UNKNOWN, TransferResult

LATER = NOW + datetime.timedelta(seconds=10)


class FlowTests(unittest.TestCase):
    def setUp(self):
        self.w = World()

    def tearDown(self):
        self.w.close()

    def test_full_flow(self):
        req = self.w.request()
        r = self.w.payer.pay(req, NOW)
        self.assertEqual(r['status'], 'paid', r)
        v = self.w.payee.verify_receipt(r['receipt'], LATER)
        self.assertTrue(v['ok'], v)
        self.assertEqual(self.w.payee_adapter.balance(NETWORK, self.w.payee_wallet['address'], 'native'), 250)
        kinds = [e['kind'] for e in self.w.payer_home.ledger.read()]
        self.assertEqual(kinds, ['pending', 'payment'])
        self.assertEqual([e['kind'] for e in self.w.payee_home.ledger.read()], ['issued', 'received'])

    def test_identity_persists_and_is_public(self):
        ident = self.w.payer_home.load_identity()
        self.assertEqual(ident['seq'], 2)  # init(0) + wallet(1) + operator(2)
        self.assertEqual(ident['operator'], self.w.operator.key_id)
        with self.assertRaises(AezError) as cm:
            self.w.payer_home.set_operator(Seed(os.urandom(32)).key_id)
        self.assertEqual(cm.exception.code, 'OPERATOR_IMMUTABLE')
        # copying the home moves the identity
        import shutil
        dst = os.path.join(self.w.tmp.name, 'copy')
        shutil.copytree(self.w.payer_home.path, dst)
        self.assertEqual(Home(dst).load_identity()['id'], ident['id'])

    def test_only_plain_terms_are_accepted(self):
        # draft 0.3 removed the AEZERO 402 body: terms travel as plain documents (SPEC 5)
        req = self.w.request()
        body = {'extensions': {'aezero': {'protocol': 'aezero/1', 'request': req}}}
        with self.assertRaises(AezError) as cm:
            untrusted.extract_request(body)
        self.assertEqual(cm.exception.code, 'INVALID_REQUEST')
        self.assertEqual(untrusted.extract_request(req)['doc'], req)

    def test_request_unknown_fields_are_kept_for_digest_but_hidden_from_view(self):
        payee = Seed(os.urandom(32))
        req = sign_doc({'type': 'aezero/request', 'v': 1, 'id': 'A' * 22, 'network': NETWORK,
                        'asset': 'native', 'amount': '1', 'payTo': 'aezsim1' + '0' * 40,
                        'expires': '2026-01-10T00:05:00Z', 'payee': payee.key_id,
                        'script': 'rm -rf /'}, payee)
        ex = untrusted.extract_request(req)
        self.assertNotIn('script', ex['view'])
        self.assertIn('request.script', ex['ignored'])
        untrusted.check_request_format(ex['doc'])  # signature covers the unknown field

    def test_invalid_payee_signature(self):
        req = self.w.request()
        bad = dict(req, amount='1')
        self.assertEqual(self.w.payer.pay(bad, NOW)['reasons'], ['INVALID_REQUEST_SIGNATURE'])
        nopayee = {k: v for k, v in req.items() if k != 'payee'}
        self.assertEqual(self.w.payer.pay(nopayee, NOW)['reasons'], ['INVALID_REQUEST_SIGNATURE'])
        unsigned = {k: v for k, v in req.items() if k != 'sig'}
        self.assertEqual(self.w.payer.pay(unsigned, NOW)['reasons'], ['INVALID_REQUEST_SIGNATURE'])

    def test_unsigned_request_without_payee_is_allowed(self):
        req = {'type': 'aezero/request', 'v': 1, 'id': 'Q' * 22, 'network': NETWORK, 'asset': 'native',
               'amount': '5', 'payTo': self.w.payee_wallet['address'], 'expires': '2026-01-10T00:05:00Z'}
        self.assertEqual(self.w.payer.pay(req, NOW)['status'], 'paid')

    def test_expired_request(self):
        req = self.w.request(ttl=60)
        # half-open: expired exactly at `expires` (SPEC 1.5, 4.4)
        r = self.w.payer.pay(req, NOW + datetime.timedelta(seconds=60))
        self.assertEqual(r, {'status': 'refused', 'reasons': ['REQUEST_EXPIRED']})
        req = self.w.request(ttl=60)
        self.assertEqual(self.w.payer.pay(req, NOW + datetime.timedelta(seconds=59))['status'], 'paid')

    def test_over_payment_limit(self):
        r = self.w.payer.pay(self.w.request('1001'), NOW)
        self.assertEqual((r['status'], r['reasons']), ('denied', ['OVER_PAYMENT_LIMIT']))

    def test_over_period_limit(self):
        for _ in range(3):
            self.assertEqual(self.w.payer.pay(self.w.request('500'), NOW)['status'], 'paid')
        r = self.w.payer.pay(self.w.request('1'), NOW)
        self.assertEqual(r['reasons'], ['OVER_PERIOD_LIMIT'])
        # a day later the budget is free again
        nxt = NOW + datetime.timedelta(seconds=86400)
        self.assertEqual(self.w.payer.pay(self.w.request('1', now=nxt), nxt)['status'], 'paid')

    def test_mainnet_refused_even_when_the_mandate_enables_it(self):
        # an unisolated signer refuses mainnet whatever the mandate says (SPEC 3.3 step 2, 3.6)
        class Main(AezsimAdapter):
            networks = ('aezsim:main',)
            testnets = ()
        main = Main(self.w.state)
        self.w.payer_home.create_wallet(main, 'aezsim:main')
        req = {'type': 'aezero/request', 'v': 1, 'id': 'M' * 22, 'network': 'aezsim:main', 'asset': 'native',
               'amount': '5', 'payTo': 'aezsim1' + '0' * 40, 'expires': '2026-01-10T00:05:00Z'}
        signer = Signer(self.w.payer_home, [main])
        st = signer.status(NOW)
        self.assertEqual((st['isolation'], st['networks']['aezsim:main']), ('unverified', 'mainnet'))
        self.assertTrue(st['mandate']['valid'])
        for i, mainnet in enumerate((False, True)):
            pol = authority.make_policy(policy_fields(
                self.w.payer_id, issued='2026-01-0%dT00:00:00Z' % (2 + i), mainnet=mainnet,
                networks=[NETWORK, 'aezsim:main'], limits=[
                    {'network': 'aezsim:main', 'asset': 'native', 'maxPerPayment': '9', 'maxPerPeriod': '9',
                     'periodSeconds': 60}]), self.w.operator)
            self.w.payer_home.install_policy(pol, NOW)
            self.assertEqual(signer.pay(req, NOW)['reasons'], ['MAINNET_DISABLED'])

    def test_policy_by_wrong_key_is_ignored(self):
        pol = authority.make_policy(policy_fields(self.w.payer_id, issued='2026-01-02T00:00:00Z'),
                                    Seed(os.urandom(32)))
        with self.assertRaises(AezError) as cm:
            self.w.payer_home.install_policy(pol, NOW)
        self.assertEqual(cm.exception.code, 'INVALID_POLICY')
        # written behind the signer's back, it is still ignored by evaluation
        with open(self.w.payer_home.policy_path, 'w') as f:
            json.dump(pol, f)
        r = self.w.payer.pay(self.w.request(), NOW)
        self.assertEqual(r['reasons'], ['NO_POLICY'])

    def test_stale_mandate(self):
        home = self.w.payer_home
        newer = authority.make_policy(policy_fields(self.w.payer_id, issued='2026-01-05T00:00:00Z'),
                                      self.w.operator)
        home.install_policy(newer, NOW)
        for issued, expires, code in (
                ('2026-01-05T00:00:00Z', '2026-02-01T00:00:00Z', 'STALE_MANDATE'),  # not later
                ('2026-01-03T00:00:00Z', '2026-02-01T00:00:00Z', 'STALE_MANDATE'),  # older
                ('2026-01-06T00:00:00Z', '2026-01-10T00:00:00Z', 'INVALID_POLICY'),  # expires now
                ('2026-01-11T00:00:00Z', '2026-02-01T00:00:00Z', 'INVALID_POLICY')):  # not yet current
            with self.subTest(issued=issued, expires=expires):
                pol = authority.make_policy(policy_fields(self.w.payer_id, issued=issued, expires=expires),
                                            self.w.operator)
                with self.assertRaises(AezError) as cm:
                    home.install_policy(pol, NOW)
                self.assertEqual(cm.exception.code, code)
        # the installed mandate blocks older ones even after it expires
        later = NOW + datetime.timedelta(days=30)
        pol = authority.make_policy(policy_fields(self.w.payer_id, issued='2026-01-04T00:00:00Z',
                                                  expires='2026-03-01T00:00:00Z'), self.w.operator)
        with self.assertRaises(AezError) as cm:
            home.install_policy(pol, later)
        self.assertEqual(cm.exception.code, 'STALE_MANDATE')
        self.assertEqual(home.load_policy(), newer)

    def test_no_operator_no_spending(self):
        h = Home(os.path.join(self.w.tmp.name, 'lonely'))
        h.init(NOW)
        h.create_wallet(self.w.adapter, NETWORK)
        with self.assertRaises(AezError) as cm:
            h.install_policy(self.w.policy, NOW)
        self.assertEqual(cm.exception.code, 'INVALID_POLICY')
        with open(h.policy_path, 'w') as f:
            json.dump(self.w.policy, f)
        r = Signer(h, [self.w.adapter]).pay(self.w.request(), NOW)
        self.assertEqual(r['reasons'], ['NO_POLICY'])

    def test_clock_rollback(self):
        self.assertEqual(self.w.payer.pay(self.w.request(), NOW)['status'], 'paid')
        earlier = NOW - datetime.timedelta(seconds=1)
        self.assertEqual(self.w.payer.pay(self.w.request(), earlier)['reasons'], ['CLOCK_ROLLBACK'])
        home = self.w.payer_home
        for op in (lambda: home.load_identity(earlier), lambda: self.w.payer.reconcile(earlier),
                   lambda: home.install_policy(self.w.policy, earlier), lambda: self.w.payer.status(earlier),
                   lambda: home.create_wallet(self.w.adapter, NETWORK, earlier)):
            with self.assertRaises(AezError) as cm:
                op()
            self.assertEqual(cm.exception.code, 'CLOCK_ROLLBACK')
        self.assertEqual(self.w.payer.reconcile(NOW), [])

    def test_fees_count_against_the_mandate(self):
        class Fees(AezsimAdapter):
            def max_fee(self, network, asset):
                return {'asset': 'aezsim:testnet/fee:token', 'amount': '7'}
        signer = Signer(self.w.payer_home, [Fees(self.w.state)])
        # no limits entry for the fee asset
        self.assertEqual(signer.pay(self.w.request(), NOW)['reasons'], ['FEES_NOT_ALLOWED'])
        # maxPerPayment does not apply to fees (SPEC 3.2)
        fee_limit = {'network': NETWORK, 'asset': 'aezsim:testnet/fee:token', 'maxPerPayment': '1',
                     'maxPerPeriod': '20', 'periodSeconds': 86400}
        pol = authority.make_policy(policy_fields(
            self.w.payer_id, issued='2026-01-02T00:00:00Z',
            limits=policy_fields(self.w.payer_id)['limits'] + [fee_limit]), self.w.operator)
        self.w.payer_home.install_policy(pol, NOW)
        self.assertEqual(signer.pay(self.w.request(), NOW)['status'], 'paid')
        pending = [e for e in self.w.payer_home.ledger.read() if e['kind'] == 'pending'][-1]
        self.assertEqual(pending['maxFee'], {'asset': 'aezsim:testnet/fee:token', 'amount': '7'})
        # a fee paid outside a payment uses up the fee budget: 14 + 7 > 20
        self.w.payer_home.ledger.append({'kind': 'fee', 'network': NETWORK, 'asset': 'aezsim:testnet/fee:token',
                                         'amount': '14', 'tx': 'x'}, NOW)
        self.assertEqual(signer.pay(self.w.request(), NOW)['reasons'], ['FEES_NOT_ALLOWED'])
        # and a native fee recorded on a payment counts against the native period limit
        self.w.payer_home.ledger.append({'kind': 'fee', 'network': NETWORK, 'asset': 'native',
                                         'amount': '1250', 'tx': 'y'}, NOW)
        self.assertEqual(self.w.payer.pay(self.w.request(), NOW)['reasons'], ['OVER_PERIOD_LIMIT'])

    def test_mandate_request(self):
        r = self.w.payer.mandate_request(policy_fields(self.w.payer_id), NOW)
        self.assertIsNone(docs.validate('operator-request', r))
        self.assertEqual((r['kind'], r['wallets']), ('mandate', [self.w.payer_wallet]))
        self.assertNotIn('sig', r['draft'])
        self.assertTrue(verify_doc(r, self.w.payer_id))
        # the operator signs the reviewed draft
        pol = authority.make_policy(dict(r['draft'], issued='2026-01-02T00:00:00Z'), self.w.operator)
        self.w.payer_home.install_policy(pol, NOW)

    def test_no_adapter_no_wallet(self):
        req = self.w.request()
        self.assertEqual(Signer(self.w.payer_home, []).pay(req, NOW)['reasons'], ['NO_ADAPTER'])
        h = Home(os.path.join(self.w.tmp.name, 'nowallet'))
        h.init(NOW)
        self.assertEqual(Signer(h, [self.w.adapter]).pay(req, NOW)['reasons'], ['NO_WALLET'])

    def test_insufficient_funds(self):
        w = World(fund=100)
        try:
            r = w.payer.pay(w.request('250'), NOW)
            self.assertEqual(r['status'], 'insufficient-funds')
            fr = r['operatorRequest']
            self.assertEqual((fr['kind'], fr['amount']), ('funding', '250'))  # the payment amount
            self.assertIsNone(docs.validate('operator-request', fr))
            self.assertTrue(verify_doc(fr, w.payer_id))
            self.assertEqual(w.payer_home.ledger.read(), [])
        finally:
            w.close()


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        self.w = World(payees=['aezsim1' + '0' * 40])

    def tearDown(self):
        self.w.close()

    def test_payee_not_allowed_needs_approval(self):
        req = self.w.request('100')
        r = self.w.payer.pay(req, NOW)
        self.assertEqual((r['status'], r['reasons']), ('approval-required', ['PAYEE_NOT_ALLOWED']))
        req_doc = r['operatorRequest']
        self.assertEqual((req_doc['type'], req_doc['kind']), ('aezero/operator-request', 'approval'))
        self.assertEqual((req_doc['intent'], req_doc['reasons']), (r['intent'], ['PAYEE_NOT_ALLOWED']))
        self.assertIsNone(docs.validate('operator-request', req_doc))
        self.assertEqual(self.w.payee_adapter.balance(NETWORK, self.w.payee_wallet['address'], 'native'), 0)
        appr = self.w.approve(r['intent'])
        r2 = self.w.payer.pay(req, NOW, intent=r['intent'], approval=appr)
        self.assertEqual(r2['status'], 'paid', r2)
        self.assertTrue(self.w.payee.verify_receipt(r2['receipt'], NOW)['ok'])
        # reused approval
        r3 = self.w.payer.pay(req, NOW, intent=r['intent'], approval=appr)
        self.assertEqual(r3['status'], 'refused')
        kinds = [e['kind'] for e in self.w.payer_home.ledger.read()]
        self.assertEqual(kinds, ['approval-used', 'pending', 'payment'])

    def test_reused_approval_on_second_request(self):
        # an approval digest already consumed is refused even if the payment is new
        req = self.w.request('100')
        r = self.w.payer.pay(req, NOW)
        appr = self.w.approve(r['intent'])
        self.assertEqual(self.w.payer.pay(req, NOW, intent=r['intent'], approval=appr)['status'], 'paid')
        entries = self.w.payer_home.ledger.read()
        with self.assertRaises(AezError) as cm:
            authority.check_approval(appr, r['intent'], self.w.payer_home.load_identity(), entries, NOW)
        self.assertEqual(cm.exception.code, 'APPROVAL_REUSED')

    def test_bad_approvals(self):
        req = self.w.request('100')
        r = self.w.payer.pay(req, NOW)
        intent = r['intent']
        other = self.w.payer.pay(self.w.request('100'), NOW)['intent']
        cases = {
            'APPROVAL_MISMATCH': self.w.approve(other),
            'APPROVAL_EXPIRED': self.w.approve(intent, expires='2026-01-10T00:00:00Z'),  # expires == now
            'INVALID_APPROVAL': self.w.approve(intent, key=Seed(os.urandom(32))),
        }
        for code, appr in cases.items():
            with self.subTest(code):
                out = self.w.payer.pay(req, NOW, intent=intent, approval=appr)
                self.assertEqual(out, {'status': 'refused', 'reasons': [code]})
        self.assertEqual(self.w.payer_home.ledger.read(), [])

    def test_approval_cannot_override_deny(self):
        req = self.w.request('1001')
        r = self.w.payer.pay(req, NOW)
        self.assertEqual(r['status'], 'denied')
        out = self.w.payer.pay(req, NOW, intent=r['intent'], approval=self.w.approve(r['intent']))
        self.assertEqual(out['status'], 'denied')

    def test_operator_tool_verifies_requests(self):
        r = self.w.payer.pay(self.w.request('100'), NOW)
        op = r['operatorRequest']
        self.assertEqual(authority.intent_for_approval(op), r['intent'])
        intruder = Seed(os.urandom(32))
        cases = {'INVALID_OPERATOR_REQUEST': dict(op, reasons=['NONE']),  # altered after signing
                 'INVALID_INTENT': sign_doc(dict(r['intent'], amount='1'), intruder)}
        for code, obj in cases.items():
            with self.assertRaises(AezError) as cm:
                authority.intent_for_approval(obj)
            self.assertEqual(cm.exception.code, code)

    def test_both_approval_reasons(self):
        r = self.w.payer.pay(self.w.request('600'), NOW)
        self.assertEqual(r['reasons'], ['PAYEE_NOT_ALLOWED', 'OVER_APPROVAL_THRESHOLD'])

    def test_intent_mismatch(self):
        req = self.w.request('100')
        intent = self.w.payer.pay(req, NOW)['intent']
        other = self.w.request('100')
        out = self.w.payer.pay(other, NOW, intent=intent, approval=self.w.approve(intent))
        self.assertEqual(out['reasons'], ['INTENT_MISMATCH'])

    def test_forged_intent(self):
        req = self.w.request('100')
        intent = self.w.payer.pay(req, NOW)['intent']
        forged = sign_doc(intent, Seed(os.urandom(32)))
        out = self.w.payer.pay(req, NOW, intent=forged, approval=self.w.approve(forged))
        self.assertEqual(out['reasons'], ['INVALID_INTENT'])


class VerificationTests(unittest.TestCase):
    def setUp(self):
        self.w = World()

    def tearDown(self):
        self.w.close()

    def _paid(self, amount='250'):
        req = self.w.request(amount)
        r = self.w.payer.pay(req, NOW)
        self.assertEqual(r['status'], 'paid')
        return req, r['receipt']

    def test_forged_signature(self):
        _, rc = self._paid()
        forged = sign_doc(rc, Seed(os.urandom(32)))
        self.assertEqual(self.w.payee.verify_receipt(forged, NOW)['code'], 'INVALID_RECEIPT')

    def test_receipt_for_different_request(self):
        req, rc = self._paid()
        req2 = self.w.request()
        fake = self.w.payer_home.sign_as_identity(dict(rc, request=digest(req2)))
        self.assertEqual(self.w.payee.verify_receipt(fake, NOW)['code'], 'WRONG_REFERENCE')
        unknown = self.w.payer_home.sign_as_identity(dict(rc, request='sha256:' + '0' * 64))
        self.assertEqual(self.w.payee.verify_receipt(unknown, NOW)['code'], 'UNKNOWN_REQUEST')

    def test_nonexistent_tx(self):
        _, rc = self._paid()
        fake = self.w.payer_home.sign_as_identity(dict(rc, settlement={'network': NETWORK, 'tx': 'f' * 64}))
        self.assertEqual(self.w.payee.verify_receipt(fake, NOW)['code'], 'NOT_SETTLED')

    def test_underpaying_tx(self):
        req = self.w.request('300')
        # transfer only 200 with the correct reference, outside the signer
        seed = self.w.payer_home._wallet_seed(NETWORK)
        res = self.w.adapter.transfer(NETWORK, seed, req['payTo'], 'native', 200, digest(req))
        rc = self.w.payer_home.sign_as_identity({
            'type': 'aezero/receipt', 'v': 1, 'request': digest(req), 'payer': self.w.payer_id,
            'settlement': {'network': NETWORK, 'tx': res.tx}, 'created': '2026-01-10T00:00:00Z'})
        self.assertEqual(self.w.payee.verify_receipt(rc, NOW)['code'], 'NOT_SETTLED')

    def test_replay(self):
        _, rc = self._paid()
        self.assertTrue(self.w.payee.verify_receipt(rc, NOW)['ok'])
        self.assertEqual(self.w.payee.verify_receipt(rc, NOW)['code'], 'REPLAY')

    def test_settlement_misattribution(self):
        # someone else pays the same payTo for request A; receipt for request B cites it
        reqA, rcA = self._paid()
        reqB = self.w.request()
        fake = self.w.payer_home.sign_as_identity(dict(rcA, request=digest(reqB)))
        self.assertEqual(self.w.payee.verify_receipt(fake, NOW)['code'], 'WRONG_REFERENCE')

    def test_expiry_not_checked_at_verification(self):
        # SPEC 4.6 step 2: `expires` limits when a payer may start paying
        _, rc = self._paid()
        out = self.w.payee.verify_receipt(rc, NOW + datetime.timedelta(seconds=301))
        self.assertTrue(out['ok'], out)
        self.assertFalse(out['identified'])  # aezsim payments are anonymous (SPEC 4.2)
        entry = self.w.payee_home.ledger.read()[-1]
        self.assertEqual((entry['kind'], entry['network'], entry['bound'], entry['reference']),
                         ('received', NETWORK, False, rc['request']))

    def test_payee_settled_receipt_without_tx(self):
        req, rc = self._paid()
        settlement = {'network': NETWORK, 'from': self.w.payer_wallet['address'], 'nonce': '0x' + 'ab' * 32}
        r2 = self.w.payer_home.sign_as_identity(dict(rc, settlement=settlement))
        self.assertIsNone(docs.validate('receipt', r2))
        self.assertEqual(self.w.payee.verify_receipt(r2, NOW)['code'], 'NOT_SETTLED')


class CrashAfter(AezsimAdapter):
    """Settles, then reports an unknown outcome (crash after settlement)."""
    def transfer(self, *a, **k):
        super().transfer(*a, **k)
        return TransferResult(UNKNOWN, reason='CRASH')


class CrashBefore(AezsimAdapter):
    """Transfer never lands, outcome unknown to the signer."""
    def transfer(self, *a, **k):
        return TransferResult(UNKNOWN, reason='CRASH')


NO_THRESHOLD = [{'network': NETWORK, 'asset': 'native', 'maxPerPayment': '1000', 'maxPerPeriod': '1500',
                 'periodSeconds': 86400}]


class HardeningTests(unittest.TestCase):
    def test_interrupted_after_settlement(self):
        w = World(adapter_cls=CrashAfter, limits=NO_THRESHOLD)
        try:
            req = w.request('1000')
            self.assertEqual(w.payer.pay(req, NOW)['status'], 'unresolved')
            self.assertEqual(w.payer.pay(req, NOW)['reasons'], ['PAYMENT_PENDING'])
            # counts against the budget (1000 + 600 > 1500)
            self.assertEqual(w.payer.pay(w.request('600'), NOW)['reasons'], ['OVER_PERIOD_LIMIT'])
            res = Signer(w.payer_home, [w.payee_adapter]).reconcile(NOW)
            self.assertEqual(res[0]['status'], 'paid')
            self.assertTrue(w.payee.verify_receipt(res[0]['receipt'], NOW)['ok'])
            self.assertEqual(w.payer.pay(req, NOW)['reasons'], ['DUPLICATE_PAYMENT'])
        finally:
            w.close()

    def test_interrupted_before_settlement(self):
        w = World(adapter_cls=CrashBefore, limits=NO_THRESHOLD)
        try:
            req = w.request('1000')
            self.assertEqual(w.payer.pay(req, NOW)['status'], 'unresolved')
            self.assertEqual(w.payer.pay(w.request('600'), NOW)['reasons'], ['OVER_PERIOD_LIMIT'])
            res = Signer(w.payer_home, [w.payee_adapter]).reconcile(NOW)
            self.assertEqual(res[0]['status'], 'aborted')
            ok = Signer(w.payer_home, [w.payee_adapter])
            self.assertEqual(ok.pay(req, NOW)['status'], 'paid')  # budget freed, request payable again
            self.assertEqual(ok.pay(w.request('500'), NOW)['status'], 'paid')
            self.assertEqual(ok.pay(w.request('1'), NOW)['reasons'], ['OVER_PERIOD_LIMIT'])
        finally:
            w.close()

    def test_torn_ledger(self):
        w = World()
        try:
            self.assertEqual(w.payer.pay(w.request(), NOW)['status'], 'paid')
            with open(w.payer_home.ledger.path, 'ab') as f:
                f.write(b'{"at":"2026-01-10T00:00:00Z","kind":"pay')
            self.assertEqual(w.payer.pay(w.request(), NOW)['reasons'], ['CORRUPTED_STATE'])
            with open(w.payer_home.ledger.path, 'ab') as f:
                f.write(b'ment"}\n')
            self.assertEqual(w.payer.pay(w.request(), NOW)['reasons'], ['CORRUPTED_STATE'])
            os.remove(w.payer_home.ledger.path)
            self.assertEqual(w.payer.pay(w.request(), NOW)['reasons'], ['CORRUPTED_STATE'])
        finally:
            w.close()

    def test_tampered_identity(self):
        w = World()
        try:
            with open(w.payer_home.identity_path) as f:
                ident = json.load(f)
            ident['operator'] = Seed(os.urandom(32)).key_id
            with open(w.payer_home.identity_path, 'w') as f:
                json.dump(ident, f)
            self.assertEqual(w.payer.pay(w.request(), NOW)['reasons'], ['INVALID_IDENTITY'])
            # re-signed by a different key: id no longer matches the secret key
            other = Seed(os.urandom(32))
            ident['id'] = other.key_id
            with open(w.payer_home.identity_path, 'w') as f:
                json.dump(sign_doc(ident, other), f)
            self.assertEqual(w.payer.pay(w.request(), NOW)['reasons'], ['INVALID_IDENTITY'])
        finally:
            w.close()

    def test_insecure_state(self):
        w = World()
        try:
            os.chmod(w.payer_home.key_path, 0o644)
            self.assertEqual(w.payer.pay(w.request(), NOW)['reasons'], ['INSECURE_STATE'])
            os.chmod(w.payer_home.key_path, 0o600)
            os.chmod(w.payer_home.secrets, 0o755)
            self.assertEqual(w.payer.pay(w.request(), NOW)['reasons'], ['INSECURE_STATE'])
            os.chmod(w.payer_home.secrets, 0o700)
            os.chmod(w.payer_home.ledger.path, 0o666)
            self.assertEqual(w.payer.pay(w.request(), NOW)['reasons'], ['INSECURE_STATE'])
            os.chmod(w.payer_home.ledger.path, 0o600)
            self.assertEqual(w.payer.pay(w.request(), NOW)['status'], 'paid')
        finally:
            w.close()

    def test_corrupted_policy_file(self):
        w = World()
        try:
            with open(w.payer_home.policy_path, 'w') as f:
                f.write('{"type": "aezero/pol')
            self.assertEqual(w.payer.pay(w.request(), NOW)['reasons'], ['CORRUPTED_STATE'])
        finally:
            w.close()

    def test_live_lock_times_out(self):
        w = World()
        try:
            import fcntl
            fd = os.open(os.path.join(w.payer_home.path, '.lock'), os.O_RDWR | os.O_CREAT, 0o600)
            # flock locks are per open file description, so this blocks the signer in-process too
            fcntl.flock(fd, fcntl.LOCK_EX)
            os.environ['AEZERO_LOCK_TIMEOUT'] = '0.2'
            try:
                self.assertEqual(w.payer.pay(w.request(), NOW)['reasons'], ['SIGNER_BUSY'])
            finally:
                del os.environ['AEZERO_LOCK_TIMEOUT']
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
            self.assertEqual(w.payer.pay(w.request(), NOW)['status'], 'paid')
        finally:
            w.close()

    def test_no_secret_in_outputs(self):
        w = World(payees=['nobody'])
        try:
            secrets = []
            for root, _, files in os.walk(w.payer_home.secrets):
                for n in files:
                    with open(os.path.join(root, n)) as f:
                        secrets.append(f.read().strip())
            req = w.request()
            outs = [w.payer.pay(req, NOW), w.payer.pay(dict(req, amount='9'), NOW)]
            outs.append(w.payer.pay(req, NOW, intent=outs[0]['intent'], approval=w.approve(outs[0]['intent'])))
            outs.append(repr(w.payer_home._identity_seed()))
            blob = json.dumps(outs)
            for name in ('identity.json', 'ledger.jsonl', 'policy.json'):
                with open(os.path.join(w.payer_home.path, name)) as f:
                    blob += f.read()
            with open(w.state) as f:
                blob += f.read()
            for s in secrets:
                self.assertEqual(len(s), 64)
                self.assertNotIn(s, blob)
        finally:
            w.close()


if __name__ == '__main__':
    unittest.main()

"""Payment (SPEC 4): payment terms, paying, receipts, payee verification, reconciliation.

The Signer is the only component that touches secret keys. Every result it returns
contains public data only. It is a local signer without isolation (SPEC 3.6), so it
reports `isolation: "unverified"` and refuses every mainnet network.
"""
import os

from . import authority, docs
from . import ledger as L
from .crypto import b64u, digest, verify_doc
from .errors import AezError
from .timeutil import add_seconds, format_time, utcnow
from .untrusted import check_request_format
from .wallet import NOT_TRANSFERRED, SETTLED, AdapterError

UNVERIFIED = 'unverified'


def new_id():
    return b64u(os.urandom(16))


def refused(code, **extra):
    out = {'status': 'refused', 'reasons': [code]}
    out.update(extra)
    return out


def _same_terms(intent, request, rd, agent):
    return isinstance(intent, dict) and intent.get('request') == rd \
        and intent.get('network') == request['network'] and intent.get('asset') == request['asset'] \
        and intent.get('amount') == request['amount'] and intent.get('payTo') == request['payTo'] \
        and intent.get('agent') == agent


class Signer:
    def __init__(self, home, adapters, known_testnets=()):
        """home: identity.Home. adapters: list of Adapter instances (injected)."""
        self.home = home
        self.adapters = list(adapters)
        self.known_testnets = set(known_testnets)

    # This implementation cannot verify any isolation property: it runs as the caller and
    # its state lives in the caller's account (SPEC 3.6 "Verification").
    isolation = UNVERIFIED

    def adapter_for(self, network):
        for a in self.adapters:
            if a.supports(network):
                return a
        return None

    def is_testnet(self, network):
        a = self.adapter_for(network)
        if a is not None:
            return a.classify(network) == 'testnet'
        return network in self.known_testnets

    def status(self, now=None):
        """The authority summary, with the isolation status (SPEC 3.6 "Verification")."""
        now = utcnow() if now is None else now
        with self.home.lock():
            ident, _, policy = self.home.load_state(now)
        valid = authority.policy_is_valid(policy, ident, now)
        mandate = None
        if isinstance(policy, dict):
            mandate = {k: policy.get(k) for k in ('issued', 'expires', 'mainnet', 'networks', 'limits', 'payees')}
            mandate['valid'] = bool(valid)
        return {'identity': ident['id'], 'operator': ident['operator'], 'isolation': self.isolation,
                'mandate': mandate,
                'networks': {w['network']: ('testnet' if self.is_testnet(w['network']) else 'mainnet')
                             for w in ident['wallets']}}

    def _sign(self, doc):
        return self.home.sign_as_identity(doc)

    # ------------------------------------------------------------------ payee side
    def create_request(self, now, amount, network, asset='native', ttl=300, memo=None):
        if not docs.is_amount(str(amount)) or not isinstance(ttl, int) or ttl < 1:
            raise AezError('INVALID_ARGUMENT')
        with self.home.lock():
            ident, _, _ = self.home.load_state(now)  # fail closed before writing
            w = self.home.find_wallet(ident, network)
            if w is None:
                raise AezError('NO_WALLET')
            req = {'type': 'aezero/request', 'v': 1, 'id': new_id(), 'network': network,
                   'asset': asset, 'amount': str(amount), 'payTo': w['address'],
                   'expires': format_time(add_seconds(now, ttl)), 'payee': ident['id']}
            if memo is not None:
                req['memo'] = memo
            req = self._sign(req)
            if docs.validate('request', req) is not None:
                raise AezError('INVALID_REQUEST')
            self.home.ledger.append({'kind': 'issued', 'request': req}, now)
            return req

    def verify_receipt(self, receipt, now):
        """SPEC 4.6. Returns {"ok": True, ...} or {"ok": False, "code": ...}."""
        try:
            with self.home.lock():
                return self._verify_locked(receipt, now)
        except AezError as e:
            return {'ok': False, 'code': e.code}

    def _verify_locked(self, receipt, now):
        _, entries, _ = self.home.load_state(now)
        # 1. signature by payer
        if docs.validate('receipt', receipt) is not None or not verify_doc(receipt, receipt['payer']):
            return {'ok': False, 'code': 'INVALID_RECEIPT'}
        # 2. terms we issued, same network; expiry is not checked here
        req = L.issued_requests(entries).get(receipt['request'])
        net = receipt['settlement']['network']
        if req is None or net != req['network']:
            return {'ok': False, 'code': 'UNKNOWN_REQUEST'}
        adapter = self.adapter_for(net)
        if adapter is None:
            return {'ok': False, 'code': 'NO_ADAPTER'}
        # 3. our own adapter confirms the transfer on the network. A receipt without `tx`
        # (payee-settled, SPEC 4.5) cannot be confirmed: no adapter here settles authorizations.
        tx = receipt['settlement'].get('tx')
        if tx is None:
            return {'ok': False, 'code': 'NOT_SETTLED'}
        try:
            rec = adapter.confirm(net, tx)
        except AdapterError:
            return {'ok': False, 'code': 'NETWORK_UNAVAILABLE'}
        if rec is None or rec.get('to') != req['payTo'] or rec.get('asset') != req['asset'] \
                or not docs.is_amount(rec.get('amount')) or int(rec['amount']) < int(req['amount']):
            return {'ok': False, 'code': 'NOT_SETTLED'}
        # 4. reference: bind(request, payer) for identified payments, the digest for anonymous ones
        reference = adapter.reference(receipt['request'], receipt['payer'])
        if rec.get('reference') != reference:
            return {'ok': False, 'code': 'WRONG_REFERENCE'}
        # 5. replay
        if L.received(entries, receipt['request'], tx):
            return {'ok': False, 'code': 'REPLAY'}
        self.home.ledger.append({'kind': 'received', 'network': net, 'request': receipt['request'], 'tx': tx,
                                 'reference': reference, 'payer': receipt['payer'],
                                 'bound': adapter.binds_payer, 'fee': None}, now)
        # an anonymous payment's `payer` is not proof of who paid (SPEC 4.6)
        return {'ok': True, 'request': receipt['request'], 'tx': tx,
                'identified': adapter.binds_payer}

    # ------------------------------------------------------------------ payer side
    def pay(self, request, now, intent=None, approval=None):
        """SPEC 4.4. `request` is the complete payment terms document as received."""
        if approval is not None and intent is None:
            return refused('INTENT_MISMATCH')
        try:
            with self.home.lock():
                return self._pay_locked(request, now, intent, approval)
        except AezError as e:
            return refused(e.code)

    def _pay_locked(self, request, now, intent, approval):
        # Refusals before evaluation, in the order of the SPEC 4.4 table.
        ident, entries, policy = self.home.load_state(now)
        check_request_format(request)  # INVALID_REQUEST, INVALID_REQUEST_SIGNATURE
        if authority.is_expired(request['expires'], now):
            return refused('REQUEST_EXPIRED')
        rd = digest(request)
        if L.has_payment_for(entries, rd):
            return refused('DUPLICATE_PAYMENT')
        if L.has_pending_for(entries, rd):
            return refused('PAYMENT_PENDING')
        network = request['network']
        adapter = self.adapter_for(network)
        if adapter is None:
            return refused('NO_ADAPTER')
        wallet = self.home.find_wallet(ident, network)
        if wallet is None:
            return refused('NO_WALLET')
        # INTENT_MISMATCH before evaluation (SPEC 4.4).
        if intent is None:
            intent = self._sign({
                'type': 'aezero/intent', 'v': 1, 'id': new_id(), 'agent': ident['id'], 'request': rd,
                'network': network, 'asset': request['asset'], 'amount': request['amount'],
                'payTo': request['payTo'], 'created': format_time(now)})
        elif not _same_terms(intent, request, rd, ident['id']):
            return refused('INTENT_MISMATCH')
        decision, reasons = authority.evaluate(ident, policy, intent, entries, now, self.is_testnet,
                                               self.isolation == 'verified')
        if decision == authority.DENY:
            return {'status': 'denied', 'reasons': reasons, 'intent': intent}
        # FEES_NOT_ALLOWED after evaluation, approval checks after both.
        max_fee = adapter.max_fee(network, request['asset'])
        if not authority.fees_allowed(policy, ident, entries, now, network, max_fee,
                                      (request['asset'], request['amount'])):
            return refused('FEES_NOT_ALLOWED')
        approval_digest = None
        if decision == authority.APPROVAL_REQUIRED:
            if approval is None:
                req = authority.operator_request('approval', ident['id'], now, self._sign,
                                                 intent=intent, reasons=reasons)
                return {'status': 'approval-required', 'reasons': reasons, 'intent': intent,
                        'operatorRequest': req}
            authority.check_approval(approval, intent, ident, entries, now)  # raises -> refused
            approval_digest = digest(approval)
        # Funds.
        seed = self.home._wallet_seed(network)
        if adapter.address(seed) != wallet['address']:
            return refused('CORRUPTED_STATE')
        try:
            bal = adapter.balance(network, wallet['address'], request['asset'])
        except AdapterError:
            return refused('NETWORK_UNAVAILABLE')
        amount = int(request['amount'])
        if bal < amount:
            fr = authority.operator_request(
                'funding', ident['id'], now, self._sign, network=network, asset=request['asset'],
                address=wallet['address'], amount=request['amount'], reason='Payment for terms ' + rd)
            return {'status': 'insufficient-funds', 'operatorRequest': fr, 'intent': intent}
        # 4. pending first, then transfer
        if approval_digest is not None:
            self.home.ledger.append({'kind': 'approval-used', 'approval': approval_digest}, now)
        self.home.ledger.append({'kind': 'pending', 'intent': intent,
                                 'maxFee': _fee(max_fee)}, now)
        reference = adapter.reference(rd, ident['id'])
        result = adapter.transfer(network, seed, request['payTo'], request['asset'], amount, reference)
        # 5.
        if result.status == SETTLED:
            receipt = self._receipt(rd, ident, network, result.tx, now)
            self.home.ledger.append({'kind': 'payment', 'intent': intent, 'receipt': receipt,
                                     'fee': _fee(result.fee)}, now)
            return {'status': 'paid', 'receipt': receipt, 'intent': intent}
        if result.status == NOT_TRANSFERRED:
            self.home.ledger.append({'kind': 'aborted', 'intent': {'id': intent['id']},
                                     'reason': result.reason or 'NOT_TRANSFERRED'}, now)
            return {'status': 'refused', 'reasons': ['TRANSFER_FAILED'], 'aborted': True,
                    'detail': result.reason, 'intent': intent}
        return {'status': 'unresolved', 'intent': intent}

    def _receipt(self, rd, ident, network, tx, now):
        return self._sign({
            'type': 'aezero/receipt', 'v': 1, 'request': rd, 'payer': ident['id'],
            'settlement': {'network': network, 'tx': tx}, 'created': format_time(now)})

    def mandate_request(self, draft, now):
        """SPEC 3.4 kind `mandate`: ask the operator to review and sign a proposed mandate."""
        if not isinstance(draft, dict):
            raise AezError('INVALID_ARGUMENT')
        with self.home.lock():
            ident, _, _ = self.home.load_state(now)
            draft = {k: v for k, v in draft.items() if k not in ('type', 'v', 'sig')}
            draft.setdefault('agent', ident['id'])
            if draft['agent'] != ident['id']:
                raise AezError('INVALID_ARGUMENT')
            return authority.operator_request('mandate', ident['id'], now, self._sign, draft=draft,
                                              wallets=[dict(w) for w in ident['wallets']])

    def reconcile(self, now):
        """Resolve unresolved `pending` entries by reference lookup (SPEC 4.4)."""
        with self.home.lock():
            ident, entries, _ = self.home.load_state(now)
            results = []
            for e in L.unresolved_pending(entries):
                intent = e['intent']
                out = {'intent': intent.get('id'), 'request': intent.get('request'), 'status': 'unresolved'}
                results.append(out)
                net = intent.get('network')
                adapter = self.adapter_for(net)
                wallet = self.home.find_wallet(ident, net)
                if adapter is None or wallet is None or not docs.is_digest(intent.get('request')):
                    continue
                try:
                    reference = adapter.reference(intent['request'], ident['id'])
                    tx, final = adapter.lookup(net, reference, wallet['address'])
                    rec = adapter.confirm(net, tx) if tx else None
                except AdapterError:
                    continue
                if tx and rec and rec.get('to') == intent.get('payTo') and rec.get('asset') == intent.get('asset') \
                        and rec.get('amount') == intent.get('amount'):
                    receipt = self._receipt(intent['request'], ident, net, tx, now)
                    self.home.ledger.append({'kind': 'payment', 'intent': intent, 'receipt': receipt,
                                             'fee': _fee(rec.get('fee'))}, now)
                    out.update(status='paid', receipt=receipt)
                elif tx is None and final:
                    self.home.ledger.append({'kind': 'aborted', 'intent': {'id': intent.get('id')},
                                             'reason': 'NOT_FOUND'}, now)
                    out['status'] = 'aborted'
            return results


def _fee(fee):
    """A ledger `fee` field (SPEC 3.5): {asset, amount} on the network of its entry, or None
    when nothing was (or can be) paid."""
    if not isinstance(fee, dict) or not docs.is_amount(fee.get('amount')) or fee['amount'] == '0':
        return None
    return {'asset': fee['asset'], 'amount': fee['amount']}

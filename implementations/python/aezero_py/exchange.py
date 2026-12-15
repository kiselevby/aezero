"""Exchange (SPEC 6): payment requests, paying, receipts, payee verification, reconciliation.

The Signer is the only component that touches secret keys. Every result it returns
contains public data only.
"""
import os

from . import authority, docs
from . import ledger as L
from .crypto import b64u, digest, verify_doc
from .discovery import check_request_format
from .errors import AezError
from .timeutil import add_seconds, format_time, parse_time_or_none
from .wallet import NOT_TRANSFERRED, SETTLED, AdapterError


def new_id():
    return b64u(os.urandom(16))


def receipt_header(receipt):
    """SPEC 6.5: value of the AEZERO-Receipt header."""
    from .canonical import canonical_bytes
    return b64u(canonical_bytes(receipt))


def refused(code, **extra):
    out = {'status': 'refused', 'reasons': [code]}
    out.update(extra)
    return out


class Signer:
    def __init__(self, home, adapters, known_testnets=()):
        """home: identity.Home. adapters: list of Adapter instances (injected)."""
        self.home = home
        self.adapters = list(adapters)
        self.known_testnets = set(known_testnets)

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

    # ------------------------------------------------------------------ payee side
    def create_request(self, now, amount, network, asset='native', ttl=300, memo=None):
        if not docs.is_amount(str(amount)) or not isinstance(ttl, int) or ttl < 0:
            raise AezError('INVALID_ARGUMENT')
        with self.home.lock():
            ident = self.home.load_identity()
            self.home.ledger.read()  # fail closed before writing
            w = self.home.find_wallet(ident, network)
            if w is None:
                raise AezError('NO_WALLET')
            req = {'type': 'aezero/request', 'v': 1, 'id': new_id(), 'network': network,
                   'asset': asset, 'amount': str(amount), 'payTo': w['address'],
                   'expires': format_time(add_seconds(now, ttl)), 'payee': ident['id']}
            if memo is not None:
                req['memo'] = memo
            req = self.home.sign_as_identity(req)
            if docs.validate('request', req) is not None:
                raise AezError('INVALID_REQUEST')
            self.home.ledger.append({'kind': 'issued', 'request': req}, now)
            return req

    def verify_receipt(self, receipt, now):
        """SPEC 6.4. Returns {"ok": True, ...} or {"ok": False, "code": ...}."""
        try:
            with self.home.lock():
                return self._verify_locked(receipt, now)
        except AezError as e:
            return {'ok': False, 'code': e.code}

    def _verify_locked(self, receipt, now):
        self.home.load_identity()
        entries = self.home.ledger.read()
        if docs.validate('receipt', receipt) is not None:
            return {'ok': False, 'code': 'INVALID_RECEIPT'}
        # 1. signature by payer
        if not verify_doc(receipt, receipt['payer']):
            return {'ok': False, 'code': 'INVALID_RECEIPT_SIGNATURE'}
        # 2. request issued by us, not expired, same network
        req = L.issued_requests(entries).get(receipt['request'])
        if req is None:
            return {'ok': False, 'code': 'UNKNOWN_REQUEST'}
        exp = parse_time_or_none(req.get('expires'))
        if exp is None or now > exp:
            return {'ok': False, 'code': 'REQUEST_EXPIRED'}
        net = receipt['settlement']['network']
        if net != req['network']:
            return {'ok': False, 'code': 'NETWORK_MISMATCH'}
        # 3. on-network confirmation by our own adapter
        adapter = self.adapter_for(net)
        if adapter is None:
            return {'ok': False, 'code': 'NO_ADAPTER'}
        tx = receipt['settlement']['tx']
        try:
            rec = adapter.confirm(net, tx)
        except AdapterError:
            return {'ok': False, 'code': 'NETWORK_UNAVAILABLE'}
        if rec is None:
            return {'ok': False, 'code': 'TX_NOT_FOUND'}
        if rec.get('to') != req['payTo']:
            return {'ok': False, 'code': 'WRONG_RECIPIENT'}
        if rec.get('asset') != req['asset']:
            return {'ok': False, 'code': 'WRONG_ASSET'}
        if not docs.is_amount(rec.get('amount')) or int(rec['amount']) < int(req['amount']):
            return {'ok': False, 'code': 'UNDERPAID'}
        # 4. reference binding
        if rec.get('reference') != receipt['request']:
            return {'ok': False, 'code': 'REFERENCE_MISMATCH'}
        # 5. replay
        if L.received(entries, receipt['request'], tx):
            return {'ok': False, 'code': 'ALREADY_ACCEPTED'}
        self.home.ledger.append({'kind': 'received', 'request': receipt['request'], 'tx': tx,
                                 'receipt': receipt}, now)
        return {'ok': True, 'request': receipt['request'], 'tx': tx}

    # ------------------------------------------------------------------ payer side
    def pay(self, request, now, intent=None, approval=None):
        """SPEC 6.2. `request` is the complete request document as received."""
        if approval is not None and intent is None:
            return refused('INTENT_MISMATCH')
        try:
            with self.home.lock():
                return self._pay_locked(request, now, intent, approval)
        except AezError as e:
            return refused(e.code)

    def _pay_locked(self, request, now, intent, approval):
        # local state, fail closed
        ident = self.home.load_identity()  # INSECURE_PERMISSIONS / INVALID_IDENTITY / CORRUPTED_STATE
        entries = self.home.ledger.read()
        policy = self.home.load_policy()
        # 1. validate request
        check_request_format(request)
        if now > parse_time_or_none(request['expires']):
            return refused('REQUEST_EXPIRED')
        rd = digest(request)
        network = request['network']
        adapter = self.adapter_for(network)
        if adapter is None:
            return refused('NO_ADAPTER')
        wallet = self.home.find_wallet(ident, network)
        if wallet is None:
            return refused('NO_WALLET')
        if L.has_payment_for(entries, rd):
            return refused('DUPLICATE_PAYMENT')
        if L.has_pending_for(entries, rd):
            return refused('PAYMENT_PENDING')
        # 3. intent
        if intent is not None:
            if not isinstance(intent, dict) or intent.get('request') != rd \
                    or intent.get('network') != network or intent.get('asset') != request['asset'] \
                    or intent.get('amount') != request['amount'] or intent.get('payTo') != request['payTo'] \
                    or intent.get('agent') != ident['id']:
                return refused('INTENT_MISMATCH')
        else:
            intent = self.home.sign_as_identity({
                'type': 'aezero/intent', 'v': 1, 'id': new_id(), 'agent': ident['id'], 'request': rd,
                'network': network, 'asset': request['asset'], 'amount': request['amount'],
                'payTo': request['payTo'], 'created': format_time(now)})
        decision, reasons = authority.evaluate(ident, policy, intent, entries, now, self.is_testnet,
                                               payee_identity=request.get('payee'))
        if decision == authority.DENY:
            return {'status': 'denied', 'reasons': reasons, 'intent': intent}
        approval_digest = None
        if decision == authority.APPROVAL_REQUIRED:
            if approval is None:
                return {'status': 'approval-required', 'reasons': reasons, 'intent': intent,
                        'approvalRequest': authority.approval_request(intent, reasons)}
            authority.check_approval(approval, intent, ident, entries, now)  # raises -> refused
            approval_digest = digest(approval)
        # funds
        seed = self.home._wallet_seed(network)
        if adapter.address(seed) != wallet['address']:
            return refused('CORRUPTED_STATE')
        try:
            bal = adapter.balance(network, wallet['address'], request['asset'])
        except AdapterError:
            return refused('NETWORK_UNAVAILABLE')
        amount = int(request['amount'])
        if bal < amount:
            fr = self.home.sign_as_identity({
                'type': 'aezero/funding-request', 'v': 1, 'agent': ident['id'], 'network': network,
                'asset': request['asset'], 'address': wallet['address'], 'amount': str(amount - bal),
                'reason': 'Payment for request ' + rd, 'created': format_time(now)})
            return {'status': 'insufficient-funds', 'fundingRequest': fr, 'intent': intent}
        # 4. pending first, then transfer
        if approval_digest is not None:
            self.home.ledger.append({'kind': 'approval-used', 'approval': approval_digest}, now)
        self.home.ledger.append({'kind': 'pending', 'intent': intent}, now)
        result = adapter.transfer(network, seed, request['payTo'], request['asset'], amount, rd)
        # 5.
        if result.status == SETTLED:
            receipt = self._receipt(rd, ident, network, result.tx, now)
            self.home.ledger.append({'kind': 'payment', 'intent': intent,
                                     'settlement': receipt['settlement'], 'receipt': receipt}, now)
            return {'status': 'paid', 'receipt': receipt, 'intent': intent,
                    'header': receipt_header(receipt)}
        if result.status == NOT_TRANSFERRED:
            self.home.ledger.append({'kind': 'aborted', 'intent': {'id': intent['id']},
                                     'reason': result.reason or 'NOT_TRANSFERRED'}, now)
            return {'status': 'refused', 'reasons': ['TRANSFER_FAILED'], 'aborted': True,
                    'detail': result.reason, 'intent': intent}
        return {'status': 'unresolved', 'intent': intent}

    def _receipt(self, rd, ident, network, tx, now):
        return self.home.sign_as_identity({
            'type': 'aezero/receipt', 'v': 1, 'request': rd, 'payer': ident['id'],
            'settlement': {'network': network, 'tx': tx}, 'created': format_time(now)})

    def reconcile(self, now):
        """Resolve unresolved `pending` entries by reference lookup (SPEC 6.2)."""
        with self.home.lock():
            ident = self.home.load_identity()
            entries = self.home.ledger.read()
            results = []
            for e in L.unresolved_pending(entries):
                intent = e['intent']
                out = {'intent': intent.get('id'), 'request': intent.get('request')}
                net = intent.get('network')
                adapter = self.adapter_for(net)
                wallet = self.home.find_wallet(ident, net)
                if adapter is None or wallet is None:
                    out['status'] = 'unresolved'
                    results.append(out)
                    continue
                try:
                    tx, final = adapter.lookup(net, intent.get('request'), sender=wallet['address'])
                    rec = adapter.confirm(net, tx) if tx else None
                except AdapterError:
                    out['status'] = 'unresolved'
                    results.append(out)
                    continue
                if tx and rec and rec.get('to') == intent.get('payTo') and rec.get('asset') == intent.get('asset') \
                        and rec.get('amount') == intent.get('amount'):
                    receipt = self._receipt(intent['request'], ident, net, tx, now)
                    self.home.ledger.append({'kind': 'payment', 'intent': intent,
                                             'settlement': receipt['settlement'], 'receipt': receipt}, now)
                    out.update(status='paid', receipt=receipt)
                elif tx is None and final:
                    self.home.ledger.append({'kind': 'aborted', 'intent': {'id': intent.get('id')},
                                             'reason': 'NOT_FOUND'}, now)
                    out['status'] = 'aborted'
                else:
                    out['status'] = 'unresolved'
                results.append(out)
            return results

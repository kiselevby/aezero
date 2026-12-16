"""`aezsim:testnet` adapter (SPEC Appendix B). File-based, deterministic, offline.
No fees and no payer binding: its payments are anonymous (SPEC 4.2).

State file: {"balances": {"<address>|<asset>": "<amount>"},
             "txs": {"<tx>": {"from","to","asset","amount","reference"}}}
"""
import hashlib
import json
import os

from ..canonical import parse_json
from ..crypto import digest, sign_doc
from ..docs import is_address, is_amount, is_asset, is_digest
from ..wallet import NOT_TRANSFERRED, SETTLED, UNKNOWN, Adapter, AdapterError, TransferResult

NETWORK = 'aezsim:testnet'


def address_for_public(pub):
    return 'aezsim1' + hashlib.sha256(pub).hexdigest()[:40]


class AezsimState:
    def __init__(self, path):
        self.path = path

    def load(self):
        if not os.path.exists(self.path):
            return {'balances': {}, 'txs': {}}
        try:
            with open(self.path, 'rb') as f:
                raw = f.read()
            st = parse_json(raw) if raw.strip() else {'balances': {}, 'txs': {}}
        except (OSError, ValueError, UnicodeDecodeError):
            raise AdapterError('unreadable state')
        if not isinstance(st, dict):
            raise AdapterError('bad state')
        st.setdefault('balances', {})
        st.setdefault('txs', {})
        if not isinstance(st['balances'], dict) or not isinstance(st['txs'], dict):
            raise AdapterError('bad state')
        return st

    def save(self, st):
        d = os.path.dirname(os.path.abspath(self.path))
        tmp = os.path.join(d, '.%s.tmp.%d' % (os.path.basename(self.path), os.getpid()))
        with open(tmp, 'w', encoding='utf-8') as f:
            f.write(json.dumps(st, indent=2, sort_keys=True, ensure_ascii=False) + '\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)

    @staticmethod
    def get_balance(st, address, asset):
        v = st['balances'].get('%s|%s' % (address, asset), '0')
        if not is_amount(v):
            raise AdapterError('bad balance')
        return int(v)

    @staticmethod
    def set_balance(st, address, asset, value):
        st['balances']['%s|%s' % (address, asset)] = str(value)


class AezsimAdapter(Adapter):
    name = 'aezsim'
    networks = (NETWORK,)
    testnets = (NETWORK,)

    def __init__(self, state_path):
        self.state = AezsimState(state_path)

    def address(self, seed):
        return address_for_public(seed.public_bytes())

    def balance(self, network, address, asset):
        return AezsimState.get_balance(self.state.load(), address, asset)

    def mint(self, address, asset, amount):
        """Faucet (tests only)."""
        if not is_address(address) or not is_asset(asset) or not is_amount(str(amount)):
            raise AdapterError('bad mint')
        st = self.state.load()
        AezsimState.set_balance(st, address, asset, AezsimState.get_balance(st, address, asset) + int(amount))
        self.state.save(st)

    def build_transfer(self, st, seed, to, asset, amount, reference):
        t = {'type': 'aezsim/transfer', 'v': 1, 'from': self.address(seed), 'to': to, 'asset': asset,
             'amount': str(amount), 'reference': reference, 'nonce': len(st['txs'])}
        signed = sign_doc(t, seed)
        return t, digest(signed)[len('sha256:'):]

    def transfer(self, network, seed, to, asset, amount, reference):
        if network != NETWORK:
            return TransferResult(NOT_TRANSFERRED, reason='WRONG_NETWORK')
        if not is_digest(reference):
            return TransferResult(NOT_TRANSFERRED, reason='BAD_REFERENCE')
        try:
            st = self.state.load()
            frm = self.address(seed)
            bal = AezsimState.get_balance(st, frm, asset)
        except AdapterError:
            return TransferResult(NOT_TRANSFERRED, reason='STATE_UNREADABLE')
        amount = int(amount)
        if bal < amount:
            return TransferResult(NOT_TRANSFERRED, reason='INSUFFICIENT_FUNDS')
        t, tx = self.build_transfer(st, seed, to, asset, amount, reference)
        try:
            AezsimState.set_balance(st, frm, asset, bal - amount)
            AezsimState.set_balance(st, to, asset, AezsimState.get_balance(st, to, asset) + amount)
            st['txs'][tx] = {'from': frm, 'to': to, 'asset': asset, 'amount': str(amount),
                             'reference': reference}
            self._commit(st)
        except Exception:
            # the write may or may not have landed
            return TransferResult(UNKNOWN, reason='WRITE_FAILED')
        return TransferResult(SETTLED, tx=tx)

    def _commit(self, st):
        self.state.save(st)

    def confirm(self, network, tx):
        if network != NETWORK:
            return None
        rec = self.state.load()['txs'].get(tx)
        if not isinstance(rec, dict):
            return None
        return {k: rec.get(k) for k in ('from', 'to', 'asset', 'amount', 'reference')}

    def lookup(self, network, reference, sender):
        """A missing entry is final (Appendix B)."""
        if network != NETWORK:
            return None, False
        for tx, rec in self.state.load()['txs'].items():
            if isinstance(rec, dict) and rec.get('reference') == reference \
                    and rec.get('from') == sender:
                return tx, True
        return None, True

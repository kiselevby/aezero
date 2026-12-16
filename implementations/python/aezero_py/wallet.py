"""Adapter interface (SPEC 6). Core modules depend only on this interface;
concrete adapters are injected (see aezero_py.adapters)."""
import os

SETTLED = 'settled'
NOT_TRANSFERRED = 'not-transferred'
UNKNOWN = 'unknown'


class TransferResult:
    def __init__(self, status, tx=None, reason=None, fee=None):
        self.status = status
        self.tx = tx
        self.reason = reason
        self.fee = fee  # {asset, amount} actually paid, or None


class AdapterError(Exception):
    """Network state could not be read. Never carries secret material."""


class Adapter:
    name = 'abstract'
    networks = ()
    testnets = ()
    distinct_payto_required = False  # True for networks that cannot carry a reference
    binds_payer = False  # SPEC 4.2: identified (True) or anonymous (False) payments

    def supports(self, network):
        return network in self.networks

    def classify(self, network):
        """'testnet' or 'mainnet'. Unknown classification is 'mainnet'."""
        return 'testnet' if network in self.testnets else 'mainnet'

    def generate_seed(self):
        return os.urandom(32)

    def address(self, seed):
        raise NotImplementedError

    def reference(self, request_digest, payer_key):
        """SPEC 4.2: bind(digest(terms), payerKey), or the bare digest when the adapter cannot bind."""
        return request_digest

    def max_fee(self, network, asset):
        """SPEC 6 / 3.2: the maximum fee {asset, amount} a transfer may pay, or None for no fee."""
        return None

    def balance(self, network, address, asset):
        raise NotImplementedError

    def transfer(self, network, seed, to, asset, amount, reference):
        """Return TransferResult. NOT_TRANSFERRED only when certain."""
        raise NotImplementedError

    def confirm(self, network, tx):
        """Return {from, to, asset, amount, reference} as recorded on the network, or None."""
        raise NotImplementedError

    def lookup(self, network, reference, sender):
        """Return (tx or None, final: bool) for a transfer carrying `reference` sent from `sender`."""
        raise NotImplementedError

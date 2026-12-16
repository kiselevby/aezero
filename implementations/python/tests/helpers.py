import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
BUNDLE = os.environ.get('AEZERO_SPEC', os.path.join(os.path.dirname(os.path.dirname(ROOT)), 'spec'))
VECTORS = os.path.join(BUNDLE, 'vectors.json')
CLI = os.path.join(ROOT, 'aezero_cli.py')

from aezero_py.adapters.aezsim import NETWORK, AezsimAdapter  # noqa: E402
from aezero_py.authority import make_approval, make_policy  # noqa: E402
from aezero_py.crypto import Seed  # noqa: E402
from aezero_py.exchange import Signer  # noqa: E402
from aezero_py.identity import Home  # noqa: E402
from aezero_py.timeutil import parse_time  # noqa: E402

NOW = parse_time('2026-01-10T00:00:00Z')


def policy_fields(agent, **over):
    f = {'agent': agent, 'issued': '2026-01-01T00:00:00Z', 'expires': '2026-02-01T00:00:00Z',
         'mainnet': False, 'networks': [NETWORK],
         'limits': [{'network': NETWORK, 'asset': 'native', 'maxPerPayment': '1000',
                     'maxPerPeriod': '1500', 'periodSeconds': 86400, 'approvalAbove': '500'}],
         'payees': ['*']}
    f.update(over)
    return f


class World:
    """Two agents (payer, payee) sharing one aezsim state file."""

    def __init__(self, adapter_cls=AezsimAdapter, payees=None, fund=5000, **policy_over):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.state = os.path.join(d, 'state.json')
        self.payer_home = Home(os.path.join(d, 'payer'))
        self.payee_home = Home(os.path.join(d, 'payee'))
        self.operator = Seed(os.urandom(32))
        self.adapter = adapter_cls(self.state)
        self.payee_adapter = AezsimAdapter(self.state)
        self.payer_home.init(NOW)
        self.payee_home.init(NOW)
        self.payer_wallet = self.payer_home.create_wallet(self.adapter, NETWORK)
        self.payee_wallet = self.payee_home.create_wallet(self.payee_adapter, NETWORK)
        self.payer_home.set_operator(self.operator.key_id)
        self.payer_id = self.payer_home.load_identity()['id']
        if payees is not None:
            policy_over['payees'] = payees
        self.policy = make_policy(policy_fields(self.payer_id, **policy_over), self.operator)
        self.payer_home.install_policy(self.policy, NOW)
        if fund:
            self.payee_adapter.mint(self.payer_wallet['address'], 'native', fund)
        self.payer = Signer(self.payer_home, [self.adapter])
        self.payee = Signer(self.payee_home, [self.payee_adapter])

    def request(self, amount='250', ttl=300, now=NOW):
        return self.payee.create_request(now, amount, NETWORK, 'native', ttl=ttl)

    def approve(self, intent, expires='2026-01-10T00:10:00Z', key=None):
        return make_approval(intent, expires, key or self.operator)

    def close(self):
        self.tmp.cleanup()

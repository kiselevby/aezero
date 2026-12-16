import json
import os
import subprocess
import sys
import tempfile
import unittest

from helpers import CLI

NOW = ['--now', '2026-01-10T00:00:00Z']


def run(*args, ok=True):
    p = subprocess.run([sys.executable, CLI] + list(args), capture_output=True, text=True, timeout=60)
    lines = p.stdout.strip().splitlines()
    assert len(lines) == 1, p.stdout + p.stderr
    out = json.loads(lines[0])
    if ok:
        assert p.returncode == 0, (args, p.stdout, p.stderr)
    return out, p.returncode, p.stdout + p.stderr


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.d = d
        self.state = os.path.join(d, 'state.json')
        self.a, self.b = os.path.join(d, 'a'), os.path.join(d, 'b')
        self.all_output = ''
        ident = self.cli('init', '--home', self.a, *NOW)
        self.assertEqual(ident['type'], 'aezero/identity')
        self.cli('init', '--home', self.b, *NOW)
        self.wa = self.cli('wallet', '--home', self.a, '--state', self.state, *NOW)
        self.wb = self.cli('wallet', '--home', self.b, '--state', self.state, *NOW)
        self.opkey = os.path.join(d, 'op.key')
        self.op = self.cli('operator-keygen', '--out', self.opkey, *NOW)['operator']
        self.agent = self.cli('set-operator', '--home', self.a, '--operator', self.op, *NOW)['id']

    def tearDown(self):
        self.tmp.cleanup()

    def cli(self, *args, ok=True):
        out, code, text = run(*args, ok=ok)
        self.all_output += text
        return out

    def write(self, name, obj):
        p = os.path.join(self.d, name)
        with open(p, 'w') as f:
            json.dump(obj, f)
        return p

    def fields(self, maxPerPeriod='5000', payees=('*',), issued='2026-01-01T00:00:00Z'):
        return {'agent': self.agent, 'issued': issued, 'expires': '2026-02-01T00:00:00Z',
                'mainnet': False, 'networks': ['aezsim:testnet'],
                'limits': [{'network': 'aezsim:testnet', 'asset': 'native', 'maxPerPayment': '1000',
                            'maxPerPeriod': maxPerPeriod, 'periodSeconds': 86400, 'approvalAbove': '500'}],
                'payees': list(payees)}

    def install(self, maxPerPeriod='5000', payees=('*',)):
        fields = self.fields(maxPerPeriod, payees)
        pol = self.cli('operator-policy', '--key', self.opkey, '--fields', self.write('f.json', fields), *NOW)
        self.assertEqual(pol['sig']['key'], self.op)
        self.assertEqual(self.cli('install-policy', '--home', self.a, '--policy', self.write('p.json', pol), *NOW),
                         {'ok': True})

    def test_full_flow_and_approval(self):
        self.install(payees=('nobody',))
        self.cli('mint', '--state', self.state, '--address', self.wa['address'], '--amount', '1000', *NOW)
        req = self.cli('request', '--home', self.b, '--amount', '250', '--ttl', '600', '--memo', 'GET /r', *NOW)
        body = self.write('body.json', req)
        r = self.cli('pay', '--home', self.a, '--state', self.state, '--request', body, *NOW)
        self.assertEqual(r['status'], 'approval-required')
        self.assertEqual(r['operatorRequest']['kind'], 'approval')
        appr = self.cli('operator-approve', '--key', self.opkey, '--intent', self.write('i.json', r['operatorRequest']),
                        '--expires', '2026-01-10T00:10:00Z', *NOW)
        r = self.cli('pay', '--home', self.a, '--state', self.state, '--request', body,
                     '--intent', self.write('i.json', r['intent']), '--approval', self.write('ap.json', appr), *NOW)
        self.assertEqual(r['status'], 'paid')
        rc = self.write('rc.json', r['receipt'])
        self.assertEqual(self.cli('verify', '--home', self.b, '--state', self.state, '--receipt', rc, *NOW),
                         {'ok': True})
        self.assertEqual(self.cli('verify', '--home', self.b, '--state', self.state, '--receipt', rc, *NOW),
                         {'ok': False, 'code': 'REPLAY'})
        self.assertEqual(self.cli('reconcile', '--home', self.a, '--state', self.state, *NOW), [])
        # secrets never printed
        for root, _, files in os.walk(self.d):
            for n in files:
                if n.endswith('.key'):
                    with open(os.path.join(root, n)) as f:
                        self.assertNotIn(f.read().strip(), self.all_output)

    def test_insufficient_funds_and_errors(self):
        self.install()
        req = self.cli('request', '--home', self.b, '--amount', '250', *NOW)
        r = self.cli('pay', '--home', self.a, '--state', self.state, '--request', self.write('r.json', req), *NOW)
        self.assertEqual(r['status'], 'insufficient-funds')
        self.assertEqual((r['operatorRequest']['kind'], r['operatorRequest']['amount']), ('funding', '250'))
        st = self.cli('status', '--home', self.a, '--state', self.state, *NOW)
        self.assertEqual(st['isolation'], 'unverified')
        mr = self.cli('mandate-request', '--home', self.a, '--fields', self.write('d.json', {'mainnet': False}), *NOW)
        self.assertEqual((mr['kind'], mr['draft']['agent']), ('mandate', self.agent))
        old = self.write('old.json', self.cli('operator-policy', '--key', self.opkey, '--fields', self.write(
            'of.json', self.fields(issued='2025-12-31T00:00:00Z')), *NOW))
        self.assertEqual(self.cli('install-policy', '--home', self.a, '--policy', old, *NOW, ok=False),
                         {'error': 'STALE_MANDATE'})
        # b's ledger has an `issued` entry at NOW
        out = self.cli('request', '--home', self.b, '--amount', '1', '--now', '2026-01-09T00:00:00Z', ok=False)
        self.assertEqual(out, {'error': 'CLOCK_ROLLBACK'})
        out = self.cli('show', '--home', os.path.join(self.d, 'nope'), *NOW, ok=False)
        self.assertEqual(out, {'error': 'NOT_INITIALIZED'})
        out = self.cli('pay', '--home', self.a, *NOW, ok=False)
        self.assertEqual(out, {'error': 'BAD_ARGUMENTS'})
        out = self.cli('set-operator', '--home', self.a, '--operator', self.agent, *NOW, ok=False)
        self.assertEqual(out, {'error': 'OPERATOR_IMMUTABLE'})

    def test_reads_foreign_state_file(self):
        # a state file as another implementation might write it (compact, different key order)
        with open(self.state, 'w') as f:
            f.write('{"txs":{},"balances":{"%s|native":"700"}}' % self.wa['address'])
        self.install()
        req = self.cli('request', '--home', self.b, '--amount', '300', *NOW)
        r = self.cli('pay', '--home', self.a, '--state', self.state, '--request', self.write('r.json', req), *NOW)
        self.assertEqual(r['status'], 'paid')
        with open(self.state) as f:
            st = json.load(f)
        self.assertEqual(st['balances']['%s|native' % self.wa['address']], '400')
        tx = st['txs'][r['receipt']['settlement']['tx']]
        self.assertEqual(set(tx), {'from', 'to', 'asset', 'amount', 'reference'})

    def test_concurrent_payments_respect_period_limit(self):
        self.install(maxPerPeriod='500')  # 5 payments of 100
        self.cli('mint', '--state', self.state, '--address', self.wa['address'], '--amount', '5000', *NOW)
        files = []
        for i in range(8):
            req = self.cli('request', '--home', self.b, '--amount', '100', *NOW)
            files.append(self.write('req%d.json' % i, req))
        procs = [subprocess.Popen([sys.executable, CLI, 'pay', '--home', self.a, '--state', self.state,
                                   '--request', f] + NOW, stdout=subprocess.PIPE, text=True) for f in files]
        results = [json.loads(p.communicate(timeout=120)[0]) for p in procs]
        statuses = sorted(r['status'] for r in results)
        self.assertEqual(statuses.count('paid'), 5, results)
        self.assertEqual(statuses.count('denied'), 3, results)
        with open(self.state) as f:
            self.assertEqual(len(json.load(f)['txs']), 5)


if __name__ == '__main__':
    unittest.main()

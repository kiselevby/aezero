#!/usr/bin/env python3
"""Command-line interface for aezero_py. Prints exactly one JSON value to stdout.

Success: exit 0. Error: {"error": "<CODE>"} and exit 1. Never prints secret material.
Network is always aezsim:testnet, asset native. Payment terms are plain aezero/request
documents (SPEC 4.1, 5). The signer is local and unisolated: `status` reports
isolation "unverified", and mainnet networks are always refused (SPEC 3.6).
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from aezero_py import authority, docs  # noqa: E402
from aezero_py.adapters.aezsim import NETWORK, AezsimAdapter  # noqa: E402
from aezero_py.canonical import parse_json  # noqa: E402
from aezero_py.crypto import Seed  # noqa: E402
from aezero_py.errors import AezError  # noqa: E402
from aezero_py.exchange import Signer  # noqa: E402
from aezero_py.identity import Home, default_home  # noqa: E402
from aezero_py.timeutil import parse_time_or_none, utcnow  # noqa: E402
from aezero_py.untrusted import extract_request  # noqa: E402
from aezero_py.wallet import AdapterError  # noqa: E402

ASSET = 'native'


class CliError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise CliError('BAD_ARGUMENTS')


def read_json(path):
    try:
        with open(path, 'rb') as f:
            return parse_json(f.read())
    except OSError:
        raise CliError('FILE_UNREADABLE')
    except (ValueError, UnicodeDecodeError):
        raise CliError('INVALID_JSON')


def read_seed(path):
    try:
        with open(path, 'r', encoding='ascii') as f:
            return Seed.from_hex(f.read())
    except (OSError, ValueError, UnicodeDecodeError):
        raise CliError('INVALID_KEY_FILE')


def get_now(args):
    if args.now is None:
        return utcnow()
    t = parse_time_or_none(args.now)
    if t is None:
        raise CliError('INVALID_TIME')
    return t


def home_of(args):
    return Home(args.home or default_home())


def signer(args, state=None):
    adapters = [AezsimAdapter(state)] if state else []
    return Signer(home_of(args), adapters)


def cmd_init(args, now):
    return home_of(args).init(now)


def cmd_show(args, now):
    return home_of(args).load_identity(now)


def cmd_wallet(args, now):
    return home_of(args).create_wallet(AezsimAdapter(args.state), NETWORK, now)


def cmd_set_operator(args, now):
    home = home_of(args)
    return home.set_operator(args.operator, now)


def cmd_operator_keygen(args, now):
    seed = Seed(os.urandom(32))
    try:
        fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise CliError('FILE_EXISTS')
    except OSError:
        raise CliError('FILE_UNWRITABLE')
    try:
        os.write(fd, seed._export_hex().encode('ascii'))
    finally:
        os.close(fd)
    return {'operator': seed.key_id}


def cmd_operator_policy(args, now):
    fields = read_json(args.fields)
    if not isinstance(fields, dict):
        raise CliError('INVALID_POLICY')
    return authority.make_policy(fields, read_seed(args.key))


def _intent_from(obj):
    # accept an intent, an operator request of kind approval, or a `pay` result carrying one
    if isinstance(obj, dict) and obj.get('type') == 'aezero/intent':
        return obj
    if isinstance(obj, dict) and isinstance(obj.get('operatorRequest'), dict):
        obj = obj['operatorRequest']
    if isinstance(obj, dict) and obj.get('type') == 'aezero/operator-request' and obj.get('kind') == 'approval':
        return obj.get('intent')
    if isinstance(obj, dict) and isinstance(obj.get('intent'), dict):
        return obj['intent']
    raise CliError('INVALID_INTENT')


def cmd_operator_approve(args, now):
    """Operator tool (SPEC 3.4): verify what the agent sent, show the payment, then sign."""
    if parse_time_or_none(args.expires) is None:
        raise CliError('INVALID_TIME')
    obj = read_json(args.intent)
    if isinstance(obj, dict) and isinstance(obj.get('operatorRequest'), dict):
        obj = obj['operatorRequest']  # a whole `pay` result
    elif isinstance(obj, dict) and obj.get('type') not in ('aezero/intent', 'aezero/operator-request') \
            and isinstance(obj.get('intent'), dict):
        obj = obj['intent']
    intent = authority.intent_for_approval(obj)
    # stdout carries only the approval document; the operator sees the payment on stderr
    sys.stderr.write('approving: %s %s on %s to %s\n' % (intent['amount'], intent['asset'],
                                                          intent['network'], intent['payTo']))
    return authority.make_approval(intent, args.expires, read_seed(args.key))


def cmd_install_policy(args, now):
    home_of(args).install_policy(read_json(args.policy), now)
    return {'ok': True}


def cmd_mint(args, now):
    if not docs.is_amount(args.amount) or not docs.is_address(args.address):
        raise CliError('INVALID_ARGUMENT')
    try:
        AezsimAdapter(args.state).mint(args.address, ASSET, int(args.amount))
    except AdapterError:
        raise CliError('NETWORK_UNAVAILABLE')
    return {'ok': True}


def cmd_request(args, now):
    if not docs.is_amount(args.amount):
        raise CliError('INVALID_ARGUMENT')
    if args.memo is not None and not docs.is_text(args.memo):
        raise CliError('INVALID_ARGUMENT')
    s = Signer(home_of(args), [])
    return s.create_request(now, args.amount, NETWORK, ASSET, ttl=args.ttl, memo=args.memo)


def cmd_pay(args, now):
    obj = read_json(args.request)
    try:
        req = extract_request(obj)['doc']
    except AezError as e:
        return {'status': 'refused', 'reasons': [e.code]}
    intent = read_json(args.intent) if args.intent else None
    if intent is not None:
        intent = _intent_from(intent)
    approval = read_json(args.approval) if args.approval else None
    return signer(args, args.state).pay(req, now, intent=intent, approval=approval)


def cmd_verify(args, now):
    obj = read_json(args.receipt)
    if isinstance(obj, dict) and isinstance(obj.get('receipt'), dict) and obj.get('type') != 'aezero/receipt':
        obj = obj['receipt']  # accept a `pay` result too
    res = signer(args, args.state).verify_receipt(obj, now)
    return {'ok': True} if res.get('ok') else {'ok': False, 'code': res.get('code')}


def cmd_reconcile(args, now):
    return signer(args, args.state).reconcile(now)


def cmd_status(args, now):
    return signer(args, args.state).status(now)


def cmd_mandate_request(args, now):
    return signer(args).mandate_request(read_json(args.fields), now)


def build_parser():
    p = _Parser(prog='aezero_cli.py')
    common = _Parser(add_help=False)
    common.add_argument('--now')
    sub = p.add_subparsers(dest='cmd', parser_class=_Parser)

    def add(name, fn, *opts):
        sp = sub.add_parser(name, parents=[common])
        for o in opts:
            if isinstance(o, tuple):
                sp.add_argument(o[0], **o[1])
            else:
                sp.add_argument(o, required=True)
        sp.set_defaults(fn=fn)
        return sp

    home_opt = ('--home', {'default': None})
    add('init', cmd_init, home_opt)
    add('show', cmd_show, home_opt)
    add('wallet', cmd_wallet, home_opt, '--state')
    add('set-operator', cmd_set_operator, home_opt, '--operator')
    add('operator-keygen', cmd_operator_keygen, '--out')
    add('operator-policy', cmd_operator_policy, '--key', '--fields')
    add('operator-approve', cmd_operator_approve, '--key', '--intent', '--expires')
    add('install-policy', cmd_install_policy, home_opt, '--policy')
    add('mint', cmd_mint, '--state', '--address', '--amount')
    add('request', cmd_request, home_opt, '--amount', ('--ttl', {'type': int, 'default': 300}),
        ('--memo', {'default': None}))
    add('pay', cmd_pay, home_opt, '--state', '--request', ('--intent', {'default': None}),
        ('--approval', {'default': None}))
    add('verify', cmd_verify, home_opt, '--state', '--receipt')
    add('reconcile', cmd_reconcile, home_opt, '--state')
    add('status', cmd_status, home_opt, ('--state', {'default': None}))
    add('mandate-request', cmd_mandate_request, home_opt, '--fields')
    return p


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        if not getattr(args, 'fn', None):
            raise CliError('BAD_ARGUMENTS')
        out = args.fn(args, get_now(args))
        sys.stdout.write(json.dumps(out, ensure_ascii=False) + '\n')
        return 0
    except (CliError, AezError) as e:
        code = e.code
    except AdapterError:
        code = 'NETWORK_UNAVAILABLE'
    except Exception:
        code = 'INTERNAL_ERROR'  # never echo exception text: it could contain local data
    sys.stdout.write(json.dumps({'error': code}) + '\n')
    return 1


if __name__ == '__main__':
    sys.exit(main())

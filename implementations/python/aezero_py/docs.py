"""Field formats and structural validation for aezero/1 documents (schemas.json).

Validators return None when valid or a short string describing the first problem.
They check only spec-defined fields; unknown fields are ignored (SPEC 1.1). Patterns are
full-string matches: a trailing newline never matches (SPEC 1.1).
"""
import re

from .canonical import check_value, parse_json
from .errors import AezError
from .timeutil import is_time

RE_KEY = re.compile(r'^aez:ed25519:[A-Za-z0-9_-]{43}$')
RE_DIGEST = re.compile(r'^sha256:[0-9a-f]{64}$')
RE_ID = re.compile(r'^[A-Za-z0-9_-]{22,128}$')
RE_NETWORK = re.compile(r'^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$')
RE_ASSET = re.compile(r'^(native|[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}/[-a-z0-9]{3,8}:[-.%a-zA-Z0-9]{1,128})$')
RE_AMOUNT = re.compile(r'^(0|[1-9][0-9]{0,77})$')
RE_ADDRESS = re.compile(r'^[A-Za-z0-9:._-]{1,128}$')
RE_SIGVALUE = re.compile(r'^[A-Za-z0-9_-]{86}$')
MAX_SAFE = 2 ** 53 - 1


def _m(rx, v):
    # fullmatch-like: '$' in Python also matches before a trailing newline
    return isinstance(v, str) and rx.match(v) is not None and not v.endswith('\n')


def is_key(v): return _m(RE_KEY, v)
def is_digest(v): return _m(RE_DIGEST, v)
def is_id(v): return _m(RE_ID, v)
def is_network(v): return _m(RE_NETWORK, v)
def is_asset(v): return _m(RE_ASSET, v)
def is_amount(v): return _m(RE_AMOUNT, v)
def is_address(v): return _m(RE_ADDRESS, v)
def is_text(v): return isinstance(v, str) and 1 <= len(v) <= 2048
def is_int(v): return isinstance(v, int) and not isinstance(v, bool) and abs(v) <= MAX_SAFE


def is_sig(v):
    # Exactly three members: others would not be signed but would change the digest (SPEC 1.3).
    return (isinstance(v, dict) and len(v) == 3 and v.get('alg') == 'ed25519' and is_key(v.get('key'))
            and _m(RE_SIGVALUE, v.get('value')))


def _header(doc, kind):
    if not isinstance(doc, dict):
        return 'not an object'
    if doc.get('type') != 'aezero/' + kind:
        return 'unknown type'
    if doc.get('v') != 1 or isinstance(doc.get('v'), bool):
        return 'unsupported version'
    return None


def _fields(doc, spec, required):
    for name, check in spec.items():
        if name not in doc:
            if name in required:
                return 'missing ' + name
            continue
        if not check(doc[name]):
            return 'bad ' + name
    return None


def _array(check, max_items=256):
    return lambda v: isinstance(v, list) and len(v) <= max_items and all(check(x) for x in v)


def _obj(spec, required):
    return lambda v: isinstance(v, dict) and _fields(v, spec, required) is None


_WALLET = _obj({'network': is_network, 'address': is_address, 'adapter': is_text},
               {'network', 'address', 'adapter'})
_LIMIT = _obj({'network': is_network, 'asset': is_asset, 'maxPerPayment': is_amount,
               'maxPerPeriod': is_amount, 'periodSeconds': lambda v: is_int(v) and v >= 1,
               'approvalAbove': is_amount},
              {'network', 'asset', 'maxPerPayment', 'maxPerPeriod', 'periodSeconds'})

SPECS = {
    'identity': ({'id': is_key, 'seq': lambda v: is_int(v) and v >= 0, 'created': is_time,
                  'operator': lambda v: v is None or is_key(v), 'wallets': _array(_WALLET),
                  'sig': is_sig},
                 {'id', 'seq', 'created', 'operator', 'wallets', 'sig'}),
    'policy': ({'agent': is_key, 'issued': is_time, 'expires': is_time,
                'mainnet': lambda v: isinstance(v, bool), 'networks': _array(is_network),
                'limits': _array(_LIMIT),
                'payees': _array(lambda v: v == '*' or is_address(v)), 'sig': is_sig},
               {'agent', 'issued', 'expires', 'mainnet', 'networks', 'limits', 'payees', 'sig'}),
    'intent': ({'id': is_id, 'agent': is_key, 'request': is_digest, 'network': is_network,
                'asset': is_asset, 'amount': is_amount, 'payTo': is_address, 'created': is_time,
                'sig': is_sig},
               {'id', 'agent', 'request', 'network', 'asset', 'amount', 'payTo', 'created', 'sig'}),
    'approval': ({'intent': is_digest, 'expires': is_time, 'sig': is_sig},
                 {'intent', 'expires', 'sig'}),
    'request': ({'id': is_id, 'network': is_network, 'asset': is_asset, 'amount': is_amount,
                 'payTo': is_address, 'expires': is_time, 'memo': is_text, 'payee': is_key,
                 'sig': is_sig},
                {'id', 'network', 'asset', 'amount', 'payTo', 'expires'}),
    # SPEC 4.3: one receipt for both settlement modes; tx, from, nonce are optional
    'receipt': ({'request': is_digest, 'payer': is_key,
                 'settlement': _obj({'network': is_network, 'tx': is_address, 'from': is_address,
                                     'nonce': is_address}, {'network'}),
                 'created': is_time, 'sig': is_sig},
                {'request', 'payer', 'settlement', 'created', 'sig'}),
}

# SPEC 3.4: aezero/operator-request; the fields every kind requires, then the extra ones per kind
OPERATOR_REQUEST_KINDS = {
    'approval': {'intent', 'reasons'},
    'funding': {'network', 'asset', 'address', 'amount', 'reason'},
    'mandate': {'draft', 'wallets'},
}
SPECS['operator-request'] = (
    {'kind': lambda v: v in OPERATOR_REQUEST_KINDS, 'agent': is_key, 'created': is_time, 'sig': is_sig,
     'intent': lambda v: validate('intent', v) is None, 'reasons': _array(is_text, 16),
     'network': is_network, 'asset': is_asset, 'address': is_address, 'amount': is_amount,
     'reason': is_text, 'draft': lambda v: isinstance(v, dict), 'wallets': _array(_WALLET)},
    {'kind', 'agent', 'created', 'sig'})


def validate(kind, doc):
    err = _header(doc, kind)
    if err:
        return err
    try:
        check_value(doc)
    except ValueError as e:
        return str(e)
    spec, required = SPECS[kind]
    err = _fields(doc, spec, required)
    if err is None and kind == 'operator-request':
        err = _fields(doc, spec, OPERATOR_REQUEST_KINDS[doc['kind']])
    return err


def parse_document(kind, data):
    """Parse untrusted input (JSON text, bytes, or an already decoded value) as an aezero/<kind>
    document. Raises AezError('INVALID_DOCUMENT') on anything section 1 or the schema rejects."""
    if isinstance(data, (str, bytes, bytearray)):
        try:
            data = parse_json(data)
        except (ValueError, UnicodeDecodeError):
            raise AezError('INVALID_DOCUMENT', 'not strict JSON')
    problem = validate(kind, data)
    if problem is not None:
        raise AezError('INVALID_DOCUMENT', problem)
    return data


def spec_fields(kind):
    spec, _ = SPECS[kind]
    return {'type', 'v'} | set(spec)

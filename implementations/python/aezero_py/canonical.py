"""Canonical JSON (SPEC 1.1, 1.2) and strict parsing of untrusted JSON."""
import json

from .errors import AezError

MAX_SAFE = 2 ** 53 - 1

_NAMED = {'"': '\\"', '\\': '\\\\', '\b': '\\b', '\f': '\\f', '\n': '\\n', '\r': '\\r', '\t': '\\t'}


def _escape(s):
    out = ['"']
    for ch in s:
        named = _NAMED.get(ch)
        if named is not None:
            out.append(named)
            continue
        o = ord(ch)
        if o < 0x20 or 0xD800 <= o <= 0xDFFF:
            # control characters and lone surrogates, as JSON.stringify does
            out.append('\\u%04x' % o)
        else:
            out.append(ch)
    out.append('"')
    return ''.join(out)


def _utf16_key(k):
    return k.encode('utf-16-be', 'surrogatepass')


def _ser(v, out):
    if v is None:
        out.append('null')
    elif v is True:
        out.append('true')
    elif v is False:
        out.append('false')
    elif isinstance(v, int):
        if abs(v) > MAX_SAFE:
            raise AezError('INVALID_DOCUMENT', 'integer out of range')
        out.append(str(int(v)))
    elif isinstance(v, str):
        out.append(_escape(v))
    elif isinstance(v, (list, tuple)):
        out.append('[')
        for i, x in enumerate(v):
            if i:
                out.append(',')
            _ser(x, out)
        out.append(']')
    elif isinstance(v, dict):
        out.append('{')
        keys = list(v.keys())
        for k in keys:
            if not isinstance(k, str):
                raise AezError('INVALID_DOCUMENT', 'non-string key')
        for i, k in enumerate(sorted(keys, key=_utf16_key)):
            if i:
                out.append(',')
            out.append(_escape(k))
            out.append(':')
            _ser(v[k], out)
        out.append('}')
    else:
        # floats and anything else are outside the value space (SPEC 1.1)
        raise AezError('INVALID_DOCUMENT', 'value outside the aezero value space')


def canonical(v):
    """Return the canonical form as str."""
    out = []
    _ser(v, out)
    return ''.join(out)


def canonical_bytes(v):
    return canonical(v).encode('utf-8')


def _reject_float(s):
    raise ValueError('non-integer number')


def _reject_const(s):
    raise ValueError('invalid constant')


def _pairs(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError('duplicate key')
        d[k] = v
    return d


def _check_ints(v):
    if isinstance(v, bool) or v is None or isinstance(v, str):
        return
    if isinstance(v, int):
        if abs(v) > MAX_SAFE:
            raise ValueError('integer out of range')
    elif isinstance(v, list):
        for x in v:
            _check_ints(x)
    elif isinstance(v, dict):
        for x in v.values():
            _check_ints(x)


def parse_json(data):
    """Strictly parse JSON text (str or bytes) into the aezero value space.

    Raises ValueError on floats, NaN/Infinity, duplicate keys, unsafe integers,
    or invalid UTF-8.
    """
    if isinstance(data, (bytes, bytearray)):
        data = bytes(data).decode('utf-8')  # strict
    v = json.loads(data, parse_float=_reject_float, parse_constant=_reject_const,
                   object_pairs_hook=_pairs)
    _check_ints(v)
    return v

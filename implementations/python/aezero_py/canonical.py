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


def _strict_int(s):
    # SPEC 1.1: every number in the JSON text matches 0|-?[1-9][0-9]*; the decoder already
    # sends fractions and exponents to _reject_float, so only -0 is left to refuse here
    if s == '-0':
        raise ValueError('negative zero')
    return int(s)


def _reject_const(s):
    raise ValueError('invalid constant')


def _pairs(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError('duplicate key')
        d[k] = v
    return d


def _has_surrogate(s):
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in s)


def check_value(v):
    """Raise ValueError unless v is inside the aezero value space (SPEC 1.1): strings without
    unpaired surrogates, booleans, null, arrays, objects with string keys, safe integers."""
    if isinstance(v, bool) or v is None:
        return
    if isinstance(v, str):
        if _has_surrogate(v):
            raise ValueError('unpaired surrogate')
    elif isinstance(v, int):
        if abs(v) > MAX_SAFE:
            raise ValueError('integer out of range')
    elif isinstance(v, list):
        for x in v:
            check_value(x)
    elif isinstance(v, dict):
        for k, x in v.items():
            if not isinstance(k, str) or _has_surrogate(k):
                raise ValueError('bad key')
            check_value(x)
    else:
        raise ValueError('non-integer number or unknown value')


def parse_json(data):
    """Strictly parse JSON text (str or bytes) into the aezero value space.

    Raises ValueError on fractions, exponents and -0 (checked on the text), NaN/Infinity, duplicate keys, unsafe integers,
    unpaired surrogates (a valid escaped pair decodes to one character), or invalid UTF-8.
    """
    if isinstance(data, (bytes, bytearray)):
        data = bytes(data).decode('utf-8')  # strict
    v = json.loads(data, parse_float=_reject_float, parse_int=_strict_int, parse_constant=_reject_const,
                   object_pairs_hook=_pairs)
    check_value(v)
    return v

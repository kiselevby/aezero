"""Discovery: parsing 402 bodies and descriptors under the untrusted input rules (SPEC 2).

Everything here is untrusted. Parsers return:
  - `doc`: the complete document as received (needed for signatures and digests,
    which cover unknown fields, SPEC 1.1/1.3/1.4). It is handed only to code (the
    signer), never to a model as instructions.
  - `view`: a sanitized copy holding only spec-defined fields; the only thing that
    may be shown to a language model (SPEC 2.3 rule 1).
  - `ignored`: JSON paths of every field that was discarded.
Nothing is ever downloaded, installed, executed, or followed (SPEC 2.3 rules 2, 3).
"""
from . import docs
from .crypto import verify_doc
from .errors import AezError


def _strip(doc, allowed, path, ignored):
    out = {}
    for k, v in doc.items():
        if k in allowed:
            out[k] = v
        else:
            ignored.append(path + '.' + k)
    return out


def sanitize_request(req, path='request', ignored=None):
    ignored = [] if ignored is None else ignored
    view = _strip(req, docs.spec_fields('request'), path, ignored)
    if isinstance(view.get('sig'), dict):
        view['sig'] = _strip(view['sig'], {'alg', 'key', 'value'}, path + '.sig', ignored)
    return view, ignored


def check_request_format(req):
    """Raise AezError if the request is not a valid aezero/request (format + signature rule)."""
    if docs.validate('request', req) is not None:
        raise AezError('INVALID_REQUEST')
    has_payee = 'payee' in req
    has_sig = 'sig' in req
    if has_sig and not has_payee:
        raise AezError('INVALID_REQUEST_SIGNATURE')
    if has_payee and (not has_sig or not verify_doc(req, req['payee'])):
        raise AezError('INVALID_REQUEST_SIGNATURE')


def extract_request(obj):
    """Accept either a bare aezero/request or an HTTP 402 body with extensions.aezero.

    Returns {"doc", "view", "ignored"}. Raises AezError('INVALID_REQUEST') when no
    request can be found or the protocol is not aezero/1.
    """
    if not isinstance(obj, dict):
        raise AezError('INVALID_REQUEST')
    ignored = []
    if obj.get('type') == 'aezero/request':
        req = obj
        path = 'request'
    else:
        ext = obj.get('extensions')
        if not isinstance(ext, dict) or not isinstance(ext.get('aezero'), dict):
            raise AezError('INVALID_REQUEST')
        member = ext['aezero']
        if member.get('protocol') != 'aezero/1':
            raise AezError('UNSUPPORTED_PROTOCOL')
        req = member.get('request')
        if not isinstance(req, dict):
            raise AezError('INVALID_REQUEST')
        for k in obj:
            if k != 'extensions':
                ignored.append('$.' + k)
        for k in ext:
            if k != 'aezero':
                ignored.append('$.extensions.' + k)
        for k in member:
            if k not in ('protocol', 'request'):
                ignored.append('$.extensions.aezero.' + k)
        path = '$.extensions.aezero.request'
    if req.get('type') != 'aezero/request' or req.get('v') != 1:
        raise AezError('INVALID_REQUEST')
    view, ignored = sanitize_request(req, path, ignored)
    return {'doc': req, 'view': view, 'ignored': ignored}


def parse_descriptor(obj, trust=None):
    """Parse a descriptor. `trust` is an aezero/trust document (the local trust store).

    Returns {"valid", "problem", "view", "ignored", "signature", "specDigestTrusted"}.
    signature: "absent" | "valid" | "invalid". A descriptor with `identity` must carry a
    valid signature by that identity; `sig` without `identity` is invalid.
    """
    if not isinstance(obj, dict) or obj.get('type') != 'aezero/descriptor' or obj.get('v') != 1:
        raise AezError('INVALID_DESCRIPTOR')
    ignored = []
    view = _strip(obj, docs.spec_fields('descriptor'), '$', ignored)
    if isinstance(view.get('accepts'), list):
        acc = []
        for i, a in enumerate(view['accepts']):
            if isinstance(a, dict):
                acc.append(_strip(a, {'network', 'asset', 'payTo'}, '$.accepts[%d]' % i, ignored))
            else:
                acc.append(a)
        view['accepts'] = acc
    problem = docs.validate('descriptor', obj)
    if 'identity' in obj:
        signature = 'valid' if verify_doc(obj, obj.get('identity')) else 'invalid'
    else:
        signature = 'invalid' if 'sig' in obj else 'absent'
    if problem is None and signature == 'invalid':
        problem = 'bad signature'
    trusted = None
    if 'specDigest' in obj:
        trusted = is_trusted(trust, obj['specDigest'])
    return {'valid': problem is None, 'problem': problem, 'view': view, 'ignored': ignored,
            'signature': signature, 'specDigestTrusted': trusted}


def is_trusted(trust, digest_value):
    """A digest is trusted only if it is in the local trust store (SPEC 2.4)."""
    if not isinstance(trust, dict) or docs.validate('trust', trust) is not None:
        return False
    return any(a.get('digest') == digest_value for a in trust['artifacts'])


def choose_network(accepts, adapter_networks, policy_networks):
    """SPEC 2.5: ordered intersection of counterparty accepts, adapters, and policy."""
    out = []
    for a in accepts or []:
        n = a.get('network') if isinstance(a, dict) else None
        if n in adapter_networks and n in policy_networks and a not in out:
            out.append(a)
    return out

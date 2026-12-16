"""Payment terms received from a counterparty, under the untrusted input rules (SPEC 1.7).

Parsers return:
  - `doc`: the complete document as received (needed for signatures and digests,
    which cover unknown fields, SPEC 1.1/1.3/1.4). It is handed only to code (the
    signer), never to a model as instructions.
  - `view`: a sanitized copy holding only spec-defined fields; the only thing that
    may be shown to a language model (SPEC 1.7 rule 1).
  - `ignored`: JSON paths of every field that was discarded.
Nothing is ever downloaded, installed, executed, or followed (SPEC 1.7 rules 2, 3).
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


def check_request_format(req):
    """Raise INVALID_REQUEST unless the terms match their schema, then
    INVALID_REQUEST_SIGNATURE unless the payee/sig rule of SPEC 4.1 holds."""
    if docs.validate('request', req) is not None:
        raise AezError('INVALID_REQUEST')
    has_payee = 'payee' in req
    if 'sig' in req and not has_payee:
        raise AezError('INVALID_REQUEST_SIGNATURE')
    if has_payee and ('sig' not in req or not verify_doc(req, req['payee'])):
        raise AezError('INVALID_REQUEST_SIGNATURE')


def extract_request(obj):
    """Accept a bare aezero/request (SPEC 4.1, 5). Returns {"doc", "view", "ignored"}."""
    if not isinstance(obj, dict) or obj.get('type') != 'aezero/request' or obj.get('v') != 1:
        raise AezError('INVALID_REQUEST')
    ignored = []
    view = _strip(obj, docs.spec_fields('request'), 'request', ignored)
    if isinstance(view.get('sig'), dict):
        view['sig'] = _strip(view['sig'], {'alg', 'key', 'value'}, 'request.sig', ignored)
    return {'doc': obj, 'view': view, 'ignored': ignored}

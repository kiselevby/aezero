"""Authority: policy evaluation in the normative order of SPEC 5.3, approvals (5.4).

This module is pure code with no I/O. It never consults a language model.
"""
from . import docs
from .crypto import digest, verify_doc
from .errors import AezError
from .ledger import approval_used, period_spent
from .timeutil import parse_time_or_none

ALLOW = 'allow'
APPROVAL_REQUIRED = 'approval-required'
DENY = 'deny'


def policy_is_valid(policy, identity, now):
    """SPEC 5.3 step 1."""
    if policy is None or docs.validate('policy', policy) is not None:
        return False
    operator = identity.get('operator') if isinstance(identity, dict) else None
    if not docs.is_key(operator):
        return False  # SPEC 3.1 / 5.1: no operator, no spending
    if not verify_doc(policy, operator):
        return False
    if policy['agent'] != identity.get('id'):
        return False
    issued = parse_time_or_none(policy['issued'])
    expires = parse_time_or_none(policy['expires'])
    return issued <= now <= expires


def evaluate(identity, policy, intent, ledger_entries, now, is_testnet, payee_identity=None):
    """Return (decision, reasons). The first failing check decides.

    identity: the agent's (already verified) identity document.
    is_testnet: callable(network) -> bool; unknown networks MUST be treated as mainnet.
    payee_identity: optionally, the verified `payee` key of the request the intent pays;
        lets a policy that lists identities in `payees` match (see SPEC_ISSUES.md).
    """
    # 0. intent signature valid for identity id, and agent == id
    ident_id = identity.get('id') if isinstance(identity, dict) else None
    if docs.validate('intent', intent) is not None or intent['agent'] != ident_id \
            or not verify_doc(intent, ident_id):
        return DENY, ['INVALID_INTENT']
    # 1. policy
    if not policy_is_valid(policy, identity, now):
        return DENY, ['NO_POLICY']
    network, asset, amount = intent['network'], intent['asset'], int(intent['amount'])
    # 2. mainnet
    if not is_testnet(network) and policy['mainnet'] is not True:
        return DENY, ['MAINNET_DISABLED']
    # 3. network
    if network not in policy['networks']:
        return DENY, ['NETWORK_NOT_ALLOWED']
    # 4. limits entry
    limits = [l for l in policy['limits'] if l['network'] == network and l['asset'] == asset]
    if not limits:
        return DENY, ['ASSET_NOT_ALLOWED']
    # 5. per payment (every matching entry must hold)
    if any(amount > int(l['maxPerPayment']) for l in limits):
        return DENY, ['OVER_PAYMENT_LIMIT']
    # 6. per period
    for l in limits:
        spent = period_spent(ledger_entries, network, asset, now, l['periodSeconds'])
        if spent + amount > int(l['maxPerPeriod']):
            return DENY, ['OVER_PERIOD_LIMIT']
    # 7. payee allowlist
    payees = policy['payees']
    if payees != ['*']:
        if intent['payTo'] not in payees and not (payee_identity is not None and payee_identity in payees):
            return APPROVAL_REQUIRED, ['PAYEE_NOT_ALLOWED']
    # 8. approval threshold
    if any('approvalAbove' in l and amount > int(l['approvalAbove']) for l in limits):
        return APPROVAL_REQUIRED, ['OVER_APPROVAL_THRESHOLD']
    # 9.
    return ALLOW, []


def approval_request(intent, reasons):
    return {'type': 'aezero/approval-request', 'v': 1, 'intent': intent, 'reasons': list(reasons)}


def check_approval(approval, intent, identity, ledger_entries, now):
    """SPEC 5.4. Raise AezError when the approval cannot be used for this intent."""
    if docs.validate('approval', approval) is not None:
        raise AezError('INVALID_APPROVAL')
    operator = identity.get('operator')
    if not docs.is_key(operator) or not verify_doc(approval, operator):
        raise AezError('INVALID_APPROVAL')
    if approval['intent'] != digest(intent):
        raise AezError('APPROVAL_MISMATCH')
    if now > parse_time_or_none(approval['expires']):
        raise AezError('APPROVAL_EXPIRED')
    if approval_used(ledger_entries, digest(approval)):
        raise AezError('APPROVAL_USED')


def make_policy(fields, operator_seed):
    from .crypto import sign_doc
    doc = {k: v for k, v in fields.items() if k not in ('type', 'v', 'sig')}
    doc['type'] = 'aezero/policy'
    doc['v'] = 1
    doc = sign_doc(doc, operator_seed)
    if docs.validate('policy', doc) is not None:
        raise AezError('INVALID_POLICY')
    return doc


def make_approval(intent, expires, operator_seed):
    from .crypto import sign_doc
    if docs.validate('intent', intent) is not None:
        raise AezError('INVALID_INTENT')
    return sign_doc({'type': 'aezero/approval', 'v': 1, 'intent': digest(intent), 'expires': expires},
                    operator_seed)

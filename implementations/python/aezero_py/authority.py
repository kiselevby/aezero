"""Mandate: evaluation in the normative order of SPEC 3.3, fees (3.2), approvals and
operator requests (3.4).

This module is pure code with no I/O. It never consults a language model.
"""
from . import docs
from .crypto import digest, sign_doc, verify_doc
from .errors import AezError
from .ledger import approval_used, period_spent
from .timeutil import format_time, parse_time_or_none

ALLOW = 'allow'
APPROVAL_REQUIRED = 'approval-required'
DENY = 'deny'


def in_window(issued, expires, now):
    """Half-open validity window [issued, expires) (SPEC 1.5)."""
    return parse_time_or_none(issued) <= now < parse_time_or_none(expires)


def is_expired(expires, now):
    """`expires` is reached when now >= expires (SPEC 1.5, 4.4)."""
    return now >= parse_time_or_none(expires)


def policy_signed_for(policy, identity):
    """Schema-valid, signed by the identity's (non-null) operator, for this agent."""
    if policy is None or docs.validate('policy', policy) is not None:
        return False
    operator = identity.get('operator') if isinstance(identity, dict) else None
    if not docs.is_key(operator) or not verify_doc(policy, operator):
        return False  # SPEC 2.1 / 3.1: no operator, no spending
    return policy['agent'] == identity.get('id')


def policy_is_valid(policy, identity, now):
    """SPEC 3.3 step 1."""
    return policy_signed_for(policy, identity) and in_window(policy['issued'], policy['expires'], now)


def limit_for(policy, network, asset):
    """SPEC 3.2: the first matching `limits` entry, or None."""
    for entry in policy['limits']:
        if entry['network'] == network and entry['asset'] == asset:
            return entry
    return None


def evaluate(identity, policy, intent, ledger_entries, now, is_testnet, isolated):
    """Return (decision, reasons). The first failing check decides.

    identity: the agent's (already verified) identity document.
    is_testnet: callable(network) -> bool; unknown networks MUST be treated as mainnet.
    isolated: True only when the signer verified its isolation (SPEC 3.3 input, 3.6).
    """
    # 0. intent signature valid for identity id, and agent == id
    ident_id = identity.get('id') if isinstance(identity, dict) else None
    if docs.validate('intent', intent) is not None or intent['agent'] != ident_id \
            or not verify_doc(intent, ident_id):
        return DENY, ['INVALID_INTENT']
    # 1. mandate
    if not policy_is_valid(policy, identity, now):
        return DENY, ['NO_POLICY']
    network, asset, amount = intent['network'], intent['asset'], int(intent['amount'])
    # 2. mainnet needs both the mandate and verified isolation
    if not is_testnet(network) and (policy['mainnet'] is not True or not isolated):
        return DENY, ['MAINNET_DISABLED']
    # 3. network
    if network not in policy['networks']:
        return DENY, ['NETWORK_NOT_ALLOWED']
    # 4. limits entry
    limit = limit_for(policy, network, asset)
    if limit is None:
        return DENY, ['ASSET_NOT_ALLOWED']
    # 5. per payment
    if amount > int(limit['maxPerPayment']):
        return DENY, ['OVER_PAYMENT_LIMIT']
    # 6. per period, fees included
    spent = period_spent(ledger_entries, network, asset, now, limit['periodSeconds'])
    if spent + amount > int(limit['maxPerPeriod']):
        return DENY, ['OVER_PERIOD_LIMIT']
    # 7 and 8: every approval reason that applies
    reasons = []
    if policy['payees'] != ['*'] and intent['payTo'] not in policy['payees']:
        reasons.append('PAYEE_NOT_ALLOWED')
    if 'approvalAbove' in limit and amount > int(limit['approvalAbove']):
        reasons.append('OVER_APPROVAL_THRESHOLD')
    if reasons:
        return APPROVAL_REQUIRED, reasons
    # 9.
    return ALLOW, []


def fees_allowed(policy, identity, ledger_entries, now, network, max_fee, payment=None):
    """SPEC 3.2. An action whose maximum fee is above zero needs a valid mandate, the network in
    `networks`, a limits entry for (network, fee asset), and
    spent + maxFee (+ the payment amount when it is in the fee's asset) <= maxPerPeriod.
    maxPerPayment and approvalAbove do not apply to fees.

    max_fee: {asset, amount} or None. payment: (asset, amount) of the action, if any.
    """
    if max_fee is None or int(max_fee['amount']) == 0:
        return True
    if not policy_is_valid(policy, identity, now) or network not in policy['networks']:
        return False
    limit = limit_for(policy, network, max_fee['asset'])
    if limit is None:
        return False
    total = int(max_fee['amount']) + period_spent(ledger_entries, network, max_fee['asset'], now,
                                                  limit['periodSeconds'])
    if payment is not None and payment[0] == max_fee['asset']:
        total += int(payment[1])
    return total <= int(limit['maxPerPeriod'])


def check_approval(approval, intent, identity, ledger_entries, now):
    """SPEC 3.4. Raise AezError when the approval cannot be used for this intent."""
    if docs.validate('approval', approval) is not None:
        raise AezError('INVALID_APPROVAL')
    operator = identity.get('operator')
    if not docs.is_key(operator) or not verify_doc(approval, operator):
        raise AezError('INVALID_APPROVAL')
    if approval['intent'] != digest(intent):
        raise AezError('APPROVAL_MISMATCH')
    if is_expired(approval['expires'], now):
        raise AezError('APPROVAL_EXPIRED')
    if approval_used(ledger_entries, digest(approval)):
        raise AezError('APPROVAL_REUSED')


def operator_request(kind, agent, now, sign, **fields):
    """SPEC 3.4: an aezero/operator-request. `sign` signs with the agent's identity key."""
    doc = {'type': 'aezero/operator-request', 'v': 1, 'kind': kind, 'agent': agent,
           'created': format_time(now)}
    doc.update(fields)
    doc = sign(doc)
    if docs.validate('operator-request', doc) is not None:
        raise AezError('INVALID_OPERATOR_REQUEST')
    return doc


def intent_for_approval(obj):
    """What an operator tool may sign an approval for (SPEC 3.4): an intent signed by its
    `agent`, or an `approval` operator request whose signature and intent are both by `agent`.
    Raises INVALID_OPERATOR_REQUEST or INVALID_INTENT."""
    if isinstance(obj, dict) and obj.get('type') == 'aezero/operator-request':
        if docs.validate('operator-request', obj) is not None or obj['kind'] != 'approval' \
                or not verify_doc(obj, obj['agent']):
            raise AezError('INVALID_OPERATOR_REQUEST')
        intent = obj['intent']
        if intent['agent'] != obj['agent']:
            raise AezError('INVALID_INTENT')
    else:
        intent = obj
    if docs.validate('intent', intent) is not None or not verify_doc(intent, intent['agent']):
        raise AezError('INVALID_INTENT')
    return intent


def make_policy(fields, operator_seed):
    doc = {k: v for k, v in fields.items() if k not in ('type', 'v', 'sig')}
    doc['type'] = 'aezero/policy'
    doc['v'] = 1
    doc = sign_doc(doc, operator_seed)
    if docs.validate('policy', doc) is not None:
        raise AezError('INVALID_POLICY')
    return doc


def make_approval(intent, expires, operator_seed):
    if docs.validate('intent', intent) is not None:
        raise AezError('INVALID_INTENT')
    return sign_doc({'type': 'aezero/approval', 'v': 1, 'intent': digest(intent), 'expires': expires},
                    operator_seed)

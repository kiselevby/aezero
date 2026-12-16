"""Append-only ledger (SPEC 3.5). Reading fails closed on any damage."""
import datetime as _dt
import os

from . import docs
from .canonical import canonical, parse_json
from .errors import AezError
from .timeutil import format_time, parse_time_or_none


def _intent_id(e):
    it = e.get('intent')
    if isinstance(it, dict):
        return it.get('id')
    if isinstance(it, str):
        return it
    return None


class Ledger:
    def __init__(self, path):
        self.path = path

    def create_empty(self):
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)

    def read(self):
        """Return all entries. Raise CORRUPTED_STATE if the file is missing,
        unreadable, has a torn last line, or contains a malformed entry."""
        try:
            with open(self.path, 'rb') as f:
                data = f.read()
        except OSError:
            raise AezError('CORRUPTED_STATE')
        if not data:
            return []
        if not data.endswith(b'\n'):
            raise AezError('CORRUPTED_STATE')
        entries = []
        for line in data.split(b'\n')[:-1]:
            try:
                e = parse_json(line)
            except (ValueError, UnicodeDecodeError):
                raise AezError('CORRUPTED_STATE')
            if not isinstance(e, dict) or not isinstance(e.get('kind'), str) \
                    or parse_time_or_none(e.get('at')) is None:
                raise AezError('CORRUPTED_STATE')
            if not entry_is_well_formed(e):
                raise AezError('CORRUPTED_STATE')
            entries.append(e)
        return entries

    def append(self, entry, now):
        e = {'at': format_time(now)}
        e.update(entry)
        line = (canonical(e) + '\n').encode('utf-8')
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND)
        try:
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)
        return e


def _is_value(v):
    return isinstance(v, dict) and docs.is_network(v.get('network')) \
        and docs.is_asset(v.get('asset')) and docs.is_amount(v.get('amount'))


def _is_fee(f):
    """A `fee` field (SPEC 3.5): {asset, amount} on the network of its entry, or null."""
    return f is None or (isinstance(f, dict) and docs.is_asset(f.get('asset'))
                         and docs.is_amount(f.get('amount')))


def entry_is_well_formed(e):
    """The fields that spending depends on must be readable; otherwise the ledger is corrupt."""
    kind = e['kind']
    if kind in ('payment', 'pending') and not _is_value(e.get('intent')):
        return False
    if kind == 'fee' and not _is_value(e):
        return False
    if kind in ('payment', 'received') and not _is_fee(e.get('fee')):
        return False
    if kind == 'received' and isinstance(e.get('fee'), dict) and not docs.is_network(e.get('network')):
        return False
    if kind == 'pending' and not _is_fee(e.get('maxFee')):
        return False
    return True


# ---- queries over a list of entries ----

def latest_at(entries):
    """The latest `at` in the ledger, or None (SPEC 3.6 I6)."""
    times = [parse_time_or_none(e.get('at')) for e in entries]
    times = [t for t in times if t is not None]
    return max(times) if times else None

def unresolved_pending(entries):
    """`pending` entries with no *later* (in ledger order) `payment` or `aborted` entry for
    the same intent id (SPEC 3.5)."""
    resolved_later, out = set(), []
    for e in reversed(entries):
        iid = _intent_id(e)
        if e.get('kind') in ('payment', 'aborted'):
            resolved_later.add(iid)
        elif e.get('kind') == 'pending' and (iid is None or iid not in resolved_later):
            out.append(e)
    return out[::-1]


def _spending(entries):
    """Yield (at, network, asset, amount) for everything that left the wallets (SPEC 3.5):
    `payment` amounts, unresolved `pending` amounts with their maximum fee, `fee` entries,
    and fees recorded on `payment` and `received` entries."""
    pending = unresolved_pending(entries)
    for e in entries:
        kind = e.get('kind')
        if kind == 'payment' or (kind == 'pending' and any(e is p for p in pending)):
            it = e['intent']
            yield e.get('at'), it.get('network'), it.get('asset'), it.get('amount')
            # a fee is on the network of its entry (SPEC 3.5)
            fee = e.get('fee') if kind == 'payment' else e.get('maxFee')
            if isinstance(fee, dict):
                yield e.get('at'), it.get('network'), fee.get('asset'), fee.get('amount')
        elif kind == 'fee':
            yield e.get('at'), e.get('network'), e.get('asset'), e.get('amount')
        elif kind == 'received' and isinstance(e.get('fee'), dict):
            yield e.get('at'), e.get('network'), e['fee'].get('asset'), e['fee'].get('amount')


def period_spent(entries, network, asset, now, period_seconds):
    """Spending for network/asset whose `at` > now - periodSeconds (SPEC 3.3 step 6).
    Entries dated in the future count too."""
    start = now - _dt.timedelta(seconds=period_seconds)
    total = 0
    for at, net, ast, amount in _spending(entries):
        if net != network or ast != asset:
            continue
        t = parse_time_or_none(at)
        if t is None or t > start:
            total += int(amount)
    return total


def has_payment_for(entries, request_digest):
    return any(e.get('kind') == 'payment' and isinstance(e.get('intent'), dict)
               and e['intent'].get('request') == request_digest for e in entries)


def has_pending_for(entries, request_digest):
    return any(isinstance(e.get('intent'), dict) and e['intent'].get('request') == request_digest
               for e in unresolved_pending(entries))


def approval_used(entries, approval_digest):
    return any(e.get('kind') == 'approval-used' and e.get('approval') == approval_digest for e in entries)


def issued_requests(entries):
    from .crypto import digest
    out = {}
    for e in entries:
        if e.get('kind') == 'issued' and isinstance(e.get('request'), dict):
            try:
                out[digest(e['request'])] = e['request']
            except AezError:
                continue
    return out


def received(entries, request_digest, tx):
    """SPEC 4.6 step 5: neither this request nor this transaction was accepted before."""
    return any(e.get('kind') == 'received' and (e.get('request') == request_digest or e.get('tx') == tx)
               for e in entries)

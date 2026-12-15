"""Append-only ledger (SPEC 7). Reading fails closed on any damage."""
import datetime as _dt
import json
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
            if e['kind'] in ('payment', 'pending'):
                it = e.get('intent')
                if not isinstance(it, dict) or not docs.is_network(it.get('network')) \
                        or not docs.is_asset(it.get('asset')) or not docs.is_amount(it.get('amount')):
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


# ---- queries over a list of entries ----

def resolved_intent_ids(entries):
    return {_intent_id(e) for e in entries if e.get('kind') in ('payment', 'aborted')} - {None}


def unresolved_pending(entries):
    done = resolved_intent_ids(entries)
    out = []
    for e in entries:
        if e.get('kind') == 'pending':
            iid = _intent_id(e)
            if iid is None or iid not in done:
                out.append(e)
    return out


def period_spent(entries, network, asset, now, period_seconds):
    """Sum of `payment` and unresolved `pending` amounts for network/asset whose `at`
    lies after now - periodSeconds (SPEC 5.3 step 6, SPEC 7)."""
    start = now - _dt.timedelta(seconds=period_seconds)
    counted = [e for e in entries if e.get('kind') == 'payment'] + unresolved_pending(entries)
    total = 0
    for e in counted:
        it = e['intent']
        if it.get('network') != network or it.get('asset') != asset:
            continue
        at = parse_time_or_none(e.get('at'))
        if at is None or at > start:
            total += int(it['amount'])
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
    return any(e.get('kind') == 'received' and (e.get('request') == request_digest or e.get('tx') == tx)
               for e in entries)

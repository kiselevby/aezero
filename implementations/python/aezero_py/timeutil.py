"""RFC 3339 UTC times with second precision (SPEC 1.5)."""
import datetime as _dt
import re

from .errors import AezError

_TIME = re.compile(r'^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$')
UTC = _dt.timezone.utc


def is_time(s):
    return parse_time_or_none(s) is not None


def parse_time_or_none(s):
    """Exactly YYYY-MM-DDTHH:MM:SSZ and a real calendar date; no fractions, no offsets."""
    if not isinstance(s, str) or s.endswith('\n'):
        return None
    m = _TIME.match(s)
    if not m:
        return None
    try:
        return _dt.datetime(*(int(g) for g in m.groups()), tzinfo=UTC)
    except ValueError:
        return None


def parse_time(s):
    t = parse_time_or_none(s)
    if t is None:
        raise AezError('INVALID_TIME')
    return t


def format_time(dt):
    return dt.astimezone(UTC).strftime('%Y-%m-%dT%H:%M:%SZ')


def utcnow():
    return _dt.datetime.now(UTC).replace(microsecond=0)


def add_seconds(dt, s):
    return dt + _dt.timedelta(seconds=s)

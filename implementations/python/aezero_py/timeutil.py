"""RFC 3339 UTC times (SPEC 1.5)."""
import datetime as _dt
import re

from .errors import AezError

_TIME = re.compile(r'^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.([0-9]{1,9}))?Z$')
UTC = _dt.timezone.utc


def is_time(s):
    return parse_time_or_none(s) is not None


def parse_time_or_none(s):
    if not isinstance(s, str):
        return None
    m = _TIME.match(s)
    if not m:
        return None
    frac = m.group(8) or ''
    micro = int((frac + '000000')[:6]) if frac else 0
    try:
        return _dt.datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)),
                            int(m.group(5)), int(m.group(6)), micro, tzinfo=UTC)
    except ValueError:
        return None


def parse_time(s):
    t = parse_time_or_none(s)
    if t is None:
        raise AezError('INVALID_TIME')
    return t


def format_time(dt):
    dt = dt.astimezone(UTC)
    if dt.microsecond:
        return dt.strftime('%Y-%m-%dT%H:%M:%S') + ('.%06d' % dt.microsecond).rstrip('0') + 'Z'
    return dt.strftime('%Y-%m-%dT%H:%M:%SZ')


def utcnow():
    return _dt.datetime.now(UTC)


def add_seconds(dt, s):
    return dt + _dt.timedelta(seconds=s)

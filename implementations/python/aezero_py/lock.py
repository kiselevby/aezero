"""Exclusive per-home lock (SPEC 3.6 I5, 4.4 and 4.6 atomicity).

Uses fcntl.flock on <home>/.lock: the kernel releases it when the holding process
dies, so a stale lock from a dead process is always recovered. A live lock that is
not released within the timeout raises SIGNER_BUSY.
"""
import contextlib
import fcntl
import os
import time

from .errors import AezError


def default_timeout():
    try:
        return float(os.environ.get('AEZERO_LOCK_TIMEOUT', '30'))
    except ValueError:
        return 30.0


@contextlib.contextmanager
def home_lock(home_path, timeout=None):
    timeout = default_timeout() if timeout is None else timeout
    path = os.path.join(home_path, '.lock')
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    except OSError:
        raise AezError('CORRUPTED_STATE')
    try:
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise AezError('SIGNER_BUSY')
                time.sleep(0.02)
        try:
            os.ftruncate(fd, 0)
            os.write(fd, str(os.getpid()).encode())
        except OSError:
            pass
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)

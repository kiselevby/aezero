"""Identity (SPEC 2), the local home layout, and the protected signer state (SPEC 3.6).

This is a local, unisolated signer: the home belongs to the caller's own account, so the
signer reports isolation as "unverified" and every mainnet network is refused (SPEC 3.6).
"""
import os
import stat

from . import docs
from .canonical import canonical, parse_json
from .crypto import Seed, sign_doc, verify_doc
from .errors import AezError
from .ledger import Ledger, latest_at
from .lock import home_lock
from .timeutil import format_time, parse_time_or_none


def default_home():
    return os.environ.get('AEZERO_HOME') or os.path.join(os.path.expanduser('~'), '.aezero')


def _write_json_atomic(path, obj, mode=0o644):
    tmp = '%s.tmp.%d' % (path, os.getpid())
    data = (canonical(obj) + '\n').encode('utf-8')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def _write_secret(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, text.encode('ascii'))
        os.fsync(fd)
    finally:
        os.close(fd)


def read_json_file(path):
    """Read and strictly parse a JSON file; raise CORRUPTED_STATE when unreadable."""
    try:
        with open(path, 'rb') as f:
            return parse_json(f.read())
    except (OSError, ValueError, UnicodeDecodeError):
        raise AezError('CORRUPTED_STATE')


def wallet_key_name(network):
    return network.replace(':', '_') + '.key'


class Home:
    def __init__(self, path=None):
        self.path = os.path.abspath(path or default_home())
        self.identity_path = os.path.join(self.path, 'identity.json')
        self.policy_path = os.path.join(self.path, 'policy.json')
        self.ledger = Ledger(os.path.join(self.path, 'ledger.jsonl'))
        self.secrets = os.path.join(self.path, 'secrets')
        self.key_path = os.path.join(self.secrets, 'identity.key')
        self.wallets_dir = os.path.join(self.secrets, 'wallets')

    # ---- locking ----
    def lock(self, timeout=None):
        return home_lock(self.path, timeout)

    def exists(self):
        return os.path.exists(self.identity_path)

    # ---- creation ----
    def init(self, now):
        """Create a new identity. If one exists, return it unchanged (after verification)."""
        if self.exists():
            return self.load_identity()
        os.makedirs(self.path, mode=0o700, exist_ok=True)
        os.chmod(self.path, 0o700)
        os.makedirs(self.secrets, mode=0o700, exist_ok=True)
        os.chmod(self.secrets, 0o700)
        os.makedirs(self.wallets_dir, mode=0o700, exist_ok=True)
        os.chmod(self.wallets_dir, 0o700)
        with self.lock():
            if self.exists():
                return self.load_identity()
            seed = Seed(os.urandom(32))
            _write_secret(self.key_path, seed._export_hex())
            ident = {'type': 'aezero/identity', 'v': 1, 'id': seed.key_id, 'seq': 0,
                     'created': format_time(now), 'operator': None, 'wallets': []}
            ident = sign_doc(ident, seed)
            if not os.path.exists(self.ledger.path):
                self.ledger.create_empty()
            _write_json_atomic(self.identity_path, ident)
            return ident

    # ---- secrets (internal; never returned to callers outside the signer) ----
    def check_permissions(self):
        """INSECURE_STATE (SPEC 4.4) when secret state is accessible to others (any group or
        other bit on secrets/ and its files) or other state is writable by others or a symlink."""
        secret = [self.secrets, self.key_path]
        if os.path.isdir(self.wallets_dir):
            secret.append(self.wallets_dir)
            secret += [os.path.join(self.wallets_dir, n) for n in os.listdir(self.wallets_dir)]
        state = [self.path, self.identity_path, self.ledger.path]
        if os.path.exists(self.policy_path):
            state.append(self.policy_path)
        for p, mask in [(p, 0o077) for p in secret] + [(p, 0o022) for p in state]:
            try:
                st = os.lstat(p)
            except OSError:
                raise AezError('CORRUPTED_STATE')
            if stat.S_ISLNK(st.st_mode) or (st.st_mode & mask):
                raise AezError('INSECURE_STATE')

    def _identity_seed(self):
        try:
            with open(self.key_path, 'r', encoding='ascii') as f:
                return Seed.from_hex(f.read())
        except (OSError, ValueError, UnicodeDecodeError):
            raise AezError('CORRUPTED_STATE')

    def _wallet_seed(self, network):
        p = os.path.join(self.wallets_dir, wallet_key_name(network))
        try:
            with open(p, 'r', encoding='ascii') as f:
                return Seed.from_hex(f.read())
        except FileNotFoundError:
            raise AezError('NO_WALLET')
        except (OSError, ValueError, UnicodeDecodeError):
            raise AezError('CORRUPTED_STATE')

    # ---- identity ----
    def load_identity(self):
        """Load identity.json and check it: format, self-signature, key match, permissions."""
        return self.load_state(None)[0]

    def load_state(self, now):
        """Read identity, ledger and mandate, then check them in the order of the SPEC 4.4
        table: CORRUPTED_STATE, INVALID_IDENTITY, INSECURE_STATE, CLOCK_ROLLBACK.
        With now=None the ledger and mandate are not read and the clock is not checked."""
        if not self.exists():
            raise AezError('NOT_INITIALIZED')
        ident = read_json_file(self.identity_path)
        seed = self._identity_seed()
        entries = policy = None
        if now is not None:
            entries = self.ledger.read()
            policy = self.load_policy()
        if docs.validate('identity', ident) is not None or ident['id'] != seed.key_id \
                or not verify_doc(ident, ident['id']):
            raise AezError('INVALID_IDENTITY')
        self.check_permissions()
        if now is not None:
            latest = latest_at(entries)
            if latest is not None and now < latest:
                raise AezError('CLOCK_ROLLBACK')  # SPEC 3.6 I6
        return ident, entries, policy

    def _store_identity(self, ident):
        seed = self._identity_seed()
        ident = dict(ident)
        ident['seq'] = ident['seq'] + 1
        ident = sign_doc(ident, seed)
        _write_json_atomic(self.identity_path, ident)
        return ident

    def set_operator(self, operator):
        if not docs.is_key(operator):
            raise AezError('INVALID_OPERATOR')
        with self.lock():
            ident = self.load_identity()
            if ident['operator'] == operator:
                return ident
            if ident['operator'] is not None:
                raise AezError('OPERATOR_IMMUTABLE')
            ident = dict(ident)
            ident['operator'] = operator
            return self._store_identity(ident)

    def find_wallet(self, ident, network):
        for w in ident['wallets']:
            if w['network'] == network:
                return w
        return None

    def create_wallet(self, adapter, network):
        """SPEC 2.2. Returns {network, address, adapter}; key material stays in secrets/."""
        with self.lock():
            ident = self.load_identity()
            w = self.find_wallet(ident, network)
            if w is not None:
                return {'network': w['network'], 'address': w['address'], 'adapter': w['adapter']}
            if not adapter.supports(network):
                raise AezError('NO_ADAPTER')
            os.makedirs(self.wallets_dir, mode=0o700, exist_ok=True)
            p = os.path.join(self.wallets_dir, wallet_key_name(network))
            if not os.path.exists(p):
                _write_secret(p, Seed(adapter.generate_seed())._export_hex())
            seed = self._wallet_seed(network)
            w = {'network': network, 'address': adapter.address(seed), 'adapter': adapter.name}
            ident = dict(ident)
            ident['wallets'] = list(ident['wallets']) + [w]
            self._store_identity(ident)
            return dict(w)

    def sign_as_identity(self, doc):
        return sign_doc(doc, self._identity_seed())

    # ---- mandate ----
    def load_policy(self):
        """Return the stored mandate document or None. Unreadable file -> CORRUPTED_STATE."""
        if not os.path.exists(self.policy_path):
            return None
        return read_json_file(self.policy_path)

    def install_policy(self, policy, now):
        """SPEC 3.2. Install only a valid, current mandate whose `issued` is later than the
        installed one's. INVALID_POLICY when it is not a mandate signed by our operator for
        this agent; STALE_MANDATE when it is not current or not newer."""
        from .authority import in_window, policy_signed_for
        with self.lock():
            ident, _, current = self.load_state(now)
            if not policy_signed_for(policy, ident):
                raise AezError('INVALID_POLICY')
            if not in_window(policy['issued'], policy['expires'], now):
                raise AezError('STALE_MANDATE')
            if current is not None:
                old = parse_time_or_none(current.get('issued')) if isinstance(current, dict) else None
                if old is None:
                    raise AezError('CORRUPTED_STATE')
                if parse_time_or_none(policy['issued']) <= old:
                    raise AezError('STALE_MANDATE')
            _write_json_atomic(self.policy_path, policy)


def newest_identity(a, b):
    """SPEC 2.1: of two valid documents with the same id, the higher seq wins."""
    va = docs.validate('identity', a) is None and verify_doc(a, a.get('id'))
    vb = docs.validate('identity', b) is None and verify_doc(b, b.get('id'))
    if va and vb:
        if a['id'] != b['id']:
            raise AezError('IDENTITY_MISMATCH')
        return a if a['seq'] >= b['seq'] else b
    if va:
        return a
    if vb:
        return b
    raise AezError('INVALID_IDENTITY')

"""Identity and the local home layout (SPEC 3)."""
import os
import stat

from . import docs
from .canonical import canonical, parse_json
from .crypto import Seed, sign_doc, verify_doc
from .errors import AezError
from .ledger import Ledger
from .lock import home_lock
from .timeutil import format_time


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
        self.trust_path = os.path.join(self.path, 'trust.json')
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
        os.makedirs(self.path, exist_ok=True)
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
            if not os.path.exists(self.trust_path):
                _write_json_atomic(self.trust_path, {'type': 'aezero/trust', 'v': 1, 'artifacts': []})
            if not os.path.exists(self.ledger.path):
                self.ledger.create_empty()
            _write_json_atomic(self.identity_path, ident)
            return ident

    # ---- secrets (internal; never returned to callers outside the signer) ----
    def check_permissions(self):
        """Refuse secret files/dirs readable or writable by group or others (SPEC 3.2, T21)."""
        paths = [self.secrets, self.key_path]
        if os.path.isdir(self.wallets_dir):
            paths.append(self.wallets_dir)
            paths += [os.path.join(self.wallets_dir, n) for n in os.listdir(self.wallets_dir)]
        for p in paths:
            try:
                st = os.lstat(p)
            except OSError:
                raise AezError('CORRUPTED_STATE')
            if stat.S_ISLNK(st.st_mode) or (st.st_mode & 0o077):
                raise AezError('INSECURE_PERMISSIONS')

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
        """Load identity.json and check it: permissions, format, self-signature, key match."""
        if not self.exists():
            raise AezError('NOT_INITIALIZED')
        self.check_permissions()
        ident = read_json_file(self.identity_path)
        seed = self._identity_seed()
        if docs.validate('identity', ident) is not None or ident['id'] != seed.key_id \
                or not verify_doc(ident, ident['id']):
            raise AezError('INVALID_IDENTITY')
        return ident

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
        """SPEC 4.1. Returns {network, address, adapter}; key material stays in secrets/."""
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

    # ---- policy and trust ----
    def load_policy(self):
        """Return the stored policy document or None. Unreadable file -> CORRUPTED_STATE."""
        if not os.path.exists(self.policy_path):
            return None
        return read_json_file(self.policy_path)

    def install_policy(self, policy):
        if docs.validate('policy', policy) is not None:
            raise AezError('INVALID_POLICY')
        with self.lock():
            _write_json_atomic(self.policy_path, policy)

    def load_trust(self):
        if not os.path.exists(self.trust_path):
            return {'type': 'aezero/trust', 'v': 1, 'artifacts': []}
        t = read_json_file(self.trust_path)
        if docs.validate('trust', t) is not None:
            raise AezError('CORRUPTED_STATE')
        return t

    def add_trusted_artifact(self, digest_value, kind, note=None, operator_approved=False):
        """Operator action only (SPEC 2.4). Never call because a counterparty referenced it."""
        if not operator_approved:
            raise AezError('OPERATOR_APPROVAL_REQUIRED')
        if not docs.is_digest(digest_value):
            raise AezError('INVALID_DIGEST')
        with self.lock():
            t = self.load_trust()
            if not any(a['digest'] == digest_value for a in t['artifacts']):
                a = {'digest': digest_value, 'kind': kind}
                if note:
                    a['note'] = note
                t['artifacts'].append(a)
                _write_json_atomic(self.trust_path, t)
            return t


def newest_identity(a, b):
    """SPEC 3.1: of two valid documents with the same id, the higher seq wins."""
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

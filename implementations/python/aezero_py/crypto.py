"""Ed25519 keys, key identifiers, document signatures and digests (SPEC 1.3, 1.4)."""
import base64
import hashlib
import re

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .canonical import canonical_bytes

KEY_PREFIX = 'aez:ed25519:'
ED25519_L = 2 ** 252 + 27742317777372353535851937790883648493  # group order
ED25519_P = 2 ** 255 - 19
_B64U = re.compile(r'^[A-Za-z0-9_-]*$')


def b64u(b):
    return base64.urlsafe_b64encode(bytes(b)).rstrip(b'=').decode('ascii')


def b64u_decode(s):
    """Strict unpadded base64url decode; returns None when not canonical."""
    if not isinstance(s, str) or not _B64U.match(s) or len(s) % 4 == 1:
        return None
    try:
        raw = base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))
    except Exception:
        return None
    if b64u(raw) != s:
        return None
    return raw


class Seed:
    """Holds a 32-byte Ed25519 seed. Never reveals it through repr/str."""
    __slots__ = ('_sk',)

    def __init__(self, seed_bytes):
        if len(seed_bytes) != 32:
            raise ValueError('seed must be 32 bytes')
        self._sk = Ed25519PrivateKey.from_private_bytes(bytes(seed_bytes))

    @classmethod
    def from_hex(cls, text):
        text = text.strip()
        if len(text) != 64:
            raise ValueError('bad seed length')
        return cls(bytes.fromhex(text))

    def public_bytes(self):
        return self._sk.public_key().public_bytes(serialization.Encoding.Raw,
                                                  serialization.PublicFormat.Raw)

    @property
    def key_id(self):
        return KEY_PREFIX + b64u(self.public_bytes())

    def sign_bytes(self, data):
        return self._sk.sign(data)

    def _export_hex(self):
        """Only for writing the seed to a secret file."""
        return self._sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                      serialization.NoEncryption()).hex()

    def __repr__(self):
        return '<Seed %s>' % self.key_id

    __str__ = __repr__


def _canonical_point(raw):
    """A point encoding is canonical when its y coordinate (low 255 bits) is below p."""
    return int.from_bytes(raw, 'little') & ((1 << 255) - 1) < ED25519_P


def public_from_key_id(kid):
    if not isinstance(kid, str) or not kid.startswith(KEY_PREFIX):
        return None
    raw = b64u_decode(kid[len(KEY_PREFIX):])
    if raw is None or len(raw) != 32 or not _canonical_point(raw):
        return None
    return raw


def without_sig(doc):
    return {k: v for k, v in doc.items() if k != 'sig'}


def signing_input(doc):
    return canonical_bytes(without_sig(doc))


def sign_doc(doc, seed):
    """Return a copy of doc with a fresh `sig` member (any old one is replaced)."""
    body = without_sig(doc)
    sig = seed.sign_bytes(canonical_bytes(body))
    out = dict(body)
    out['sig'] = {'alg': 'ed25519', 'key': seed.key_id, 'value': b64u(sig)}
    return out


def verify_doc(doc, expected_key):
    """True iff doc.sig is a valid ed25519 signature by expected_key."""
    try:
        if not isinstance(doc, dict) or not isinstance(expected_key, str):
            return False
        sig = doc.get('sig')
        if not isinstance(sig, dict) or sig.get('alg') != 'ed25519' or sig.get('key') != expected_key:
            return False
        pub = public_from_key_id(expected_key)
        val = b64u_decode(sig.get('value'))
        if pub is None or val is None or len(val) != 64:
            return False
        # SPEC 1.3: reject S >= L (malleable) and a non-canonical R explicitly,
        # whatever the underlying library does
        if int.from_bytes(val[32:], 'little') >= ED25519_L or not _canonical_point(val[:32]):
            return False
        Ed25519PublicKey.from_public_bytes(pub).verify(val, signing_input(doc))
        return True
    except Exception:  # InvalidSignature, ValueError, values outside the value space
        return False


def digest(doc):
    return 'sha256:' + hashlib.sha256(canonical_bytes(doc)).hexdigest()


def file_digest(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()

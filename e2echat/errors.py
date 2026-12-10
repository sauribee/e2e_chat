
class E2EChatError(Exception):
    """Base class of every error raised by e2echat."""


class EncodingError(E2EChatError):
    """Malformed bytes: wrong length, wrong prefix, bad base64 or a null DH output."""


class SignatureError(E2EChatError):
    """A signature does not verify, or its key or length is wrong."""


class UnknownPreKeyError(E2EChatError):
    """The referenced prekey does not exist: consumed, never created or from another store."""


class DecryptionError(E2EChatError):
    """The AEAD tag does not verify."""


class TooManySkippedError(E2EChatError):
    """A header asks to store more skipped message keys than allowed."""


class ProtocolError(E2EChatError):
    """A message or a call does not follow the contract."""
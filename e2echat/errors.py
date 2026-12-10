"""Exceptions shared by every module (contract, section 5.10 of the master plan).

The core raises; the client decides: it drops the message, warns the user or aborts the
session. Every exception is a child of E2EChatError, so a caller can catch them all at once.
"""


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

"""Envelope encryption, as a cloud key service does it. For learning only.

Each record is encrypted with its own data key. The data key is then encrypted
("wrapped") with a main key that never leaves the key service. Use a real key
service, not this file, to protect real data.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, replace

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class KeyServiceError(Exception):
    """The key service refused, or the data was changed."""


@dataclass(frozen=True)
class Envelope:
    key_version: int
    wrapped_key: bytes
    wrap_nonce: bytes
    nonce: bytes
    ciphertext: bytes


class KeyService:
    """Holds the main key. Callers never see it."""

    def __init__(self) -> None:
        self._versions = {1: AESGCM.generate_key(bit_length=256)}
        self.enabled = True

    def rotate(self) -> int:
        """Add key material. Old material stays, so that old data can be read."""
        version = max(self._versions) + 1
        self._versions[version] = AESGCM.generate_key(bit_length=256)
        return version

    def new_data_key(self, context: str) -> tuple[bytes, int, bytes, bytes]:
        self._check()
        data_key, nonce, version = AESGCM.generate_key(256), os.urandom(12), max(self._versions)
        wrapped = AESGCM(self._versions[version]).encrypt(nonce, data_key, context.encode())
        return data_key, version, wrapped, nonce

    def unwrap(self, version: int, wrapped: bytes, nonce: bytes, context: str) -> bytes:
        self._check()
        return AESGCM(self._versions[version]).decrypt(nonce, wrapped, context.encode())

    def _check(self) -> None:
        if not self.enabled:
            raise KeyServiceError("the key is disabled")


def encrypt(service: KeyService, data: bytes, context: str) -> Envelope:
    """The context is not secret. It ties the data to its purpose."""
    data_key, version, wrapped, wrap_nonce = service.new_data_key(context)
    nonce = os.urandom(12)
    ciphertext = AESGCM(data_key).encrypt(nonce, data, context.encode())
    return Envelope(version, wrapped, wrap_nonce, nonce, ciphertext)


def decrypt(service: KeyService, envelope: Envelope, context: str) -> bytes:
    try:
        data_key = service.unwrap(
            envelope.key_version, envelope.wrapped_key, envelope.wrap_nonce, context
        )
        return AESGCM(data_key).decrypt(envelope.nonce, envelope.ciphertext, context.encode())
    except InvalidTag as error:
        raise KeyServiceError("the data or its context was changed") from error


def tamper(envelope: Envelope) -> Envelope:
    """Change one bit, as an attacker with write access could."""
    changed = bytes([envelope.ciphertext[0] ^ 1]) + envelope.ciphertext[1:]
    return replace(envelope, ciphertext=changed)

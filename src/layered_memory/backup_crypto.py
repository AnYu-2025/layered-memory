"""Versioned, password-authenticated envelope around a complete backup ZIP.

The wire format fixes the KDF parameters rather than accepting resource costs
from an archive. The header is authenticated as GCM associated data.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import os
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from typing import IO, Any, cast

_MAGIC = b"LMBENC\x01\n"
_SALT = 16
_NONCE = 12
_TAG = 16
_HEADER = len(_MAGIC) + _SALT + _NONCE
_MAX_PLAINTEXT = (1 << 36) - 32  # AES-GCM per-message limit in bytes.
_CHUNK = 1024 * 1024
MAX_PASSWORD_BYTES = 4096


class EncryptionUnavailable(ValueError):
    """The optional dependency or required algorithms are unavailable."""


def password_bytes(password: str | bytes) -> bytes:
    if isinstance(password, str):
        password = password.encode("utf-8")
    if not isinstance(password, bytes) or not password.strip() or len(password) > MAX_PASSWORD_BYTES:
        raise ValueError("Provide a nonblank backup password of at most 4096 bytes")
    return password


def _cipher(password: str | bytes, header: bytes, tag: bytes | None = None) -> Any:
    password = password_bytes(password)
    try:
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    except ImportError as exc:
        raise EncryptionUnavailable("Encrypted backups require the layered-memory[backup] extra") from exc

    # RFC 9106 second recommended Argon2id profile, 64 MiB of memory.
    salt, nonce = header[len(_MAGIC):-_NONCE], header[-_NONCE:]
    try:
        key = Argon2id(salt=salt, length=32, iterations=3, lanes=4, memory_cost=65536).derive(password)
        cipher = Cipher(algorithms.AES256(key), modes.GCM(nonce, tag))
        ctx = cipher.encryptor() if tag is None else cipher.decryptor()
        ctx.authenticate_additional_data(header)
        return ctx
    except UnsupportedAlgorithm as exc:
        raise EncryptionUnavailable("Encrypted backups require Argon2id and AES-GCM support") from exc


class _ZipSink:
    """Non-seekable zipfile sink. The plaintext ZIP is never staged on export."""

    def __init__(self, output: IO[bytes], encryptor: Any) -> None:
        self.output = output
        self.encryptor = encryptor
        self.written = 0

    def write(self, data: bytes) -> int:
        self.written += len(data)
        if self.written > _MAX_PLAINTEXT:
            raise ValueError("Encrypted backup exceeds the AES-GCM size limit")
        self.output.write(self.encryptor.update(data))
        return len(data)

    def flush(self) -> None:
        self.output.flush()


@contextmanager
def archive_writer(output: IO[bytes], password: str | bytes | None) -> Iterator[IO[bytes]]:
    if password is None:
        yield output
        return
    header = _MAGIC + os.urandom(_SALT + _NONCE)
    encryptor = _cipher(password, header)
    output.write(header)
    # ZipFile supports unseekable streams implementing only write and flush.
    yield cast(IO[bytes], _ZipSink(output, encryptor))
    output.write(encryptor.finalize())
    output.write(encryptor.tag)


@contextmanager
def archive_reader(source: IO[bytes], password: str | bytes | None) -> Iterator[IO[bytes]]:
    """Authenticate the entire encrypted file before passing any bytes to ZIP."""
    header = source.read(_HEADER)
    if not header.startswith(_MAGIC):
        if password is not None:
            raise ValueError("Expected an encrypted backup. Refusing plaintext or unknown format")
        if not header.startswith(b"PK\x03\x04"):
            raise ValueError("Unknown backup format")
        source.seek(0)
        yield source
        return
    if password is None:
        raise ValueError("Encrypted backup requires --encrypt or --password-file")
    remaining = source.seek(0, os.SEEK_END) - _HEADER - _TAG
    if not 0 < remaining <= _MAX_PLAINTEXT:
        raise ValueError("Invalid encrypted backup size")
    source.seek(-_TAG, os.SEEK_END)
    tag = source.read(_TAG)
    if len(tag) != _TAG:
        raise ValueError("Incomplete encrypted backup")
    source.seek(_HEADER)
    decryptor = _cipher(password, header, tag)
    from cryptography.exceptions import InvalidTag

    # Private, automatically removed spool. Never parse an unauthenticated
    # manifest, open a database or publish output before finalize succeeds.
    with tempfile.TemporaryFile(mode="w+b") as plain:
        try:
            while remaining:
                chunk = source.read(min(remaining, _CHUNK))
                if not chunk:
                    raise ValueError("Incomplete encrypted backup")
                remaining -= len(chunk)
                plain.write(decryptor.update(chunk))
            plain.write(decryptor.finalize())
        except InvalidTag:
            raise ValueError("Backup authentication failed. Wrong password or damaged archive") from None
        plain.seek(0)
        yield plain

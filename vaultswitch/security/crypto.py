"""Argon2id key derivation, AES-256-GCM authenticated encryption, and memory wiping."""

from __future__ import annotations

import os
from dataclasses import asdict, dataclass
from typing import Any

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MIN_PASSWORD_LENGTH = 10
AES_KEY_BYTES = 32
AES_NONCE_BYTES = 12


class DecryptionError(Exception):
    """Raised when ciphertext fails authentication or cannot be decrypted."""


@dataclass(frozen=True)
class KDFParams:
    """Parameters for Argon2id key derivation (default: 128 MiB, t=3, p=2)."""

    algorithm: str = "argon2id"
    time_cost: int = 3
    memory_cost: int = 131072  # 128 MiB in KiB
    parallelism: int = 2
    hash_len: int = AES_KEY_BYTES

    def validate(self) -> None:
        if self.algorithm != "argon2id":
            raise ValueError(f"Unsupported KDF algorithm: {self.algorithm}")
        if not (1 <= self.time_cost <= 32):
            raise ValueError("Invalid Argon2id time_cost")
        if not (8 <= self.memory_cost <= 1048576):
            raise ValueError("Invalid Argon2id memory_cost")
        if not (1 <= self.parallelism <= 16):
            raise ValueError("Invalid Argon2id parallelism")
        if self.hash_len != AES_KEY_BYTES:
            raise ValueError("KDF hash_len must be 32 bytes")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "KDFParams":
        params = cls(
            algorithm=str(data.get("algorithm", "argon2id")),
            time_cost=int(data.get("time_cost", 3)),
            memory_cost=int(data.get("memory_cost", 131072)),
            parallelism=int(data.get("parallelism", 2)),
            hash_len=int(data.get("hash_len", AES_KEY_BYTES)),
        )
        params.validate()
        return params


def derive_key(password: str, salt: bytes, params: KDFParams | None = None) -> bytearray:
    """Derive a 256-bit key from password and salt using Argon2id."""
    if not password:
        raise ValueError("Password must not be empty")
    if len(salt) < 16:
        raise ValueError("Salt must be at least 16 bytes")
    cfg = params or KDFParams()
    cfg.validate()
    pwd_bytes = bytearray(password.encode("utf-8"))
    try:
        raw = hash_secret_raw(
            secret=bytes(pwd_bytes),
            salt=salt,
            time_cost=cfg.time_cost,
            memory_cost=cfg.memory_cost,
            parallelism=cfg.parallelism,
            hash_len=cfg.hash_len,
            type=Type.ID,
        )
        return bytearray(raw)
    finally:
        wipe_bytes(pwd_bytes)


def seal(
    key: bytes | bytearray, plaintext: bytes | bytearray, aad: bytes = b""
) -> tuple[bytes, bytes]:
    """Encrypt plaintext with AES-256-GCM and a fresh 96-bit random nonce."""
    if len(key) != AES_KEY_BYTES:
        raise ValueError("AES-256-GCM key must be 32 bytes")
    nonce = os.urandom(AES_NONCE_BYTES)
    aes = AESGCM(bytes(key))
    ciphertext = aes.encrypt(nonce, bytes(plaintext), aad)
    return nonce, ciphertext


def open_sealed(
    key: bytes | bytearray, nonce: bytes, ciphertext: bytes, aad: bytes = b""
) -> bytes:
    """Decrypt and authenticate AES-256-GCM ciphertext."""
    if len(key) != AES_KEY_BYTES:
        raise DecryptionError("Invalid key length")
    if len(nonce) != AES_NONCE_BYTES:
        raise DecryptionError("Invalid nonce length")
    aes = AESGCM(bytes(key))
    try:
        return aes.decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise DecryptionError("Authentication tag verification failed") from exc


def wipe_bytes(buf: bytearray | None) -> None:
    """Overwrite a mutable bytearray with zero bytes in place."""
    if buf is None:
        return
    for idx in range(len(buf)):
        buf[idx] = 0


def validate_password_strength(password: str) -> tuple[bool, str]:
    """Ensure master password meets minimum security requirements."""
    if not isinstance(password, str) or not password.strip():
        return False, "empty"
    if len(password) < MIN_PASSWORD_LENGTH:
        return False, f"min_length:{MIN_PASSWORD_LENGTH}"
    return True, "ok"

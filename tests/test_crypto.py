"""Unit tests for Argon2id KDF, AES-256-GCM sealing, wiping, and password strength."""

from __future__ import annotations

import os
import pytest

from vaultswitch.security.crypto import (
    DecryptionError,
    KDFParams,
    derive_key,
    open_sealed,
    seal,
    validate_password_strength,
    wipe_bytes,
)

FAST_KDF = KDFParams(time_cost=1, memory_cost=8192, parallelism=1)


def test_argon2id_determinism_and_salt_uniqueness() -> None:
    salt1 = os.urandom(32)
    salt2 = os.urandom(32)
    k1 = derive_key("StrongPass#1234", salt1, FAST_KDF)
    k1_again = derive_key("StrongPass#1234", salt1, FAST_KDF)
    k2 = derive_key("StrongPass#1234", salt2, FAST_KDF)

    assert len(k1) == 32
    assert bytes(k1) == bytes(k1_again)
    assert bytes(k1) != bytes(k2)


def test_aes_gcm_roundtrip_and_tamper_detection() -> None:
    key = os.urandom(32)
    aad = b"vaultswitch-test-aad"
    plaintext = b"sensitive-session-cookie=secret123"
    nonce, ct = seal(key, plaintext, aad)

    assert plaintext not in ct
    assert open_sealed(key, nonce, ct, aad) == plaintext

    # Tampered ciphertext must fail authentication
    tampered = bytearray(ct)
    tampered[0] ^= 0xFF
    with pytest.raises(DecryptionError):
        open_sealed(key, nonce, bytes(tampered), aad)

    # Mismatched AAD must fail authentication
    with pytest.raises(DecryptionError):
        open_sealed(key, nonce, ct, b"wrong-aad")


def test_wipe_bytes_zeroes_buffer() -> None:
    buf = bytearray(b"super-secret-vmk-material")
    wipe_bytes(buf)
    assert all(b == 0 for b in buf)


def test_validate_password_strength() -> None:
    assert validate_password_strength("short")[0] is False
    assert validate_password_strength("         ")[0] is False
    assert validate_password_strength("ValidPass123")[0] is True

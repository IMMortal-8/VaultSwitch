"""Security primitives for VaultSwitch: Argon2id KDF, AES-256-GCM, DPAPI, and EncryptedVault."""

from vaultswitch.security.crypto import (
    DecryptionError,
    KDFParams,
    derive_key,
    open_sealed,
    seal,
    validate_password_strength,
    wipe_bytes,
)
from vaultswitch.security.vault import ActivityLog, EncryptedVault, VaultError, VaultLockedError

__all__ = [
    "ActivityLog",
    "DecryptionError",
    "EncryptedVault",
    "KDFParams",
    "VaultError",
    "VaultLockedError",
    "derive_key",
    "open_sealed",
    "seal",
    "validate_password_strength",
    "wipe_bytes",
]

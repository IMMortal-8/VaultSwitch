"""Unit tests for EncryptedVault (zero plaintext at rest, locking, tar safety)."""

from __future__ import annotations

import io
import json
import tarfile
import time
from pathlib import Path

import pytest

from vaultswitch.config import atomic_write_bytes
from vaultswitch.security.crypto import KDFParams, seal
from vaultswitch.security.vault import EncryptedVault, VaultError, VaultLockedError, _b64e, _blob_aad

FAST_KDF = KDFParams(time_cost=1, memory_cost=8192, parallelism=1)


def test_vault_zero_plaintext_and_roundtrip(tmp_path: Path) -> None:
    vault = EncryptedVault(tmp_path / "vault", kdf_params=FAST_KDF)
    assert not vault.is_initialized()

    vault.initialize("MasterSecretPass#1", dpapi_bound=False)
    assert vault.is_initialized()
    assert vault.is_unlocked()

    secret_label = "MainCompetitiveAccount"
    secret_token = b"REFRESH_TOKEN_SUPER_SECRET_XYZ_999"
    entry = vault.save_blob(
        platform_id="riot",
        label=secret_label,
        files={"files/RiotClientPrivateSettings.yaml": secret_token},
        note="Gold rank account",
    )

    # Verify ZERO plaintext anywhere on disk inside vault directory
    for fpath in (tmp_path / "vault").rglob("*"):
        if fpath.is_file():
            raw = fpath.read_bytes()
            assert secret_label.encode("utf-8") not in raw, f"Plaintext label leaked in {fpath}"
            assert secret_token not in raw, f"Plaintext token leaked in {fpath}"
            assert b"Gold rank account" not in raw, f"Plaintext note leaked in {fpath}"

    # Wrong password rejected
    vault.lock()
    assert not vault.is_unlocked()
    assert vault._vmk is None
    with pytest.raises(VaultLockedError):
        vault.list_accounts()

    with pytest.raises(VaultError):
        vault.unlock("WrongPassword123")

    # Unlock with correct password & restore
    vault.unlock("MasterSecretPass#1")
    accounts = vault.list_accounts("riot")
    assert len(accounts) == 1
    assert accounts[0]["label"] == secret_label

    loaded = vault.load_blob(entry["id"], "riot")
    assert loaded["files/RiotClientPrivateSettings.yaml"] == secret_token


def test_vault_change_password_and_delete(tmp_path: Path) -> None:
    vault = EncryptedVault(tmp_path / "vault", kdf_params=FAST_KDF)
    vault.initialize("InitialPassword#99", dpapi_bound=False)
    entry = vault.save_blob("ubisoft", "UbiAlt", {"files/user.dat": b"ubi-session"})

    vault.change_password("InitialPassword#99", "RotatedPassword#2026", dpapi_bound=False)
    vault.lock()

    with pytest.raises(VaultError):
        vault.unlock("InitialPassword#99")

    vault.unlock("RotatedPassword#2026")
    assert vault.load_blob(entry["id"], "ubisoft")["files/user.dat"] == b"ubi-session"

    blob_file = vault.blob_path(entry["id"])
    assert blob_file.exists()
    assert vault.delete_account(entry["id"]) is True
    assert not blob_file.exists()
    assert vault.list_accounts("ubisoft") == []


def test_vault_auto_lock(tmp_path: Path) -> None:
    vault = EncryptedVault(tmp_path / "vault", kdf_params=FAST_KDF)
    vault.initialize("AutoLockPassword#1", dpapi_bound=False)
    # Simulate idle time exceeding 1 minute
    vault._last_activity = time.monotonic() - 120
    assert vault.check_auto_lock(1) is True
    assert not vault.is_unlocked()


def test_vault_rejects_tar_path_traversal(tmp_path: Path) -> None:
    vault = EncryptedVault(tmp_path / "vault", kdf_params=FAST_KDF)
    vault.initialize("TarGuardPassword#1", dpapi_bound=False)
    entry = vault.save_blob("discord", "Disc1", {"files/settings.json": b"{}"})

    # Craft a malicious tar.gz containing ../evil.txt encrypted with the vault key
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo(name="../evil.txt")
        data = b"pwned"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    nonce, ct = seal(vault._vmk, buf.getvalue(), _blob_aad(entry["id"], "discord"))  # type: ignore[arg-type]
    atomic_write_bytes(
        vault.blob_path(entry["id"]),
        json.dumps({"version": 1, "nonce": _b64e(nonce), "ciphertext": _b64e(ct)}).encode("utf-8"),
    )

    with pytest.raises(VaultError, match="Path traversal"):
        vault.load_blob(entry["id"], "discord")

"""Zero-plaintext-at-rest encrypted vault for account session blobs and index."""

from __future__ import annotations

import base64
import io
import json
import os
import posixpath
import tarfile
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vaultswitch.config import atomic_write_bytes, atomic_write_json
from vaultswitch.security.crypto import (
    AES_KEY_BYTES,
    DecryptionError,
    KDFParams,
    derive_key,
    open_sealed,
    seal,
    validate_password_strength,
    wipe_bytes,
)
from vaultswitch.security.dpapi import (
    DPAPI_SUPPORTED,
    DPAPIError,
    dpapi_protect,
    dpapi_unprotect,
)

VAULT_VERSION = 1
INDEX_AAD = b"vaultswitch-index-v1"
VMK_AAD = b"vaultswitch-vmk-v1"
DPAPI_ENTROPY = b"VaultSwitch-VMK-DPAPI-v1"
MAX_TAR_UNCOMPRESSED_BYTES = 64 * 1024 * 1024  # 64 MiB safety limit
MAX_TAR_MEMBERS = 4096


class VaultError(Exception):
    """Base error for vault operations."""


class VaultLockedError(VaultError):
    """Raised when an operation requires an unlocked vault."""


class ActivityLog:
    """Strictly in-memory ring buffer of session actions (never persisted or uploaded)."""

    def __init__(self, max_entries: int = 100) -> None:
        self._lock = threading.Lock()
        self._entries: deque[dict[str, str]] = deque(maxlen=max_entries)

    def record(self, action: str, target: str = "", status: str = "ok", detail: str = "") -> None:
        entry = {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "action": action,
            "target": target,
            "status": status,
            "detail": detail,
        }
        with self._lock:
            self._entries.appendleft(entry)

    def list_entries(self) -> list[dict[str, str]]:
        with self._lock:
            return list(self._entries)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _blob_aad(blob_id: str, platform_id: str) -> bytes:
    return f"vaultswitch-blob-v1:{blob_id}:{platform_id}".encode("utf-8")


def _pack_files_tar_gz(files: dict[str, bytes]) -> bytearray:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=6) as tf:
        for rel_path in sorted(files.keys()):
            clean = posixpath.normpath(rel_path.replace("\\", "/")).lstrip("/")
            if not clean or clean in (".", "..") or clean.startswith("../"):
                raise VaultError(f"Unsafe archive entry path: {rel_path}")
            payload = files[rel_path]
            info = tarfile.TarInfo(name=clean)
            info.size = len(payload)
            info.mtime = 0
            info.mode = 0o600
            tf.addfile(info, io.BytesIO(payload))
    return bytearray(buf.getvalue())


def _unpack_files_tar_gz(raw_archive: bytes) -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    total_size = 0
    member_count = 0
    with tarfile.open(fileobj=io.BytesIO(raw_archive), mode="r:gz") as tf:
        for member in tf.getmembers():
            member_count += 1
            if member_count > MAX_TAR_MEMBERS:
                raise VaultError("Archive exceeds maximum allowed file count")
            if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                raise VaultError(f"Unsafe tar member type rejected: {member.name}")
            if member.isdir():
                continue
            if not member.isreg():
                raise VaultError(f"Unsupported tar member rejected: {member.name}")
            name = member.name.replace("\\", "/")
            if name.startswith("/") or (len(name) >= 2 and name[1] == ":"):
                raise VaultError(f"Absolute path rejected in archive: {member.name}")
            norm = posixpath.normpath(name)
            if norm in (".", "..") or norm.startswith("../") or "/../" in norm:
                raise VaultError(f"Path traversal rejected in archive: {member.name}")
            if member.size < 0 or total_size + member.size > MAX_TAR_UNCOMPRESSED_BYTES:
                raise VaultError("Archive exceeds uncompressed size safety limit")
            extracted = tf.extractfile(member)
            if extracted is None:
                continue
            data = extracted.read(member.size + 1)
            if len(data) != member.size:
                raise VaultError(f"Corrupted tar member size: {member.name}")
            total_size += len(data)
            result[norm] = data
    return result


class EncryptedVault:
    """Encrypted vault storing account index and session blobs with zero plaintext on disk."""

    def __init__(
        self,
        vault_dir: Path,
        kdf_params: KDFParams | None = None,
        activity_log: ActivityLog | None = None,
    ) -> None:
        self._vault_dir = Path(vault_dir).resolve()
        self._kdf_params = kdf_params or KDFParams()
        self._lock = threading.RLock()
        self._vmk: bytearray | None = None
        self._index: dict[str, dict[str, Any]] | None = None
        self._last_activity = time.monotonic()
        self.activity = activity_log or ActivityLog()

    @property
    def vault_dir(self) -> Path:
        return self._vault_dir

    @property
    def meta_path(self) -> Path:
        return self._vault_dir / "vault.meta.json"

    @property
    def index_path(self) -> Path:
        return self._vault_dir / "index.enc"

    @property
    def blobs_dir(self) -> Path:
        return self._vault_dir / "blobs"

    def blob_path(self, blob_id: str) -> Path:
        # Validate strict UUID-hex/alnum filename to prevent path injection
        safe_id = "".join(ch for ch in blob_id if ch.isalnum() or ch == "-")
        if not safe_id or safe_id != blob_id:
            raise VaultError("Invalid blob ID")
        return self.blobs_dir / f"{safe_id}.vblob"

    def is_initialized(self) -> bool:
        return self.meta_path.exists() and self.index_path.exists()

    def is_unlocked(self) -> bool:
        with self._lock:
            return self._vmk is not None and self._index is not None

    def touch(self) -> None:
        with self._lock:
            self._last_activity = time.monotonic()

    def check_auto_lock(self, timeout_minutes: int) -> bool:
        if timeout_minutes <= 0:
            return False
        with self._lock:
            if not self.is_unlocked():
                return False
            idle_seconds = time.monotonic() - self._last_activity
            if idle_seconds >= timeout_minutes * 60:
                self.lock()
                self.activity.record("vault.auto_lock", status="ok", detail="idle timeout")
                return True
            return False

    def status(self) -> dict[str, Any]:
        with self._lock:
            initialized = self.is_initialized()
            unlocked = self.is_unlocked()
            dpapi_bound = False
            if initialized:
                try:
                    meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
                    dpapi_bound = bool(meta.get("dpapi_bound", False))
                except (OSError, json.JSONDecodeError):
                    pass
            return {
                "initialized": initialized,
                "unlocked": unlocked,
                "dpapi_supported": DPAPI_SUPPORTED,
                "dpapi_bound": dpapi_bound,
                "vault_dir": str(self._vault_dir),
                "account_count": len(self._index) if unlocked and self._index is not None else None,
            }

    def initialize(self, password: str, dpapi_bound: bool = True) -> None:
        with self._lock:
            if self.is_initialized():
                raise VaultError("Vault is already initialized")
            ok, reason = validate_password_strength(password)
            if not ok:
                raise VaultError(f"Weak password ({reason})")

            use_dpapi = bool(dpapi_bound and DPAPI_SUPPORTED)
            self._vault_dir.mkdir(parents=True, exist_ok=True)
            self.blobs_dir.mkdir(parents=True, exist_ok=True)

            vmk = bytearray(os.urandom(AES_KEY_BYTES))
            salt = os.urandom(32)
            kek = derive_key(password, salt, self._kdf_params)
            try:
                meta = self._build_meta(vmk, kek, salt, self._kdf_params, use_dpapi)
                self._vmk = bytearray(vmk)
                self._index = {}
                self._write_index_locked()
                atomic_write_json(self.meta_path, meta)
                self._last_activity = time.monotonic()
                self.activity.record("vault.init", status="ok", detail=f"dpapi={use_dpapi}")
            except Exception:
                self.lock()
                raise
            finally:
                wipe_bytes(kek)
                wipe_bytes(vmk)

    def _build_meta(
        self,
        vmk: bytearray,
        kek: bytearray,
        salt: bytes,
        kdf_params: KDFParams,
        use_dpapi: bool,
    ) -> dict[str, Any]:
        vmk_nonce, vmk_ciphertext = seal(kek, vmk, VMK_AAD)
        if use_dpapi:
            vmk_ciphertext = dpapi_protect(vmk_ciphertext, DPAPI_ENTROPY)
        return {
            "version": VAULT_VERSION,
            "kdf": kdf_params.to_dict(),
            "salt": _b64e(salt),
            "dpapi_bound": use_dpapi,
            "vmk_nonce": _b64e(vmk_nonce),
            "vmk_ciphertext": _b64e(vmk_ciphertext),
        }

    def unlock(self, password: str) -> None:
        with self._lock:
            if not self.is_initialized():
                raise VaultError("Vault is not initialized")
            if not password:
                raise VaultError("Password cannot be empty")
            meta = self._read_meta()
            vmk = self._unwrap_vmk(meta, password)
            try:
                index = self._read_index_with_key(vmk)
            except Exception:
                wipe_bytes(vmk)
                raise
            wipe_bytes(self._vmk)
            self._vmk = vmk
            self._index = index
            self._last_activity = time.monotonic()
            self.activity.record("vault.unlock", status="ok")

    def lock(self) -> None:
        with self._lock:
            wipe_bytes(self._vmk)
            self._vmk = None
            if self._index is not None:
                self._index.clear()
                self._index = None

    def change_password(
        self, old_password: str, new_password: str, dpapi_bound: bool | None = None
    ) -> None:
        with self._lock:
            if not self.is_initialized():
                raise VaultError("Vault is not initialized")
            ok, reason = validate_password_strength(new_password)
            if not ok:
                raise VaultError(f"Weak password ({reason})")
            meta = self._read_meta()
            vmk = self._unwrap_vmk(meta, old_password)
            new_salt = os.urandom(32)
            new_kek = derive_key(new_password, new_salt, self._kdf_params)
            try:
                use_dpapi = (
                    bool(meta.get("dpapi_bound", False))
                    if dpapi_bound is None
                    else bool(dpapi_bound and DPAPI_SUPPORTED)
                )
                new_meta = self._build_meta(
                    vmk, new_kek, new_salt, self._kdf_params, use_dpapi
                )
                atomic_write_json(self.meta_path, new_meta)
                if self.is_unlocked():
                    self._last_activity = time.monotonic()
                self.activity.record("vault.change_password", status="ok")
            finally:
                wipe_bytes(new_kek)
                wipe_bytes(vmk)

    def _read_meta(self) -> dict[str, Any]:
        try:
            meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise VaultError("Failed to read vault metadata") from exc
        if int(meta.get("version", 0)) != VAULT_VERSION:
            raise VaultError("Unsupported vault version")
        return meta

    def _unwrap_vmk(self, meta: dict[str, Any], password: str) -> bytearray:
        kdf = KDFParams.from_dict(meta["kdf"])
        salt = _b64d(meta["salt"])
        nonce = _b64d(meta["vmk_nonce"])
        ciphertext = _b64d(meta["vmk_ciphertext"])
        if meta.get("dpapi_bound", False):
            if not DPAPI_SUPPORTED:
                raise VaultError("This vault is bound to Windows DPAPI")
            try:
                ciphertext = dpapi_unprotect(ciphertext, DPAPI_ENTROPY)
            except DPAPIError as exc:
                raise VaultError("DPAPI unwrap failed (different Windows user/machine)") from exc
        kek = derive_key(password, salt, kdf)
        try:
            raw_vmk = open_sealed(kek, nonce, ciphertext, VMK_AAD)
            return bytearray(raw_vmk)
        except DecryptionError as exc:
            raise VaultError("Invalid master password") from exc
        finally:
            wipe_bytes(kek)

    def _read_index_with_key(self, vmk: bytearray) -> dict[str, dict[str, Any]]:
        try:
            blob = json.loads(self.index_path.read_text(encoding="utf-8"))
            nonce = _b64d(blob["nonce"])
            ciphertext = _b64d(blob["ciphertext"])
            raw = open_sealed(vmk, nonce, ciphertext, INDEX_AAD)
            parsed = json.loads(raw.decode("utf-8"))
            accounts = parsed.get("accounts", {})
            if not isinstance(accounts, dict):
                raise VaultError("Corrupted vault index")
            return accounts
        except DecryptionError as exc:
            raise VaultError("Failed to decrypt vault index") from exc
        except (OSError, json.JSONDecodeError, KeyError, ValueError) as exc:
            raise VaultError("Corrupted vault index") from exc

    def _write_index_locked(self) -> None:
        if self._vmk is None or self._index is None:
            raise VaultLockedError("Vault is locked")
        payload = json.dumps({"version": 1, "accounts": self._index}, ensure_ascii=False).encode("utf-8")
        nonce, ciphertext = seal(self._vmk, payload, INDEX_AAD)
        atomic_write_json(
            self.index_path,
            {
                "version": 1,
                "nonce": _b64e(nonce),
                "ciphertext": _b64e(ciphertext),
            },
        )

    def _require_unlocked(self) -> None:
        if not self.is_unlocked():
            raise VaultLockedError("Vault is locked")
        self._last_activity = time.monotonic()

    def list_accounts(self, platform_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            self._require_unlocked()
            items = list(self._index.values())  # type: ignore[union-attr]
            if platform_id:
                items = [a for a in items if a.get("platform_id") == platform_id]
            items.sort(key=lambda a: (a.get("label", "").lower(), a.get("created_at", "")))
            return [dict(item) for item in items]

    def get_account(self, account_id: str) -> dict[str, Any] | None:
        with self._lock:
            self._require_unlocked()
            item = self._index.get(account_id)  # type: ignore[union-attr]
            return dict(item) if item else None

    def save_blob(
        self,
        platform_id: str,
        label: str,
        files: dict[str, bytes],
        note: str = "",
        extra: dict[str, Any] | None = None,
        existing_id: str | None = None,
    ) -> dict[str, Any]:
        clean_label = label.strip()
        if not clean_label:
            raise VaultError("Account label cannot be empty")
        with self._lock:
            self._require_unlocked()
            blob_id = existing_id or str(uuid.uuid4())
            now = _utc_now_iso()
            existing = self._index.get(blob_id)  # type: ignore[union-attr]
            created_at = existing["created_at"] if existing else now

            tar_buf = _pack_files_tar_gz(files)
            try:
                nonce, ciphertext = seal(
                    self._vmk,  # type: ignore[arg-type]
                    tar_buf,
                    _blob_aad(blob_id, platform_id),
                )
            finally:
                wipe_bytes(tar_buf)

            blob_payload = json.dumps(
                {
                    "version": 1,
                    "nonce": _b64e(nonce),
                    "ciphertext": _b64e(ciphertext),
                },
                separators=(",", ":"),
            ).encode("utf-8")
            atomic_write_bytes(self.blob_path(blob_id), blob_payload)

            entry = {
                "id": blob_id,
                "platform_id": platform_id,
                "label": clean_label,
                "note": note.strip(),
                "extra": dict(extra or {}),
                "created_at": created_at,
                "updated_at": now,
            }
            self._index[blob_id] = entry  # type: ignore[index]
            self._write_index_locked()
            self.activity.record("vault.save_account", target=platform_id, status="ok")
            return dict(entry)

    def load_blob(self, blob_id: str, expected_platform_id: str) -> dict[str, bytes]:
        with self._lock:
            self._require_unlocked()
            entry = self._index.get(blob_id)  # type: ignore[union-attr]
            if not entry or entry.get("platform_id") != expected_platform_id:
                raise VaultError("Account not found in vault for this platform")
            path = self.blob_path(blob_id)
            if not path.exists():
                raise VaultError("Encrypted account blob is missing from disk")
            try:
                envelope = json.loads(path.read_text(encoding="utf-8"))
                nonce = _b64d(envelope["nonce"])
                ciphertext = _b64d(envelope["ciphertext"])
                plain_tar = bytearray(
                    open_sealed(
                        self._vmk,  # type: ignore[arg-type]
                        nonce,
                        ciphertext,
                        _blob_aad(blob_id, expected_platform_id),
                    )
                )
            except DecryptionError as exc:
                raise VaultError("Account blob integrity check failed") from exc
            except (OSError, json.JSONDecodeError, KeyError, ValueError) as exc:
                raise VaultError("Corrupted account blob envelope") from exc
            try:
                return _unpack_files_tar_gz(bytes(plain_tar))
            finally:
                wipe_bytes(plain_tar)

    def delete_account(self, blob_id: str) -> bool:
        with self._lock:
            self._require_unlocked()
            entry = self._index.pop(blob_id, None)  # type: ignore[union-attr]
            if entry is None:
                return False
            path = self.blob_path(blob_id)
            if path.exists():
                try:
                    size = path.stat().st_size
                    if size > 0:
                        with open(path, "r+b") as fh:
                            fh.write(b"\x00" * size)
                            fh.flush()
                except OSError:
                    pass
                path.unlink(missing_ok=True)
            self._write_index_locked()
            self.activity.record(
                "vault.delete_account",
                target=str(entry.get("platform_id", "")),
                status="ok",
            )
            return True

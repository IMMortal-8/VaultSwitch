"""Windows DPAPI and Credential Manager bindings via ctypes (no external binaries)."""

from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes
from typing import Any

DPAPI_SUPPORTED = sys.platform == "win32"

if DPAPI_SUPPORTED:
    _crypt32 = ctypes.windll.crypt32
    _kernel32 = ctypes.windll.kernel32
    _advapi32 = ctypes.windll.advapi32

    CRYPTPROTECT_UI_FORBIDDEN = 0x01
    CRED_TYPE_GENERIC = 1
    ERROR_NOT_FOUND = 1168

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_byte)),
        ]

    class CREDENTIALW(ctypes.Structure):
        _fields_ = [
            ("Flags", wintypes.DWORD),
            ("Type", wintypes.DWORD),
            ("TargetName", wintypes.LPWSTR),
            ("Comment", wintypes.LPWSTR),
            ("LastWritten", wintypes.FILETIME),
            ("CredentialBlobSize", wintypes.DWORD),
            ("CredentialBlob", ctypes.POINTER(ctypes.c_byte)),
            ("Persist", wintypes.DWORD),
            ("AttributeCount", wintypes.DWORD),
            ("Attributes", ctypes.c_void_p),
            ("TargetAlias", wintypes.LPWSTR),
            ("UserName", wintypes.LPWSTR),
        ]

    PCREDENTIALW = ctypes.POINTER(CREDENTIALW)

    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(DATA_BLOB),
        wintypes.LPCWSTR,
        ctypes.POINTER(DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(DATA_BLOB),
    ]
    _crypt32.CryptProtectData.restype = wintypes.BOOL

    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(DATA_BLOB),
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(DATA_BLOB),
    ]
    _crypt32.CryptUnprotectData.restype = wintypes.BOOL

    _kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    _kernel32.LocalFree.restype = wintypes.HLOCAL

    _advapi32.CredReadW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(PCREDENTIALW),
    ]
    _advapi32.CredReadW.restype = wintypes.BOOL

    _advapi32.CredWriteW.argtypes = [PCREDENTIALW, wintypes.DWORD]
    _advapi32.CredWriteW.restype = wintypes.BOOL

    _advapi32.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
    _advapi32.CredDeleteW.restype = wintypes.BOOL

    _advapi32.CredFree.argtypes = [ctypes.c_void_p]
    _advapi32.CredFree.restype = None


class DPAPIError(Exception):
    """Raised when Windows DPAPI or Credential Manager operations fail."""


def _make_blob(raw: bytes) -> tuple[DATA_BLOB, Any]:
    if not raw:
        return DATA_BLOB(0, None), None
    buf = ctypes.create_string_buffer(raw, len(raw))
    ptr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte))
    return DATA_BLOB(len(raw), ptr), buf


def dpapi_protect(data: bytes, entropy: bytes | None = None) -> bytes:
    """Encrypt bytes using the current Windows user's DPAPI key."""
    if not DPAPI_SUPPORTED:
        raise NotImplementedError("DPAPI is only available on Windows")
    in_blob, in_buf = _make_blob(data)
    ent_blob, ent_buf = _make_blob(entropy or b"")
    ent_ptr = ctypes.byref(ent_blob) if entropy else None
    out_blob = DATA_BLOB()
    ok = _crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        None,
        ent_ptr,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    # Keep buffers alive across the ctypes call.
    _ = (in_buf, ent_buf)
    if not ok:
        raise DPAPIError(f"CryptProtectData failed: error {ctypes.GetLastError()}")
    try:
        if out_blob.cbData == 0 or not out_blob.pbData:
            return b""
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            _kernel32.LocalFree(out_blob.pbData)


def dpapi_unprotect(data: bytes, entropy: bytes | None = None) -> bytes:
    """Decrypt bytes previously protected with dpapi_protect."""
    if not DPAPI_SUPPORTED:
        raise NotImplementedError("DPAPI is only available on Windows")
    in_blob, in_buf = _make_blob(data)
    ent_blob, ent_buf = _make_blob(entropy or b"")
    ent_ptr = ctypes.byref(ent_blob) if entropy else None
    out_blob = DATA_BLOB()
    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ent_ptr,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    _ = (in_buf, ent_buf)
    if not ok:
        raise DPAPIError(f"CryptUnprotectData failed: error {ctypes.GetLastError()}")
    try:
        if out_blob.cbData == 0 or not out_blob.pbData:
            return b""
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            if out_blob.cbData > 0:
                ctypes.memset(out_blob.pbData, 0, out_blob.cbData)
            _kernel32.LocalFree(out_blob.pbData)


def cred_target_candidates(target: str) -> list[str]:
    """Return exact target and LegacyGeneric alias used by Electron/Epic launchers."""
    t = target.strip()
    if not t:
        return []
    candidates = [t]
    prefix = "LegacyGeneric:target="
    if t.startswith(prefix):
        bare = t[len(prefix) :]
        if bare:
            candidates.append(bare)
    else:
        candidates.append(prefix + t)
    return candidates


def cred_read_generic(target: str) -> dict[str, Any] | None:
    """Read a specific generic credential by exact target name (never enumerates)."""
    if not DPAPI_SUPPORTED:
        return None
    for candidate in cred_target_candidates(target):
        cred_ptr = PCREDENTIALW()
        ok = _advapi32.CredReadW(candidate, CRED_TYPE_GENERIC, 0, ctypes.byref(cred_ptr))
        if not ok:
            err = ctypes.GetLastError()
            if err == ERROR_NOT_FOUND:
                continue
            raise DPAPIError(f"CredReadW failed for {candidate}: error {err}")
        try:
            c = cred_ptr.contents
            blob = b""
            if c.CredentialBlobSize > 0 and c.CredentialBlob:
                blob = ctypes.string_at(c.CredentialBlob, c.CredentialBlobSize)
            return {
                "target_name": c.TargetName or candidate,
                "user_name": c.UserName or "",
                "target_alias": c.TargetAlias or "",
                "comment": c.Comment or "",
                "persist": int(c.Persist),
                "blob": list(blob),
            }
        finally:
            _advapi32.CredFree(cred_ptr)
    return None


def cred_write_generic(cred: dict[str, Any]) -> None:
    """Write a specific generic credential into Windows Credential Manager."""
    if not DPAPI_SUPPORTED:
        raise NotImplementedError("Windows Credential Manager is only available on Windows")
    target = str(cred.get("target_name", "")).strip()
    if not target:
        raise DPAPIError("Credential target_name is empty")
    blob_bytes = bytes(cred.get("blob") or [])
    if not blob_bytes or len(blob_bytes) > 2560:
        raise DPAPIError("Invalid credential blob size")
    blob_buf = ctypes.create_string_buffer(blob_bytes, len(blob_bytes))

    struct = CREDENTIALW()
    struct.Flags = 0
    struct.Type = CRED_TYPE_GENERIC
    struct.TargetName = target
    struct.Comment = str(cred.get("comment", "")) or None
    struct.CredentialBlobSize = len(blob_bytes)
    struct.CredentialBlob = ctypes.cast(blob_buf, ctypes.POINTER(ctypes.c_byte))
    persist = int(cred.get("persist", 2))
    struct.Persist = persist if 1 <= persist <= 3 else 2
    struct.AttributeCount = 0
    struct.Attributes = None
    struct.TargetAlias = str(cred.get("target_alias", "")) or None
    struct.UserName = str(cred.get("user_name", "")) or None

    ok = _advapi32.CredWriteW(ctypes.byref(struct), 0)
    ctypes.memset(blob_buf, 0, len(blob_bytes))
    if not ok:
        raise DPAPIError(f"CredWriteW failed for {target}: error {ctypes.GetLastError()}")


def cred_delete_generic(target: str) -> bool:
    """Delete a specific generic credential and its LegacyGeneric alias if present."""
    if not DPAPI_SUPPORTED:
        return False
    deleted = False
    for candidate in cred_target_candidates(target):
        ok = _advapi32.CredDeleteW(candidate, CRED_TYPE_GENERIC, 0)
        if ok:
            deleted = True
        else:
            err = ctypes.GetLastError()
            if err != ERROR_NOT_FOUND:
                raise DPAPIError(f"CredDeleteW failed for {candidate}: error {err}")
    return deleted

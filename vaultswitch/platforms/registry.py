"""Restricted HKCU Windows registry helpers for allowlisted launcher paths only."""

from __future__ import annotations

import sys

if sys.platform == "win32":
    import winreg
else:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore[assignment]

ALLOWED_SUBKEY_PREFIXES = (
    "software\\valve\\steam",
    "software\\epic games\\",
)


def _validate_subkey(subkey: str) -> str:
    clean = subkey.strip().replace("/", "\\").lstrip("\\")
    lower = clean.lower()
    if not any(lower == p or lower.startswith(p) for p in ALLOWED_SUBKEY_PREFIXES):
        raise PermissionError(f"Registry subkey is outside allowlist: {subkey}")
    return clean


def read_hkcu(subkey: str, value_name: str) -> str | None:
    """Read a string value from an allowlisted HKCU subkey."""
    if winreg is None:
        return None
    clean = _validate_subkey(subkey)
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, clean, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, value_name)
            return str(val)
    except FileNotFoundError:
        return None
    except OSError:
        return None


def write_hkcu(subkey: str, value_name: str, value: str) -> None:
    """Write a REG_SZ value into an allowlisted HKCU subkey."""
    if winreg is None:
        return
    clean = _validate_subkey(subkey)
    with winreg.CreateKeyEx(
        winreg.HKEY_CURRENT_USER, clean, 0, winreg.KEY_SET_VALUE
    ) as key:
        winreg.SetValueEx(key, value_name, 0, winreg.REG_SZ, value)


def delete_hkcu(subkey: str, value_name: str) -> bool:
    """Delete a value from an allowlisted HKCU subkey."""
    if winreg is None:
        return False
    clean = _validate_subkey(subkey)
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, clean, 0, winreg.KEY_SET_VALUE
        ) as key:
            winreg.DeleteValue(key, value_name)
            return True
    except FileNotFoundError:
        return False

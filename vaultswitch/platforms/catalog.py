"""Local platform catalog loader and path safety guards (100% offline)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from vaultswitch.platforms.steam import find_steam_root

CATALOG_PATH = Path(__file__).resolve().parent.parent / "data" / "platforms.json"


def load_catalog() -> dict[str, dict[str, Any]]:
    """Load the bundled platform definitions strictly from local package data."""
    raw = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    platforms = raw.get("platforms", {})
    if not isinstance(platforms, dict):
        raise ValueError("Invalid platforms.json schema")
    return platforms


def expand_win_vars(
    pattern: str,
    platform_folder: str = "",
    env_overrides: dict[str, str] | None = None,
) -> Path:
    """Expand Windows environment placeholders into a normalized Path."""
    env = dict(os.environ)
    if env_overrides:
        env.update(env_overrides)

    mapping = {
        "%AppData%": env.get("APPDATA", ""),
        "%LocalAppData%": env.get("LOCALAPPDATA", ""),
        "%ProgramData%": env.get("PROGRAMDATA", ""),
        "%ProgramFiles%": env.get("PROGRAMFILES", ""),
        "%ProgramFiles(x86)%": env.get("PROGRAMFILES(X86)", env.get("PROGRAMFILES", "")),
        "%UserProfile%": env.get("USERPROFILE", str(Path.home())),
        "%Platform_Folder%": platform_folder,
    }
    text = pattern
    for token, replacement in mapping.items():
        if replacement:
            text = text.replace(token, replacement)
            text = text.replace(token.lower(), replacement)
            text = text.replace(token.upper(), replacement)
    return Path(os.path.expandvars(text))


def is_safe_target_path(path: Path) -> bool:
    """Prevent destructive operations on drive roots or OS critical directories."""
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path

    parts = resolved.parts
    # Must be at least 3 segments deep (e.g. C:\Users\name\AppData\...)
    if len(parts) < 3:
        return False

    lower = str(resolved).lower().rstrip("\\/")
    forbidden_prefixes = (
        "c:\\windows",
        "c:\\system volume information",
        "c:\\$recycle.bin",
    )
    if any(lower == p or lower.startswith(p + "\\") for p in forbidden_prefixes):
        return False

    # Never allow direct deletion of C:\Users or C:\Users\<user> or AppData root
    if len(parts) == 3 and parts[1].lower() == "users":
        return False
    if lower.endswith("\\appdata") or lower.endswith("\\appdata\\local") or lower.endswith("\\appdata\\roaming"):
        return False
    return True


def resolve_platform_exe(
    spec: dict[str, Any],
    exe_override: str = "",
    env_overrides: dict[str, str] | None = None,
) -> Path | None:
    """Find the executable path for a platform if installed."""
    if exe_override.strip():
        candidate = Path(exe_override.strip())
        if candidate.exists() and candidate.is_file():
            return candidate

    if spec.get("handler") == "steam":
        root = find_steam_root()
        if root is not None:
            exe = root / "steam.exe"
            if exe.exists():
                return exe

    candidates = [spec.get("exe_default", "")] + list(spec.get("exe_fallbacks", []))
    for raw in candidates:
        if not raw:
            continue
        p = expand_win_vars(raw, env_overrides=env_overrides)
        if p.exists() and p.is_file():
            return p
    return None

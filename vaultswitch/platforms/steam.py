"""Pure-Python Valve VDF parser/serializer and Steam account switcher."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from vaultswitch.config import atomic_write_bytes
from vaultswitch.platforms.process import close_processes, launch_detached
from vaultswitch.platforms.registry import delete_hkcu, read_hkcu, write_hkcu

STEAM_REG_SUBKEY = r"Software\Valve\Steam"
STEAM_EXES = ["steam.exe", "steamwebhelper.exe", "GameOverlayUI.exe"]


class VDFParseError(Exception):
    """Raised when a VDF file has malformed syntax."""


def _tokenize_vdf(text: str) -> list[str]:
    tokens: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            newline = text.find("\n", i)
            i = n if newline == -1 else newline + 1
            continue
        if ch in ("{", "}"):
            tokens.append(ch)
            i += 1
            continue
        if ch == '"':
            i += 1
            chars: list[str] = []
            closed = False
            while i < n:
                c = text[i]
                if c == "\\":
                    if i + 1 < n:
                        nxt = text[i + 1]
                        if nxt == "n":
                            chars.append("\n")
                        elif nxt == "t":
                            chars.append("\t")
                        else:
                            chars.append(nxt)
                        i += 2
                        continue
                if c == '"':
                    closed = True
                    i += 1
                    break
                chars.append(c)
                i += 1
            if not closed:
                raise VDFParseError("Unterminated quoted string in VDF")
            tokens.append('"' + "".join(chars))  # prefix with " to mark string token
            continue
        # Unquoted token
        start = i
        while i < n and not text[i].isspace() and text[i] not in ('"', "{", "}"):
            i += 1
        tokens.append('"' + text[start:i])
    return tokens


def parse_vdf(text: str) -> dict[str, Any]:
    """Parse Valve KeyValues (VDF) text into an ordered nested dict."""
    cleaned = text.lstrip("\ufeff")
    tokens = _tokenize_vdf(cleaned)
    idx = 0

    def parse_map(in_block: bool) -> dict[str, Any]:
        nonlocal idx
        out: dict[str, Any] = {}
        while idx < len(tokens):
            tok = tokens[idx]
            if tok == "}":
                if in_block:
                    idx += 1
                    return out
                raise VDFParseError("Unexpected '}'")
            if tok == "{":
                raise VDFParseError("Unexpected '{' where key expected")
            key = tok[1:]
            idx += 1
            if idx >= len(tokens):
                raise VDFParseError(f"Missing value for key {key!r}")
            nxt = tokens[idx]
            if nxt == "{":
                idx += 1
                out[key] = parse_map(True)
            elif nxt == "}":
                raise VDFParseError(f"Unexpected '}}' after key {key!r}")
            else:
                out[key] = nxt[1:]
                idx += 1
        if in_block:
            raise VDFParseError("Unclosed '{' block in VDF")
        return out

    return parse_map(False)


def _escape_vdf_str(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )


def dump_vdf(data: dict[str, Any], indent: int = 0) -> str:
    """Serialize a nested dict back to Valve KeyValues (VDF) format."""
    lines: list[str] = []
    pad = "\t" * indent
    for key, val in data.items():
        ek = _escape_vdf_str(str(key))
        if isinstance(val, dict):
            lines.append(f'{pad}"{ek}"')
            lines.append(f"{pad}{{")
            inner = dump_vdf(val, indent + 1)
            if inner:
                lines.append(inner)
            lines.append(f"{pad}}}")
        else:
            ev = _escape_vdf_str("" if val is None else str(val))
            lines.append(f'{pad}"{ek}"\t\t"{ev}"')
    return "\n".join(lines) + ("\n" if indent == 0 else "")


def find_steam_root(override_exe: str | None = None) -> Path | None:
    """Locate Steam installation directory on Windows."""
    if override_exe and override_exe.strip():
        p = Path(override_exe.strip())
        if p.is_file():
            return p.parent
        if p.is_dir() and (p / "steam.exe").exists():
            return p

    for val_name in ("SteamPath", "SteamExe"):
        reg_val = read_hkcu(STEAM_REG_SUBKEY, val_name)
        if reg_val:
            candidate = Path(reg_val.replace("/", "\\"))
            if candidate.is_file():
                candidate = candidate.parent
            if (candidate / "config").exists() or (candidate / "steam.exe").exists():
                return candidate

    pf86 = os.environ.get("PROGRAMFILES(X86)") or os.environ.get("PROGRAMFILES") or r"C:\Program Files (x86)"
    default_root = Path(pf86) / "Steam"
    if (default_root / "config").exists() or (default_root / "steam.exe").exists():
        return default_root
    return None


def _find_ci_key(mapping: dict[str, Any], target: str) -> str | None:
    low = target.lower()
    for k in mapping.keys():
        if str(k).lower() == low:
            return str(k)
    return None


def _get_ci(mapping: dict[str, Any], target: str, default: str = "") -> str:
    key = _find_ci_key(mapping, target)
    if key is None:
        return default
    val = mapping.get(key)
    return str(val) if val is not None else default


def _set_ci(mapping: dict[str, Any], target: str, value: str) -> None:
    key = _find_ci_key(mapping, target)
    mapping[key if key is not None else target] = value


def list_steam_accounts(steam_root: Path) -> list[dict[str, Any]]:
    """Read accounts from Steam's config/loginusers.vdf (or .vdf_last fallback)."""
    login_vdf = steam_root / "config" / "loginusers.vdf"
    backup_vdf = steam_root / "config" / "loginusers.vdf_last"
    target = login_vdf if login_vdf.exists() else backup_vdf
    if not target.exists():
        return []

    parsed = parse_vdf(target.read_text(encoding="utf-8", errors="replace"))
    users_key = _find_ci_key(parsed, "users")
    users_map = parsed.get(users_key) if users_key else parsed
    if not isinstance(users_map, dict):
        return []

    accounts: list[dict[str, Any]] = []
    auto_login_ids: list[str] = []
    most_recent_ids: list[str] = []

    for sid, raw_user in users_map.items():
        if not isinstance(raw_user, dict):
            continue
        steam_id = str(sid).strip()
        if not steam_id.isdigit():
            continue
        account_name = _get_ci(raw_user, "AccountName")
        persona_name = _get_ci(raw_user, "PersonaName")
        if not account_name and not persona_name:
            continue
        auto_login = _get_ci(raw_user, "AutoLogin") == "1"
        most_recent = _get_ci(raw_user, "MostRecent") == "1"
        if auto_login:
            auto_login_ids.append(steam_id)
        if most_recent:
            most_recent_ids.append(steam_id)
        accounts.append(
            {
                "id": steam_id,
                "platform_id": "steam",
                "steam_id": steam_id,
                "account_name": account_name,
                "persona_name": persona_name,
                "label": persona_name or account_name,
                "timestamp": _get_ci(raw_user, "Timestamp"),
                "offline_wanted": _get_ci(raw_user, "WantsOfflineMode") == "1",
                "is_active": False,
            }
        )

    active_id = ""
    if len(auto_login_ids) == 1:
        active_id = auto_login_ids[0]
    elif len(most_recent_ids) == 1:
        active_id = most_recent_ids[0]

    for acc in accounts:
        if acc["steam_id"] == active_id:
            acc["is_active"] = True

    accounts.sort(key=lambda a: (not a["is_active"], a["label"].lower()))
    return accounts


def update_loginusers_file(
    steam_root: Path, selected_steam_id: str | None, offline_mode: bool = False
) -> str:
    """Update loginusers.vdf for target steam_id (or clear all if None) and return AccountName."""
    config_dir = steam_root / "config"
    config_dir.mkdir(parents=True, exist_ok=True)
    login_vdf = config_dir / "loginusers.vdf"
    backup_vdf = config_dir / "loginusers.vdf_last"

    if login_vdf.exists():
        raw_bytes = login_vdf.read_bytes()
        if raw_bytes:
            atomic_write_bytes(backup_vdf, raw_bytes)
        parsed = parse_vdf(raw_bytes.decode("utf-8", errors="replace"))
    elif backup_vdf.exists():
        parsed = parse_vdf(backup_vdf.read_text(encoding="utf-8", errors="replace"))
    else:
        parsed = {"users": {}}

    users_key = _find_ci_key(parsed, "users") or "users"
    if users_key not in parsed or not isinstance(parsed[users_key], dict):
        parsed[users_key] = {}
    users_map: dict[str, Any] = parsed[users_key]

    selected_account_name = ""
    found_target = selected_steam_id is None

    for sid, raw_user in users_map.items():
        if not isinstance(raw_user, dict):
            continue
        is_target = selected_steam_id is not None and str(sid).strip() == selected_steam_id.strip()
        _set_ci(raw_user, "MostRecent", "1" if is_target else "0")
        _set_ci(raw_user, "AutoLogin", "1" if is_target else "0")
        _set_ci(raw_user, "RememberPassword", "1" if is_target else "0")
        if is_target:
            found_target = True
            selected_account_name = _get_ci(raw_user, "AccountName")
            _set_ci(raw_user, "WantsOfflineMode", "1" if offline_mode else "0")
            _set_ci(raw_user, "SkipOfflineModeWarning", "1" if offline_mode else "0")

    if selected_steam_id is not None and not found_target:
        raise ValueError(f"Steam account {selected_steam_id} not found in loginusers.vdf")

    serialized = dump_vdf(parsed).encode("utf-8")
    atomic_write_bytes(login_vdf, serialized)
    return selected_account_name


def switch_steam_account(
    steam_root: Path,
    steam_id: str | None,
    offline_mode: bool = False,
    auto_start: bool = True,
    manage_processes: bool = True,
) -> dict[str, Any]:
    """Close Steam, update loginusers.vdf + AutoLoginUser registry, and optionally relaunch."""
    steam_exe = steam_root / "steam.exe"
    if manage_processes:
        close_processes(
            STEAM_EXES,
            graceful_exe=steam_exe if steam_exe.exists() else None,
            graceful_args=["-shutdown"],
        )

    account_name = update_loginusers_file(steam_root, steam_id, offline_mode=offline_mode)
    if account_name:
        write_hkcu(STEAM_REG_SUBKEY, "AutoLoginUser", account_name)
    else:
        delete_hkcu(STEAM_REG_SUBKEY, "AutoLoginUser")

    if auto_start and steam_exe.exists():
        args = ["-offline"] if offline_mode else []
        launch_detached(steam_exe, args=args, working_dir=steam_root)

    return {
        "steam_id": steam_id,
        "account_name": account_name,
        "offline_mode": offline_mode,
        "launched": bool(auto_start and steam_exe.exists()),
    }

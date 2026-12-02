"""Unified platform switcher engine backed by EncryptedVault."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from vaultswitch.config import ConfigManager, atomic_write_bytes
from vaultswitch.platforms.catalog import (
    expand_win_vars,
    is_safe_target_path,
    load_catalog,
    resolve_platform_exe,
)
from vaultswitch.platforms.process import close_processes, is_running, launch_detached
from vaultswitch.platforms.registry import delete_hkcu, read_hkcu, write_hkcu
from vaultswitch.platforms.steam import find_steam_root, list_steam_accounts, switch_steam_account
from vaultswitch.security.dpapi import (
    DPAPI_SUPPORTED,
    cred_delete_generic,
    cred_read_generic,
    cred_write_generic,
)
from vaultswitch.security.vault import EncryptedVault, VaultLockedError

META_REGISTRY_FILE = "__meta__/registry.json"
META_CREDENTIAL_FILE = "__meta__/credential.json"
META_JSON_FIELDS_FILE = "__meta__/json_fields.json"


class SwitcherError(Exception):
    """Raised when a platform account capture, clear, or switch operation fails."""


def _get_nested_json(doc: dict[str, Any], dotted_path: str) -> Any:
    cur: Any = doc
    for part in dotted_path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _set_nested_json(doc: dict[str, Any], dotted_path: str, value: Any) -> None:
    parts = dotted_path.split(".")
    cur: Any = doc
    for part in parts[:-1]:
        nxt = cur.get(part)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[part] = nxt
        cur = nxt
    cur[parts[-1]] = value


def _collect_dir_into_map(
    src_dir: Path,
    prefix: str,
    out: dict[str, bytes],
    exclude_extensions: set[str],
    exclude_dirs: set[str],
) -> None:
    for root, dirs, files in os_walk_sorted(src_dir):
        dirs[:] = [d for d in sorted(dirs) if d.lower() not in exclude_dirs]
        for fname in sorted(files):
            if Path(fname).suffix.lower() in exclude_extensions:
                continue
            fpath = root / fname
            rel = fpath.relative_to(src_dir).as_posix()
            out[f"files/{prefix}/{rel}"] = fpath.read_bytes()


def os_walk_sorted(root: Path):
    import os

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames.sort()
        yield Path(dirpath), dirnames, filenames


class PlatformSwitcher:
    """Orchestrates platform discovery, capture-to-vault, switching, and add-new."""

    def __init__(
        self,
        vault: EncryptedVault,
        config_mgr: ConfigManager,
        catalog: dict[str, dict[str, Any]] | None = None,
        env_overrides: dict[str, str] | None = None,
        manage_processes: bool = True,
    ) -> None:
        self._vault = vault
        self._config_mgr = config_mgr
        self._catalog = catalog if catalog is not None else load_catalog()
        self._env_overrides = env_overrides
        self._manage_processes = manage_processes

    def _get_spec(self, platform_id: str) -> dict[str, Any]:
        spec = self._catalog.get(platform_id)
        if not spec:
            raise SwitcherError(f"Unknown platform: {platform_id}")
        return spec

    def _resolve_exe(self, platform_id: str) -> Path | None:
        spec = self._get_spec(platform_id)
        cfg = self._config_mgr.load()
        override = cfg.platform_exe_overrides.get(platform_id, "")
        return resolve_platform_exe(spec, exe_override=override, env_overrides=self._env_overrides)

    def _expand(self, raw_path: str, platform_id: str) -> Path:
        exe = self._resolve_exe(platform_id)
        folder = str(exe.parent) if exe else ""
        return expand_win_vars(raw_path, platform_folder=folder, env_overrides=self._env_overrides)

    def list_platforms(self) -> list[dict[str, Any]]:
        cfg = self._config_mgr.load()
        unlocked = self._vault.is_unlocked()
        saved_counts: dict[str, int] = {}
        if unlocked:
            for acc in self._vault.list_accounts():
                pid = acc.get("platform_id", "")
                saved_counts[pid] = saved_counts.get(pid, 0) + 1

        out: list[dict[str, Any]] = []
        for pid, spec in self._catalog.items():
            exe = self._resolve_exe(pid)
            installed = exe is not None
            if spec.get("handler") == "steam" and not installed:
                steam_root = find_steam_root(cfg.platform_exe_overrides.get("steam"))
                installed = steam_root is not None
            running = is_running(spec.get("exes_to_end", [])) if self._manage_processes else False
            count = saved_counts.get(pid, 0) if unlocked else None
            if spec.get("handler") == "steam" and unlocked:
                steam_root = find_steam_root(cfg.platform_exe_overrides.get("steam"))
                if steam_root is not None:
                    count = len(list_steam_accounts(steam_root))
            out.append(
                {
                    "id": pid,
                    "name": spec.get("name", pid),
                    "name_ar": spec.get("name_ar", spec.get("name", pid)),
                    "handler": spec.get("handler", "generic"),
                    "color": spec.get("color", "#1f2937"),
                    "accent": spec.get("accent", "#3b82f6"),
                    "installed": installed,
                    "running": running,
                    "exe_path": str(exe) if exe else "",
                    "exe_override": cfg.platform_exe_overrides.get(pid, ""),
                    "account_count": count,
                }
            )
        return out

    def list_accounts(self, platform_id: str) -> list[dict[str, Any]]:
        if not self._vault.is_unlocked():
            raise VaultLockedError("Vault must be unlocked to view accounts")
        spec = self._get_spec(platform_id)
        if spec.get("handler") == "steam":
            cfg = self._config_mgr.load()
            steam_root = find_steam_root(cfg.platform_exe_overrides.get("steam"))
            live = list_steam_accounts(steam_root) if steam_root else []
            # Attach optional custom note from vault if present
            vault_notes = {
                a.get("extra", {}).get("steam_id"): a.get("note", "")
                for a in self._vault.list_accounts("steam")
                if a.get("extra", {}).get("steam_id")
            }
            for item in live:
                item["note"] = vault_notes.get(item["steam_id"], "")
            return live
        return self._vault.list_accounts(platform_id)

    def close_platform(self, platform_id: str) -> None:
        if not self._manage_processes:
            return
        spec = self._get_spec(platform_id)
        exe = self._resolve_exe(platform_id)
        close_processes(
            spec.get("exes_to_end", []),
            graceful_exe=exe,
            graceful_args=spec.get("graceful_quit_args") or None,
        )

    def launch_platform(self, platform_id: str, extra_args: list[str] | None = None) -> None:
        spec = self._get_spec(platform_id)
        exe = self._resolve_exe(platform_id)
        if exe is None:
            raise SwitcherError(f"{spec.get('name', platform_id)} executable was not found")
        args = list(spec.get("launch_args", [])) + list(extra_args or [])
        launch_detached(exe, args=args, working_dir=exe.parent)

    def capture_current_account(
        self, platform_id: str, label: str, note: str = "", existing_id: str | None = None
    ) -> dict[str, Any]:
        if not self._vault.is_unlocked():
            raise VaultLockedError("Vault is locked")
        spec = self._get_spec(platform_id)
        if spec.get("handler") == "steam":
            raise SwitcherError("Steam accounts are automatically read from loginusers.vdf")

        self.close_platform(platform_id)
        payload: dict[str, bytes] = {}
        json_fields_capture: list[dict[str, Any]] = []
        reg_capture: list[dict[str, str]] = []

        for item in spec.get("login_items", []):
            kind = item.get("type")
            key = item.get("key", "")
            optional = bool(item.get("optional", False))
            target = self._expand(item["path"], platform_id)

            if kind == "file":
                if not target.exists() or not target.is_file():
                    if optional:
                        continue
                    raise SwitcherError(f"Required login file not found: {target}")
                payload[f"files/{key}"] = target.read_bytes()
            elif kind == "dir":
                if not target.exists() or not target.is_dir():
                    if optional:
                        continue
                    raise SwitcherError(f"Required login folder not found: {target}")
                excl_ext = {e.lower() for e in item.get("exclude_extensions", [])}
                excl_dir = {d.lower() for d in item.get("exclude_dirs", [])}
                _collect_dir_into_map(target, key, payload, excl_ext, excl_dir)
            elif kind == "json_field":
                if not target.exists() or not target.is_file():
                    if optional:
                        continue
                    raise SwitcherError(f"Required JSON config not found: {target}")
                try:
                    doc = json.loads(target.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError) as exc:
                    raise SwitcherError(f"Invalid JSON in {target}: {exc}") from exc
                jpath = item["json_path"]
                val = _get_nested_json(doc, jpath)
                if (val is None or val == "") and not optional:
                    raise SwitcherError(f"No active account found in {target.name} ({jpath})")
                json_fields_capture.append(
                    {
                        "raw_path": item["path"],
                        "json_path": jpath,
                        "value": val,
                    }
                )

        if json_fields_capture:
            payload[META_JSON_FIELDS_FILE] = json.dumps(
                json_fields_capture, ensure_ascii=False
            ).encode("utf-8")

        for reg_item in spec.get("registry_keys", []):
            val = read_hkcu(reg_item["subkey"], reg_item["value_name"])
            if val is not None:
                reg_capture.append(
                    {
                        "subkey": reg_item["subkey"],
                        "value_name": reg_item["value_name"],
                        "value": val,
                    }
                )
            elif not reg_item.get("optional", False):
                raise SwitcherError(
                    f"Required registry value missing: {reg_item['subkey']}:{reg_item['value_name']}"
                )
        if reg_capture:
            payload[META_REGISTRY_FILE] = json.dumps(reg_capture).encode("utf-8")

        cred_target = spec.get("credential_target", "")
        if cred_target and DPAPI_SUPPORTED:
            cred = cred_read_generic(cred_target)
            if cred is not None:
                payload[META_CREDENTIAL_FILE] = json.dumps(cred).encode("utf-8")

        if not payload:
            raise SwitcherError(f"No active session data found for {spec.get('name', platform_id)}")

        entry = self._vault.save_blob(
            platform_id=platform_id,
            label=label,
            files=payload,
            note=note,
            existing_id=existing_id,
        )
        self._vault.activity.record("platform.capture", target=platform_id, status="ok")
        return entry

    def _clear_live_session(self, platform_id: str) -> None:
        spec = self._get_spec(platform_id)
        for raw in spec.get("clear_paths", []):
            target = self._expand(raw, platform_id)
            if not is_safe_target_path(target):
                raise SwitcherError(f"Refusing unsafe path deletion: {target}")
            if target.is_dir():
                shutil.rmtree(target, ignore_errors=True)
            elif target.exists():
                try:
                    target.unlink()
                except OSError as exc:
                    raise SwitcherError(f"Failed to clear {target}: {exc}") from exc

        for jf in spec.get("clear_json_fields", []):
            target = self._expand(jf["path"], platform_id)
            if target.exists() and target.is_file():
                try:
                    doc = json.loads(target.read_text(encoding="utf-8"))
                    _set_nested_json(doc, jf["json_path"], jf.get("value", ""))
                    atomic_write_bytes(
                        target,
                        (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
                    )
                except (OSError, json.JSONDecodeError) as exc:
                    raise SwitcherError(f"Failed updating {target}: {exc}") from exc

        for reg_item in spec.get("registry_keys", []):
            delete_hkcu(reg_item["subkey"], reg_item["value_name"])

        cred_target = spec.get("credential_target", "")
        if cred_target and DPAPI_SUPPORTED:
            cred_delete_generic(cred_target)

    def switch_account(
        self,
        platform_id: str,
        account_id: str,
        auto_start: bool = True,
        offline_mode: bool | None = None,
    ) -> dict[str, Any]:
        if not self._vault.is_unlocked():
            raise VaultLockedError("Vault is locked")
        spec = self._get_spec(platform_id)
        cfg = self._config_mgr.load()

        if spec.get("handler") == "steam":
            steam_root = find_steam_root(cfg.platform_exe_overrides.get("steam"))
            if steam_root is None:
                raise SwitcherError("Steam installation folder not found")
            use_offline = cfg.steam_offline_mode if offline_mode is None else bool(offline_mode)
            res = switch_steam_account(
                steam_root=steam_root,
                steam_id=account_id,
                offline_mode=use_offline,
                auto_start=auto_start,
                manage_processes=self._manage_processes,
            )
            self._vault.activity.record("platform.switch", target="steam", status="ok")
            return res

        # 1. Decrypt and validate payload BEFORE closing/clearing anything live
        files = self._vault.load_blob(account_id, expected_platform_id=platform_id)
        if not files:
            raise SwitcherError("Decrypted account session is empty")

        # 2. Close processes and clear current session
        self.close_platform(platform_id)
        self._clear_live_session(platform_id)

        # 3. Restore files & directories
        item_by_key = {item["key"]: item for item in spec.get("login_items", []) if "key" in item}
        for archive_path, content in files.items():
            if archive_path.startswith("__meta__/"):
                continue
            if not archive_path.startswith("files/"):
                continue
            rel = archive_path[len("files/") :]
            key_name, sep, sub_rel = rel.partition("/")
            item = item_by_key.get(key_name)
            if not item:
                continue
            dest_base = self._expand(item["path"], platform_id)
            if item.get("type") == "file" and not sep:
                if not is_safe_target_path(dest_base):
                    raise SwitcherError(f"Unsafe restore target: {dest_base}")
                atomic_write_bytes(dest_base, content)
            elif item.get("type") == "dir" and sub_rel:
                dest_file = (dest_base / Path(sub_rel)).resolve()
                base_resolved = dest_base.resolve()
                if base_resolved not in dest_file.parents:
                    raise SwitcherError(f"Path escape rejected: {sub_rel}")
                if not is_safe_target_path(dest_file):
                    raise SwitcherError(f"Unsafe restore target: {dest_file}")
                atomic_write_bytes(dest_file, content)

        # 4. Restore JSON fields
        if META_JSON_FIELDS_FILE in files:
            entries = json.loads(files[META_JSON_FIELDS_FILE].decode("utf-8"))
            for jf in entries:
                target = self._expand(jf["raw_path"], platform_id)
                if not is_safe_target_path(target):
                    raise SwitcherError(f"Unsafe JSON target: {target}")
                doc = {}
                if target.exists():
                    doc = json.loads(target.read_text(encoding="utf-8"))
                _set_nested_json(doc, jf["json_path"], jf["value"])
                atomic_write_bytes(
                    target,
                    (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
                )

        # 5. Restore registry keys
        if META_REGISTRY_FILE in files:
            reg_entries = json.loads(files[META_REGISTRY_FILE].decode("utf-8"))
            for reg in reg_entries:
                write_hkcu(reg["subkey"], reg["value_name"], str(reg["value"]))

        # 6. Restore Windows Credential Manager entry (Epic Games)
        if META_CREDENTIAL_FILE in files and DPAPI_SUPPORTED:
            cred = json.loads(files[META_CREDENTIAL_FILE].decode("utf-8"))
            cred_write_generic(cred)

        launched = False
        if auto_start:
            exe = self._resolve_exe(platform_id)
            if exe is not None:
                self.launch_platform(platform_id)
                launched = True

        self._vault.activity.record("platform.switch", target=platform_id, status="ok")
        return {"platform_id": platform_id, "account_id": account_id, "launched": launched}

    def prepare_add_new(self, platform_id: str, auto_start: bool = True) -> dict[str, Any]:
        if not self._vault.is_unlocked():
            raise VaultLockedError("Vault is locked")
        spec = self._get_spec(platform_id)
        cfg = self._config_mgr.load()

        if spec.get("handler") == "steam":
            steam_root = find_steam_root(cfg.platform_exe_overrides.get("steam"))
            if steam_root is None:
                raise SwitcherError("Steam installation folder not found")
            res = switch_steam_account(
                steam_root=steam_root,
                steam_id=None,
                offline_mode=cfg.steam_offline_mode,
                auto_start=auto_start,
                manage_processes=self._manage_processes,
            )
            self._vault.activity.record("platform.add_new", target="steam", status="ok")
            return res

        self.close_platform(platform_id)
        self._clear_live_session(platform_id)
        launched = False
        if auto_start and self._resolve_exe(platform_id) is not None:
            self.launch_platform(platform_id)
            launched = True
        self._vault.activity.record("platform.add_new", target=platform_id, status="ok")
        return {"platform_id": platform_id, "launched": launched}

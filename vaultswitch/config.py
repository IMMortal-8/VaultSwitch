"""Local application configuration management (strictly zero telemetry)."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from vaultswitch import APP_NAME


def get_app_data_dir() -> Path:
    """Return the local directory where VaultSwitch stores config and vault data."""
    override = os.environ.get("VAULTSWITCH_CONFIG_DIR", "").strip()
    if override:
        return Path(override).expanduser().resolve()
    local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app_data:
        return (Path(local_app_data) / APP_NAME).resolve()
    return (Path.home() / f".{APP_NAME.lower()}").resolve()


def default_vault_dir() -> Path:
    """Return the default encrypted vault directory path."""
    return get_app_data_dir() / "Vault"


@dataclass
class AppConfig:
    """Non-secret user preferences stored locally."""

    vault_dir: str = ""
    language: str = "ar"
    auto_lock_minutes: int = 5
    steam_offline_mode: bool = False
    platform_exe_overrides: dict[str, str] = field(default_factory=dict)

    def normalized(self) -> "AppConfig":
        lang = self.language if self.language in ("ar", "en") else "ar"
        lock_mins = max(1, min(int(self.auto_lock_minutes), 120))
        vault = self.vault_dir.strip() or str(default_vault_dir())
        overrides = {
            str(k).strip(): str(v).strip()
            for k, v in (self.platform_exe_overrides or {}).items()
            if str(k).strip() and str(v).strip()
        }
        return AppConfig(
            vault_dir=vault,
            language=lang,
            auto_lock_minutes=lock_mins,
            steam_offline_mode=bool(self.steam_offline_mode),
            platform_exe_overrides=overrides,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self.normalized())


def atomic_write_bytes(dest: Path, data: bytes) -> None:
    """Atomically write bytes to dest using a sibling temporary file."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{dest.name}.", suffix=".tmp", dir=str(dest.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, dest)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def atomic_write_json(dest: Path, payload: dict[str, Any]) -> None:
    """Atomically write JSON with UTF-8 encoding."""
    raw = (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    atomic_write_bytes(dest, raw)


class ConfigManager:
    """Thread-safe loader and saver for AppConfig."""

    def __init__(self, config_dir: Path | None = None) -> None:
        self._config_dir = config_dir
        self._config_path = (config_dir or get_app_data_dir()) / "config.json"

    @property
    def config_path(self) -> Path:
        if self._config_dir is None:
            return get_app_data_dir() / "config.json"
        return self._config_path

    def load(self) -> AppConfig:
        path = self.config_path
        if not path.exists():
            cfg = AppConfig().normalized()
            return cfg
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return AppConfig().normalized()
        if not isinstance(raw, dict):
            return AppConfig().normalized()
        return AppConfig(
            vault_dir=str(raw.get("vault_dir", "")),
            language=str(raw.get("language", "ar")),
            auto_lock_minutes=int(raw.get("auto_lock_minutes", 5)),
            steam_offline_mode=bool(raw.get("steam_offline_mode", False)),
            platform_exe_overrides=dict(raw.get("platform_exe_overrides") or {}),
        ).normalized()

    def save(self, cfg: AppConfig) -> AppConfig:
        clean = cfg.normalized()
        atomic_write_json(self.config_path, clean.to_dict())
        return clean

    def update(self, patch: dict[str, Any]) -> AppConfig:
        current = self.load()
        data = current.to_dict()
        if "language" in patch and patch["language"] in ("ar", "en"):
            data["language"] = patch["language"]
        if "auto_lock_minutes" in patch:
            data["auto_lock_minutes"] = int(patch["auto_lock_minutes"])
        if "steam_offline_mode" in patch:
            data["steam_offline_mode"] = bool(patch["steam_offline_mode"])
        if "vault_dir" in patch and isinstance(patch["vault_dir"], str):
            val = patch["vault_dir"].strip()
            if val:
                data["vault_dir"] = val
        if "platform_exe_overrides" in patch and isinstance(
            patch["platform_exe_overrides"], dict
        ):
            data["platform_exe_overrides"] = patch["platform_exe_overrides"]
        return self.save(AppConfig(**data))

    def resolve_vault_dir(self) -> Path:
        return Path(self.load().vault_dir).expanduser().resolve()

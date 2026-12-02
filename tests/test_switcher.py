"""End-to-end sandboxed capture -> clear -> switch tests for PlatformSwitcher."""

from __future__ import annotations

import json
from pathlib import Path

from vaultswitch.config import ConfigManager
from vaultswitch.platforms.catalog import load_catalog
from vaultswitch.platforms.switcher import PlatformSwitcher
from vaultswitch.security.crypto import KDFParams
from vaultswitch.security.vault import EncryptedVault

FAST_KDF = KDFParams(time_cost=1, memory_cost=8192, parallelism=1)


def _setup_sandbox(tmp_path: Path):
    env_dir = tmp_path / "env"
    appdata = env_dir / "AppData" / "Roaming"
    localappdata = env_dir / "AppData" / "Local"
    programdata = env_dir / "ProgramData"
    programfiles = env_dir / "ProgramFiles"
    for d in (appdata, localappdata, programdata, programfiles):
        d.mkdir(parents=True, exist_ok=True)

    env_overrides = {
        "APPDATA": str(appdata),
        "LOCALAPPDATA": str(localappdata),
        "PROGRAMDATA": str(programdata),
        "PROGRAMFILES": str(programfiles),
        "PROGRAMFILES(X86)": str(programfiles),
        "USERPROFILE": str(env_dir),
    }

    cfg_mgr = ConfigManager(tmp_path / "cfg")
    cfg_mgr.update({"vault_dir": str(tmp_path / "vault")})
    vault = EncryptedVault(cfg_mgr.resolve_vault_dir(), kdf_params=FAST_KDF)
    vault.initialize("SwitcherPass#1234", dpapi_bound=False)
    switcher = PlatformSwitcher(
        vault,
        cfg_mgr,
        catalog=load_catalog(),
        env_overrides=env_overrides,
        manage_processes=False,
    )
    return switcher, vault, appdata, localappdata


def test_file_based_platform_capture_clear_and_switch(tmp_path: Path) -> None:
    switcher, vault, _, localappdata = _setup_sandbox(tmp_path)

    ubi_dir = localappdata / "Ubisoft Game Launcher"
    ubi_dir.mkdir(parents=True)
    user_dat = ubi_dir / "user.dat"
    settings_yaml = ubi_dir / "settings.yaml"

    # Account A live
    user_dat.write_bytes(b"UBI_SESSION_ACCOUNT_A")
    settings_yaml.write_bytes(b"lang: en\n")
    acc_a = switcher.capture_current_account("ubisoft", "Account A", note="Main")

    # Prepare Add New clears live session
    switcher.prepare_add_new("ubisoft", auto_start=False)
    assert not user_dat.exists()

    # Account B live
    user_dat.write_bytes(b"UBI_SESSION_ACCOUNT_B")
    acc_b = switcher.capture_current_account("ubisoft", "Account B")

    # Verify zero plaintext session leaked inside vault directory
    for p in vault.vault_dir.rglob("*"):
        if p.is_file():
            raw = p.read_bytes()
            assert b"UBI_SESSION_ACCOUNT_A" not in raw
            assert b"UBI_SESSION_ACCOUNT_B" not in raw

    # Switch back to A
    switcher.switch_account("ubisoft", acc_a["id"], auto_start=False)
    assert user_dat.read_bytes() == b"UBI_SESSION_ACCOUNT_A"

    # Switch to B
    switcher.switch_account("ubisoft", acc_b["id"], auto_start=False)
    assert user_dat.read_bytes() == b"UBI_SESSION_ACCOUNT_B"


def test_json_field_platform_battlenet_roundtrip(tmp_path: Path) -> None:
    switcher, _, appdata, _ = _setup_sandbox(tmp_path)

    bnet_dir = appdata / "Battle.net"
    bnet_dir.mkdir(parents=True)
    bnet_cfg = bnet_dir / "Battle.net.config"
    bnet_cfg.write_text(
        json.dumps({"Client": {"SavedAccountNames": "alpha@example.invalid", "Other": 42}}),
        encoding="utf-8",
    )

    acc_a = switcher.capture_current_account("battlenet", "Alpha BNet")

    switcher.prepare_add_new("battlenet", auto_start=False)
    cleared = json.loads(bnet_cfg.read_text(encoding="utf-8"))
    assert cleared["Client"]["SavedAccountNames"] == ""
    assert cleared["Client"]["Other"] == 42

    switcher.switch_account("battlenet", acc_a["id"], auto_start=False)
    restored = json.loads(bnet_cfg.read_text(encoding="utf-8"))
    assert restored["Client"]["SavedAccountNames"] == "alpha@example.invalid"
    assert restored["Client"]["Other"] == 42

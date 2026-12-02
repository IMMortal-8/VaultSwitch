"""Unit tests for pure-Python Valve VDF parsing, serialization, and Steam switching."""

from __future__ import annotations

from pathlib import Path

from vaultswitch.platforms.steam import (
    dump_vdf,
    list_steam_accounts,
    parse_vdf,
    update_loginusers_file,
)

SAMPLE_LOGINUSERS = '''"users"
{
\t"76561198000000001"
\t{
\t\t"AccountName"\t\t"alpha_user"
\t\t"PersonaName"\t\t"Alpha \\"Pro\\""
\t\t"RememberPassword"\t\t"1"
\t\t"WantsOfflineMode"\t\t"0"
\t\t"SkipOfflineModeWarning"\t\t"0"
\t\t"AllowAutoLogin"\t\t"1"
\t\t"MostRecent"\t\t"1"
\t\t"AutoLogin"\t\t"1"
\t\t"Timestamp"\t\t"1700000001"
\t}
\t"76561198000000002"
\t{
\t\t"AccountName"\t\t"beta_user"
\t\t"PersonaName"\t\t"BetaAlt"
\t\t"RememberPassword"\t\t"1"
\t\t"WantsOfflineMode"\t\t"0"
\t\t"MostRecent"\t\t"0"
\t\t"AutoLogin"\t\t"0"
\t\t"Timestamp"\t\t"1700000002"
\t}
}
'''


def test_parse_and_dump_vdf_roundtrip() -> None:
    parsed = parse_vdf(SAMPLE_LOGINUSERS)
    assert "users" in parsed
    assert parsed["users"]["76561198000000001"]["PersonaName"] == 'Alpha "Pro"'

    reparsed = parse_vdf(dump_vdf(parsed))
    assert reparsed == parsed


def test_list_and_switch_steam_accounts(tmp_path: Path) -> None:
    steam_root = tmp_path / "Steam"
    cfg_dir = steam_root / "config"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "loginusers.vdf").write_text(SAMPLE_LOGINUSERS, encoding="utf-8")

    initial = list_steam_accounts(steam_root)
    assert len(initial) == 2
    active = [a for a in initial if a["is_active"]]
    assert len(active) == 1
    assert active[0]["steam_id"] == "76561198000000001"

    # Switch to second account with offline mode enabled
    auto_name = update_loginusers_file(steam_root, "76561198000000002", offline_mode=True)
    assert auto_name == "beta_user"
    assert (cfg_dir / "loginusers.vdf_last").exists()

    after = list_steam_accounts(steam_root)
    active_after = [a for a in after if a["is_active"]]
    assert len(active_after) == 1
    assert active_after[0]["steam_id"] == "76561198000000002"
    assert active_after[0]["offline_wanted"] is True

    # Add New clears all active flags
    cleared_name = update_loginusers_file(steam_root, None, offline_mode=False)
    assert cleared_name == ""
    after_clear = list_steam_accounts(steam_root)
    assert all(not a["is_active"] for a in after_clear)

"""Security tests for the localhost-only Flask server (auth, Host, CSRF, CSP, lock)."""

from __future__ import annotations

from pathlib import Path

from vaultswitch.config import ConfigManager
from vaultswitch.platforms.switcher import PlatformSwitcher
from vaultswitch.security.crypto import KDFParams
from vaultswitch.security.vault import EncryptedVault
from vaultswitch.web.server import create_app

FAST_KDF = KDFParams(time_cost=1, memory_cost=8192, parallelism=1)
BASE = "http://127.0.0.1:5000"


def _make_client(tmp_path: Path):
    cfg_mgr = ConfigManager(tmp_path / "cfg")
    cfg_mgr.update({"vault_dir": str(tmp_path / "vault")})
    vault = EncryptedVault(cfg_mgr.resolve_vault_dir(), kdf_params=FAST_KDF)
    switcher = PlatformSwitcher(vault, cfg_mgr, manage_processes=False)
    app, token = create_app(vault, switcher, cfg_mgr, session_secret="unit-test-secret")
    return app.test_client(), token, vault


def test_bootstrap_cookie_single_use_and_auth_required(tmp_path: Path) -> None:
    client, token, _ = _make_client(tmp_path)

    # Unauthenticated request must fail with 401
    r_unauth = client.get(f"{BASE}/api/platforms")
    assert r_unauth.status_code == 401

    # Valid bootstrap token exchanges for HttpOnly Strict cookie
    r_auth = client.get(f"{BASE}/auth?t={token}")
    assert r_auth.status_code == 302
    cookie_header = r_auth.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie_header
    assert "SameSite=Strict" in cookie_header

    # Reusing the same bootstrap token must be rejected
    r_reuse = client.get(f"{BASE}/auth?t={token}")
    assert r_reuse.status_code == 403


def test_dns_rebinding_and_csrf_protection(tmp_path: Path) -> None:
    client, token, _ = _make_client(tmp_path)
    assert client.get(f"{BASE}/auth?t={token}").status_code == 302

    # Spoofed Host header must be rejected (DNS rebinding protection)
    r_evil = client.get(f"{BASE}/api/bootstrap", headers={"Host": "evil.com"})
    assert r_evil.status_code == 403

    r_boot = client.get(f"{BASE}/api/bootstrap")
    assert r_boot.status_code == 200
    assert "Content-Security-Policy" in r_boot.headers
    assert "no-store" in r_boot.headers.get("Cache-Control", "")
    csrf = r_boot.get_json()["csrf_token"]

    # Missing CSRF header on POST must fail with 403
    r_nocsrf = client.post(
        f"{BASE}/api/vault/init",
        json={"password": "StrongPassword#123", "dpapi_bound": False},
    )
    assert r_nocsrf.status_code == 403

    # Mismatched Origin must fail with 403
    r_bad_origin = client.post(
        f"{BASE}/api/vault/init",
        headers={"X-Vault-CSRF": csrf, "Origin": "http://evil.com"},
        json={"password": "StrongPassword#123", "dpapi_bound": False},
    )
    assert r_bad_origin.status_code == 403

    # Valid CSRF + Origin initializes vault, then lock enforces 423 on accounts
    r_init = client.post(
        f"{BASE}/api/vault/init",
        headers={"X-Vault-CSRF": csrf, "Origin": BASE},
        json={"password": "StrongPassword#123", "dpapi_bound": False},
    )
    assert r_init.status_code == 200

    r_lock = client.post(
        f"{BASE}/api/vault/lock",
        headers={"X-Vault-CSRF": csrf, "Origin": BASE},
        json={},
    )
    assert r_lock.status_code == 200

    r_locked_acc = client.get(f"{BASE}/api/platforms/ubisoft/accounts")
    assert r_locked_acc.status_code == 423

"""Hardened localhost-only Flask server with DNS-rebinding, CSRF, cookie, and CSP guards."""

from __future__ import annotations

import hmac
import re
import secrets
import tempfile
from pathlib import Path
from typing import Any

from flask import (
    Flask,
    Response,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
)
from itsdangerous import BadSignature, URLSafeSerializer

from vaultswitch import APP_NAME, __version__
from vaultswitch.config import ConfigManager
from vaultswitch.platforms.switcher import PlatformSwitcher, SwitcherError
from vaultswitch.security.dpapi import DPAPI_SUPPORTED
from vaultswitch.security.vault import EncryptedVault, VaultError, VaultLockedError

SESSION_COOKIE_NAME = "vaultswitch_session"
HOST_LOOPBACK_RE = re.compile(r"^127\.0\.0\.1(?::\d{1,5})?$")
MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def create_app(
    vault: EncryptedVault,
    switcher: PlatformSwitcher,
    config_mgr: ConfigManager,
    session_secret: str | None = None,
    expected_port: int | None = None,
) -> tuple[Flask, str]:
    """Create the hardened Flask app and return (app, one_time_bootstrap_token)."""
    web_dir = Path(__file__).resolve().parent
    app = Flask(
        __name__,
        template_folder=str(web_dir / "templates"),
        static_folder=str(web_dir / "static"),
    )

    secret = session_secret or secrets.token_hex(32)
    serializer = URLSafeSerializer(secret, salt="vaultswitch-session-v1")
    bootstrap_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    session_id = secrets.token_urlsafe(24)
    state = {
        "bootstrap_used": False,
        "expected_port": expected_port,
    }
    app.config["VAULTSWITCH_STATE"] = state
    app.config["VAULTSWITCH_CSRF"] = csrf_token

    def _valid_host(host_header: str) -> bool:
        host = (host_header or "").strip()
        exp_port = state.get("expected_port")
        if exp_port is not None:
            return hmac.compare_digest(host, f"127.0.0.1:{exp_port}")
        return bool(HOST_LOOPBACK_RE.match(host))

    def _has_valid_session() -> bool:
        raw_cookie = request.cookies.get(SESSION_COOKIE_NAME, "")
        if not raw_cookie:
            return False
        try:
            payload = serializer.loads(raw_cookie)
        except BadSignature:
            return False
        return isinstance(payload, dict) and hmac.compare_digest(
            str(payload.get("sid", "")), session_id
        )

    @app.before_request
    def _security_guard() -> Response | tuple[Response, int] | None:
        if not _valid_host(request.host):
            return jsonify({"ok": False, "error": "Forbidden host header"}), 403

        if request.path == "/auth":
            return None

        if request.path.startswith("/static/"):
            return None

        if not _has_valid_session():
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "Unauthorized session"}), 401
            return Response("Unauthorized: open via VaultSwitch launcher.", status=401)

        if request.path.startswith("/api/") and request.method in MUTATING_METHODS:
            origin = request.headers.get("Origin", "").strip()
            if origin:
                scheme, sep, origin_host = origin.partition("://")
                if scheme != "http" or sep != "://" or not hmac.compare_digest(origin_host, request.host):
                    return jsonify({"ok": False, "error": "Origin mismatch"}), 403
            header_csrf = request.headers.get("X-Vault-CSRF", "")
            if not hmac.compare_digest(header_csrf, csrf_token):
                return jsonify({"ok": False, "error": "Invalid CSRF token"}), 403

        if request.path.startswith("/api/"):
            cfg = config_mgr.load()
            vault.check_auto_lock(cfg.auto_lock_minutes)

        return None

    @app.after_request
    def _security_headers(resp: Response) -> Response:
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "form-action 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'none'"
        )
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        if request.path.startswith("/api/") or request.path == "/auth":
            resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            resp.headers["Pragma"] = "no-cache"
        return resp

    @app.get("/auth")
    def auth_exchange() -> Response | tuple[Response, int]:
        token = request.args.get("t", "")
        if state["bootstrap_used"] or not hmac.compare_digest(token, bootstrap_token):
            return jsonify({"ok": False, "error": "Invalid or expired bootstrap token"}), 403
        state["bootstrap_used"] = True
        signed = serializer.dumps({"sid": session_id})
        resp = make_response(redirect("/", code=302))
        resp.set_cookie(
            SESSION_COOKIE_NAME,
            signed,
            httponly=True,
            samesite="Strict",
            path="/",
        )
        return resp

    @app.get("/")
    def index() -> str:
        return render_template("index.html", app_name=APP_NAME, version=__version__)

    @app.get("/api/bootstrap")
    def api_bootstrap() -> Response:
        cfg = config_mgr.load()
        return jsonify(
            {
                "ok": True,
                "app": {"name": APP_NAME, "version": __version__},
                "csrf_token": csrf_token,
                "vault": vault.status(),
                "config": cfg.to_dict(),
                "security": {
                    "offline_only": True,
                    "zero_telemetry": True,
                    "encryption": "AES-256-GCM",
                    "kdf": "Argon2id (128 MiB)",
                    "dpapi_supported": DPAPI_SUPPORTED,
                    "plaintext_cache": False,
                },
            }
        )

    @app.post("/api/vault/init")
    def api_vault_init() -> tuple[Response, int] | Response:
        body = request.get_json(silent=True) or {}
        password = str(body.get("password", ""))
        dpapi_bound = bool(body.get("dpapi_bound", True))
        try:
            vault.initialize(password, dpapi_bound=dpapi_bound)
        except VaultError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True, "vault": vault.status()})

    @app.post("/api/vault/unlock")
    def api_vault_unlock() -> tuple[Response, int] | Response:
        body = request.get_json(silent=True) or {}
        password = str(body.get("password", ""))
        try:
            vault.unlock(password)
        except VaultError as exc:
            vault.activity.record("vault.unlock", status="failed")
            return jsonify({"ok": False, "error": str(exc)}), 401
        return jsonify({"ok": True, "vault": vault.status()})

    @app.post("/api/vault/lock")
    def api_vault_lock() -> Response:
        vault.lock()
        vault.activity.record("vault.lock", status="ok")
        return jsonify({"ok": True, "vault": vault.status()})

    @app.post("/api/vault/change-password")
    def api_vault_change_password() -> tuple[Response, int] | Response:
        body = request.get_json(silent=True) or {}
        old_pw = str(body.get("old_password", ""))
        new_pw = str(body.get("new_password", ""))
        dpapi_bound = body.get("dpapi_bound")
        if dpapi_bound is not None:
            dpapi_bound = bool(dpapi_bound)
        try:
            vault.change_password(old_pw, new_pw, dpapi_bound=dpapi_bound)
        except VaultError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True, "vault": vault.status()})

    @app.get("/api/platforms")
    def api_platforms() -> Response:
        return jsonify({"ok": True, "platforms": switcher.list_platforms()})

    @app.get("/api/platforms/<platform_id>/accounts")
    def api_platform_accounts(platform_id: str) -> tuple[Response, int] | Response:
        try:
            accounts = switcher.list_accounts(platform_id)
        except VaultLockedError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 423
        except SwitcherError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 404
        return jsonify({"ok": True, "accounts": accounts})

    @app.post("/api/platforms/<platform_id>/capture")
    def api_platform_capture(platform_id: str) -> tuple[Response, int] | Response:
        body = request.get_json(silent=True) or {}
        label = str(body.get("label", ""))
        note = str(body.get("note", ""))
        existing_id = body.get("existing_id")
        try:
            account = switcher.capture_current_account(
                platform_id, label=label, note=note, existing_id=existing_id
            )
        except VaultLockedError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 423
        except (SwitcherError, VaultError) as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True, "account": account})

    @app.post("/api/platforms/<platform_id>/switch")
    def api_platform_switch(platform_id: str) -> tuple[Response, int] | Response:
        body = request.get_json(silent=True) or {}
        account_id = str(body.get("account_id", "")).strip()
        auto_start = bool(body.get("auto_start", True))
        offline_mode = body.get("offline_mode")
        if not account_id:
            return jsonify({"ok": False, "error": "account_id is required"}), 400
        try:
            result = switcher.switch_account(
                platform_id,
                account_id=account_id,
                auto_start=auto_start,
                offline_mode=offline_mode if offline_mode is None else bool(offline_mode),
            )
        except VaultLockedError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 423
        except (SwitcherError, VaultError, ValueError) as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True, "result": result})

    @app.post("/api/platforms/<platform_id>/add-new")
    def api_platform_add_new(platform_id: str) -> tuple[Response, int] | Response:
        body = request.get_json(silent=True) or {}
        auto_start = bool(body.get("auto_start", True))
        try:
            result = switcher.prepare_add_new(platform_id, auto_start=auto_start)
        except VaultLockedError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 423
        except (SwitcherError, VaultError) as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True, "result": result})

    @app.post("/api/platforms/<platform_id>/launch")
    def api_platform_launch(platform_id: str) -> tuple[Response, int] | Response:
        try:
            switcher.launch_platform(platform_id)
        except (SwitcherError, FileNotFoundError) as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True})

    @app.post("/api/platforms/<platform_id>/close")
    def api_platform_close(platform_id: str) -> tuple[Response, int] | Response:
        try:
            switcher.close_platform(platform_id)
        except SwitcherError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True})

    @app.delete("/api/accounts/<account_id>")
    def api_account_delete(account_id: str) -> tuple[Response, int] | Response:
        try:
            deleted = vault.delete_account(account_id)
        except VaultLockedError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 423
        except VaultError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        if not deleted:
            return jsonify({"ok": False, "error": "Account not found"}), 404
        return jsonify({"ok": True})

    @app.get("/api/settings")
    def api_settings_get() -> Response:
        return jsonify({"ok": True, "config": config_mgr.load().to_dict()})

    @app.post("/api/settings")
    def api_settings_post() -> Response:
        body = request.get_json(silent=True) or {}
        updated = config_mgr.update(body)
        return jsonify({"ok": True, "config": updated.to_dict()})

    @app.get("/api/activity")
    def api_activity() -> Response:
        return jsonify({"ok": True, "entries": vault.activity.list_entries()})

    return app, bootstrap_token


def smoke_check() -> None:
    """Run a headless Flask test-client check of auth, headers, and bootstrap."""
    from vaultswitch.security.crypto import KDFParams

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        cfg_mgr = ConfigManager(tmp_path / "cfg")
        cfg_mgr.update({"vault_dir": str(tmp_path / "vault")})
        vault = EncryptedVault(
            cfg_mgr.resolve_vault_dir(),
            kdf_params=KDFParams(time_cost=1, memory_cost=8192, parallelism=1),
        )
        switcher = PlatformSwitcher(vault, cfg_mgr, manage_processes=False)
        app, token = create_app(vault, switcher, cfg_mgr, session_secret="smoke-secret")
        client = app.test_client()
        base = "http://127.0.0.1:5000"

        r_auth = client.get(f"{base}/auth?t={token}")
        assert r_auth.status_code == 302, f"unexpected auth status {r_auth.status_code}"

        r_home = client.get(f"{base}/")
        assert r_home.status_code == 200, f"unexpected home status {r_home.status_code}"
        assert "Content-Security-Policy" in r_home.headers
        assert r_home.headers.get("X-Frame-Options") == "DENY"

        r_boot = client.get(f"{base}/api/bootstrap")
        assert r_boot.status_code == 200
        data: dict[str, Any] = r_boot.get_json()
        assert data["ok"] is True
        assert data["security"]["offline_only"] is True
    print("SMOKE_OK")

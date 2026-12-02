"""VaultSwitch entrypoint: starts localhost-only server and opens WebView2 desktop window."""

from __future__ import annotations

import argparse
import secrets
import sys
import threading
import webbrowser

from werkzeug.serving import make_server

from vaultswitch import APP_NAME
from vaultswitch.config import ConfigManager
from vaultswitch.platforms.switcher import PlatformSwitcher
from vaultswitch.security.vault import EncryptedVault
from vaultswitch.web.server import create_app


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="VaultSwitch — 100% Offline Account Switcher")
    parser.add_argument(
        "--browser",
        action="store_true",
        help="Open in default web browser instead of a standalone WebView2 window.",
    )
    args = parser.parse_args(argv)

    config_mgr = ConfigManager()
    vault_dir = config_mgr.resolve_vault_dir()
    vault = EncryptedVault(vault_dir)
    switcher = PlatformSwitcher(vault, config_mgr)

    session_secret = secrets.token_hex(32)
    app, bootstrap_token = create_app(vault, switcher, config_mgr, session_secret=session_secret)

    server = make_server("127.0.0.1", 0, app, threaded=True)
    port = server.server_port
    app.config["VAULTSWITCH_STATE"]["expected_port"] = port

    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    entry_url = f"http://127.0.0.1:{port}/auth?t={bootstrap_token}"

    try:
        if args.browser:
            print(f"{APP_NAME} running locally at http://127.0.0.1:{port}")
            webbrowser.open(entry_url)
            print("Press Ctrl+C to lock the vault and stop.")
            try:
                while server_thread.is_alive():
                    server_thread.join(timeout=0.5)
            except KeyboardInterrupt:
                pass
        else:
            import webview

            webview.create_window(
                APP_NAME,
                entry_url,
                width=1160,
                height=760,
                min_size=(920, 620),
                background_color="#0b0f17",
            )
            webview.start(private_mode=True, debug=False)
    finally:
        vault.lock()
        server.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())

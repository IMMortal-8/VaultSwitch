"""Hardened local web server and embedded UI for VaultSwitch."""

from vaultswitch.web.server import create_app, smoke_check

__all__ = ["create_app", "smoke_check"]

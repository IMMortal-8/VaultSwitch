"""Static audit tests guaranteeing zero outbound network libraries or external URLs."""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG_DIR = ROOT / "vaultswitch"
RUN_PY = ROOT / "run.py"

FORBIDDEN_NET_MODULES = {
    "requests",
    "urllib",
    "urllib3",
    "http.client",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "poplib",
    "imaplib",
    "telnetlib",
    "xmlrpc",
    "socket",
}

URL_PATTERN = re.compile(r"https?://[^\s\"'<>`]+", re.IGNORECASE)
ALLOWED_LOOPBACK_FILES = {"server.py", "run.py"}


def test_no_outbound_network_imports() -> None:
    py_files = list(PKG_DIR.rglob("*.py")) + [RUN_PY]
    for path in py_files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert alias.name not in FORBIDDEN_NET_MODULES and top not in FORBIDDEN_NET_MODULES, (
                        f"Forbidden network import {alias.name!r} in {path}"
                    )
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                top = mod.split(".")[0]
                assert mod not in FORBIDDEN_NET_MODULES and top not in FORBIDDEN_NET_MODULES, (
                    f"Forbidden network import from {mod!r} in {path}"
                )


def test_no_external_urls_in_code_or_assets() -> None:
    exts = {".py", ".html", ".css", ".js", ".json"}
    files = [p for p in PKG_DIR.rglob("*") if p.is_file() and p.suffix.lower() in exts]
    files.append(RUN_PY)

    for path in files:
        content = path.read_text(encoding="utf-8")
        for match in URL_PATTERN.findall(content):
            if path.name in ALLOWED_LOOPBACK_FILES and match.startswith("http://127.0.0.1"):
                continue
            raise AssertionError(f"Unexpected external URL {match!r} found in {path}")

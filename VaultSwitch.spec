# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for VaultSwitch standalone Windows executable."""

from PyInstaller.utils.hooks import collect_all

datas = [
    ("vaultswitch/data", "vaultswitch/data"),
    ("vaultswitch/web/templates", "vaultswitch/web/templates"),
    ("vaultswitch/web/static", "vaultswitch/web/static"),
]
binaries = []
hiddenimports = [
    "argon2",
    "argon2.low_level",
    "_cffi_backend",
    "cryptography.hazmat.primitives.ciphers.aead",
    "itsdangerous",
    "psutil",
    "webview",
    "webview.platforms.edgechromium",
    "clr",
    "clr_loader",
    "pythonnet",
]

for pkg in ("argon2", "cryptography", "webview", "clr_loader", "pythonnet"):
    d, b, h = collect_all(pkg)
    datas += d
    binaries += b
    hiddenimports += h

a = Analysis(
    ["run.py"],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "PySide6",
        "shiboken6",
        "PyQt5",
        "PyQt6",
        "tkinter",
        "customtkinter",
        "numpy",
        "PIL",
        "matplotlib",
        "scipy",
        "pytest",
    ],
    noarchive=False,
    optimize=1,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="VaultSwitch",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon="vaultswitch/web/static/icon.ico",
)

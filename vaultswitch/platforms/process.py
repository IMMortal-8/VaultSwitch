"""Safe process management via psutil and subprocess (never uses shell=True)."""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

import psutil


def is_running(exe_names: list[str]) -> bool:
    """Return True if any process matching exe_names is currently running."""
    targets = {name.lower() for name in exe_names if name}
    if not targets:
        return False
    for proc in psutil.process_iter(["name"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if name in targets:
                return True
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return False


def close_processes(
    exe_names: list[str],
    graceful_exe: Path | None = None,
    graceful_args: list[str] | None = None,
    timeout: float = 8.0,
) -> None:
    """Close launcher processes cleanly, falling back to terminate/kill via psutil."""
    targets = {name.lower() for name in exe_names if name}
    if not targets or not is_running(exe_names):
        return

    if graceful_exe and graceful_exe.exists() and graceful_args:
        try:
            creation = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
            subprocess.Popen(
                [str(graceful_exe), *graceful_args],
                cwd=str(graceful_exe.parent),
                creationflags=creation,
                close_fds=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except OSError:
            pass

        deadline = time.monotonic() + min(timeout, 5.0)
        while time.monotonic() < deadline:
            if not is_running(exe_names):
                return
            time.sleep(0.25)

    matching: list[psutil.Process] = []
    for proc in psutil.process_iter(["name"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if name in targets:
                matching.append(proc)
                proc.terminate()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    _, alive = psutil.wait_procs(matching, timeout=max(1.0, timeout / 2))
    for proc in alive:
        try:
            proc.kill()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    if alive:
        psutil.wait_procs(alive, timeout=2.0)


def launch_detached(
    exe_path: Path, args: list[str] | None = None, working_dir: Path | None = None
) -> None:
    """Launch an executable detached without shell invocation."""
    if not exe_path.exists() or not exe_path.is_file():
        raise FileNotFoundError(f"Executable not found: {exe_path}")
    creation = 0
    if sys.platform == "win32":
        creation = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    subprocess.Popen(
        [str(exe_path), *(args or [])],
        cwd=str(working_dir or exe_path.parent),
        creationflags=creation,
        close_fds=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

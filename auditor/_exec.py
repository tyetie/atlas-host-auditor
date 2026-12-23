"""Safe read-only command execution helper for live host checks."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass


@dataclass(frozen=True)
class CommandOutput:
    ok: bool
    stdout: str
    stderr: str
    returncode: int | None
    error: str = ""


def run_readonly_command(args: list[str], timeout: int = 10) -> CommandOutput:
    """Execute a read-only command without a shell and return captured output."""
    if not args:
        return CommandOutput(False, "", "", None, "No command provided")

    executable = shutil.which(args[0])
    if executable is None:
        return CommandOutput(False, "", "", None, f"Command not found: {args[0]}")

    try:
        completed = subprocess.run(
            [executable, *args[1:]],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            shell=False,
        )
    except subprocess.TimeoutExpired:
        return CommandOutput(False, "", "", None, f"Command timed out: {args[0]}")
    except OSError as exc:
        return CommandOutput(False, "", "", None, str(exc))

    return CommandOutput(
        ok=completed.returncode == 0,
        stdout=completed.stdout,
        stderr=completed.stderr,
        returncode=completed.returncode,
        error="" if completed.returncode == 0 else (completed.stderr.strip() or f"exit {completed.returncode}"),
    )

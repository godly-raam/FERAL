"""Matches the shell=True rule, but the command is not attacker-controlled.

The generated reproduction drives this function with a shell payload; because
the argument is ignored the payload never runs, so the verifier must discard it.
"""

import subprocess


def run_report(command: str) -> int:
    return subprocess.run("true", shell=True).returncode

"""Deliberately vulnerable sample for the harness code-vuln verifier."""

import os
import subprocess

API_TOKEN = "sk_live_9f8b7c6d5e4f3a2b1c0d"


def run_report(command: str) -> int:
    completed = subprocess.run(command, shell=True)
    return completed.returncode


def load_token() -> str:
    return os.environ.get("API_TOKEN", "")

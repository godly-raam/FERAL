"""Safe equivalent of vuln_app: no rule should match this file."""

import os
import subprocess


def run_report(command: str) -> int:
    completed = subprocess.run(command.split(), shell=False, check=False)
    return completed.returncode


def load_token() -> str:
    return os.environ.get("API_TOKEN", "")

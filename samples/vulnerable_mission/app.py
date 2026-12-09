"""Intentionally vulnerable sample mission target for S.H.I.E.L.D. AI."""

import subprocess

AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
LLM_API_KEY = "sk-proj-demo0000000000000000000000"
ALLOWED_CIDR = "0.0.0.0/0"


def run_diagnostic(user_cmd: str) -> str:
    return subprocess.check_output(user_cmd, shell=True, text=True)


def evaluate_rule(expr: str) -> object:
    return eval(expr)

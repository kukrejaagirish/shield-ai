"""Hardened sample mission target for S.H.I.E.L.D. AI."""

import ast
import os
import subprocess
from typing import List


def get_api_key() -> str:
    return os.environ.get("SHIELD_API_KEY", "")


def run_diagnostic(args: List[str]) -> str:
    return subprocess.check_output(args, shell=False, text=True)


def evaluate_literal(expr: str) -> object:
    return ast.literal_eval(expr)

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from shield_ai import __version__
from shield_ai.core.copilot import ShieldCopilot
from shield_ai.core.mcp_server import ShieldMCPServer


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shield",
        description="S.H.I.E.L.D. AI — Autonomous Cyber Defense Copilot & MCP Security Server",
    )
    parser.add_argument("--version", action="version", version=f"shield-ai {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    ask_p = subparsers.add_parser("ask", help="Run a natural-language cyber defense mission.")
    ask_p.add_argument("query", help="Natural-language instruction for S.H.I.E.L.D. AI.")
    ask_p.add_argument("--target", default=".", help="Target file or directory path.")
    ask_p.add_argument(
        "--format",
        choices=("terminal", "json", "markdown"),
        default="terminal",
        help="Output format.",
    )
    ask_p.add_argument(
        "--fail-on",
        choices=("none", "medium", "high", "critical"),
        default="high",
        help="Severity threshold that triggers a BLOCKED exit code (1).",
    )

    cop_p = subparsers.add_parser("copilot", help="Start interactive Jarvis-style defense copilot.")
    cop_p.add_argument("--target", default=".", help="Default target path for queries.")

    subparsers.add_parser("mcp", help="Start JSON-RPC 2.0 stdio MCP security server.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "ask":
        copilot = ShieldCopilot()
        briefing = copilot.ask(args.query, target_path=args.target, fail_on=args.fail_on)
        if args.format == "json":
            print(copilot.to_json(briefing))
        elif args.format == "markdown":
            print(copilot.to_markdown(briefing))
        else:
            print(copilot.to_terminal(briefing))
        return 1 if briefing.gate_status == "BLOCKED" else 0

    if args.command == "copilot":
        copilot = ShieldCopilot()
        print(f"S.H.I.E.L.D. AI v{__version__} Interactive Copilot (target={args.target}). Type 'exit' to quit.")
        while True:
            try:
                query = input("shield> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                break
            if not query:
                continue
            if query.lower() in ("exit", "quit", "q"):
                break
            briefing = copilot.ask(query, target_path=args.target, fail_on="none")
            print(copilot.to_terminal(briefing))
        return 0

    if args.command == "mcp":
        server = ShieldMCPServer()
        server.run_stdio()
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())

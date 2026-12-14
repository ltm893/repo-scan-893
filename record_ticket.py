#!/usr/bin/env python3
"""Record a GitHub ticket number on the configured remediation."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))

from remediation import read_ticket, recorded_message, save_github_ticket


def main() -> None:
    ticket = read_ticket(sys.argv, "Usage: python3 record_ticket.py [github-ticket]")
    try:
        print(recorded_message(save_github_ticket(ticket)))
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc


if __name__ == "__main__":
    main()

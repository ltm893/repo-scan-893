"""Record the GitHub ticket number used on remediated findings."""

import re
import sys
from pathlib import Path


def read_ticket(argv: list[str], usage: str) -> str:
    if len(argv) > 2:
        raise SystemExit(usage)
    if len(argv) == 2:
        return argv[1].strip()
    if sys.stdin.isatty():
        return input("GitHub ticket number: ").strip()
    raise SystemExit(usage)


def save_github_ticket(ticket: str, path: Path | None = None) -> str:
    cleaned = ticket.strip()
    if not cleaned.isdigit():
        raise ValueError("GitHub ticket must be a number")
    import config

    target = Path(config.__file__) if path is None else Path(path)
    text = target.read_text(encoding="utf-8")
    updated, count = re.subn(
        r'^(GITHUB_TICKET = )"[^"]*"$',
        rf'\1"{cleaned}"',
        text,
        count=1,
        flags=re.M,
    )
    if count != 1:
        raise ValueError("GITHUB_TICKET was not found")
    target.write_text(updated, encoding="utf-8")
    if target.resolve() == Path(config.__file__).resolve():
        config.GITHUB_TICKET = cleaned
    return cleaned


def recorded_message(ticket: str) -> str:
    from config import REMEDIATIONS

    lines = [f"Recorded GitHub ticket {ticket}."]
    for repository, commit, path, kind, _remediation, _ticket in REMEDIATIONS:
        lines.append(f"{repository} {commit} {path} {kind}")
    return "\n".join(lines)

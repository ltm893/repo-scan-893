"""Record the GitHub ticket number used on remediated findings."""

import sys


def read_ticket(argv: list[str], usage: str) -> str:
    if len(argv) > 2:
        raise SystemExit(usage)
    if len(argv) == 2:
        return argv[1].strip()
    if sys.stdin.isatty():
        return input("GitHub ticket number: ").strip()
    raise SystemExit(usage)


def save_github_ticket(ticket: str) -> str:
    """Store this ticket on every configured remediation. The number is not written into git."""
    from config import REMEDIATIONS
    from state import save_issue_ticket

    cleaned = ticket.strip()
    if not cleaned.isdigit():
        raise ValueError("GitHub ticket must be a number")
    for repository, commit, path, kind, _remediation, _ticket in REMEDIATIONS:
        save_issue_ticket(repository, commit, path, kind, cleaned)
    return cleaned


def issue_key(finding: dict) -> tuple:
    return (
        finding.get("repository", ""),
        str(finding.get("commit", "")).lower(),
        finding.get("path", ""),
        finding.get("kind", ""),
    )


def normalize_ticket(entered: str):
    """A ticket number, or '' when the answer is none. Anything else is invalid."""
    cleaned = entered.strip()
    if cleaned == "" or cleaned.lower() == "none":
        return ""
    if cleaned.isdigit():
        return cleaned
    return None


def apply_issue_tickets(findings: list[dict], tickets: dict) -> None:
    """Set githubTicket from the answer for that issue. none clears it."""
    for finding in findings:
        key = issue_key(finding)
        if key not in tickets:
            continue
        if tickets[key]:
            finding["githubTicket"] = tickets[key]
        else:
            finding.pop("githubTicket", None)


def recorded_message(ticket: str) -> str:
    from config import REMEDIATIONS

    lines = [f"Recorded GitHub ticket {ticket}."]
    for repository, commit, path, kind, _remediation, _ticket in REMEDIATIONS:
        lines.append(f"{repository} {commit} {path} {kind}")
    return "\n".join(lines)

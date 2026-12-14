#!/usr/bin/env python3
"""Describe the scanner, scan two local fixtures plus the public list, and print the email."""

import json
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))

from config import REPOSITORIES
from notify import build_message
from remediation import apply_issue_tickets, issue_key, normalize_ticket
from scan import ScanFailure, scan_git_dir, scan_repository
from state import StateUnavailable, clear_issue_ticket, resolve_bucket, save_issue_ticket

REPO_URL = "https://github.com/ltm893/repo-scan-893"
SKIPPED = "cloud-store-893"
STACK = "repo-scan-893"
REGION = "us-east-1"

SECTION_1 = f"""Repo: {REPO_URL}

Performs scheduled scans of public GitHub repositories for sensitive info and sends an email with its findings.
The repositories are for apps hosted in AWS and OCI."""


def readme_between(start: str, end: str) -> str:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    start_at = text.index(start)
    end_at = text.index(end, start_at)
    return text[start_at:end_at].strip()


def _ease_out(t: float) -> float:
    """Fast at the start, then a little drag as the line finishes."""
    return 1 - (1 - t) ** 3


def _terminal_width() -> int:
    columns = shutil.get_terminal_size(fallback=(72, 24)).columns
    return max(20, columns - 1)


def _drag_trail(solid: int, tip: int) -> str:
    shades = "░▒▓"
    span = tip - solid
    if span <= 0:
        return ""
    trail = []
    for index in range(span):
        rank = index / max(span - 1, 1)
        trail.append(shades[min(2, int((1 - rank) * 2.99))])
    return "".join(trail)


def draw_line(width: int) -> None:
    """Draw one rule from left to right. The tail lags behind the front."""
    frames = 36
    lead = 0.0
    follow = 0.0
    for frame in range(1, frames + 1):
        t = frame / frames
        lead = _ease_out(t) * width
        follow += (lead - follow) * (0.22 + 0.78 * t * t)
        if frame == frames:
            lead = follow = float(width)
        solid = int(follow)
        tip = min(width, max(solid, int(lead)))
        row = ("█" * solid + _drag_trail(solid, tip))[:width].ljust(width)
        sys.stdout.write("\r" + row)
        sys.stdout.flush()
        time.sleep(0.01 + 0.012 * t)
    sys.stdout.write("\n")
    sys.stdout.flush()


def reveal_line(text: str, columns: int) -> None:
    """Reveal one row from left to right, with the newest characters dragging."""
    if text == "":
        print()
        return
    if len(text) > columns:
        print(text)
        return
    frames = 14
    lead = 0.0
    follow = 0.0
    width = len(text)
    for frame in range(1, frames + 1):
        t = frame / frames
        lead = _ease_out(t) * width
        follow += (lead - follow) * (0.28 + 0.72 * t * t)
        if frame == frames:
            lead = follow = float(width)
        solid_at = int(follow)
        tip = min(width, max(solid_at, int(lead)))
        shown = text[:solid_at] + "\033[2m" + text[solid_at:tip] + "\033[0m"
        sys.stdout.write("\r" + shown + " " * (width - tip))
        sys.stdout.flush()
        time.sleep(0.008 + 0.01 * t)
    sys.stdout.write("\r" + text + "\n")
    sys.stdout.flush()


def show_section(text: str) -> None:
    print("\033[2J\033[H", end="", flush=True)
    if not sys.stdout.isatty():
        print(text, flush=True)
        return
    sys.stdout.write("\033[?25l")
    sys.stdout.flush()
    try:
        columns = _terminal_width()
        draw_line(columns)
        for line in text.splitlines():
            reveal_line(line, columns)
    finally:
        sys.stdout.write("\033[?25h")
        sys.stdout.flush()


def print_table(rows: list[dict], columns: list[str]) -> None:
    widths = {column: len(column) for column in columns}
    for row in rows:
        for column in columns:
            widths[column] = max(widths[column], len(str(row.get(column, ""))))
    print("  ".join(column.ljust(widths[column]) for column in columns))
    print("  ".join("-" * widths[column] for column in columns))
    for row in rows:
        print("  ".join(str(row.get(column, "")).ljust(widths[column]) for column in columns))


def git(cwd: Path, *args: str) -> None:
    template = cwd / ".git-template"
    template.mkdir(exist_ok=True)
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "repo-scan-demo",
            "GIT_AUTHOR_EMAIL": "repo-scan-demo@example.com",
            "GIT_COMMITTER_NAME": "repo-scan-demo",
            "GIT_COMMITTER_EMAIL": "repo-scan-demo@example.com",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TEMPLATE_DIR": str(template),
        }
    )
    result = subprocess.run(
        [
            "git",
            "-c",
            "user.name=repo-scan-demo",
            "-c",
            "user.email=repo-scan-demo@example.com",
            *args,
        ],
        cwd=cwd,
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr or result.stdout or "git failed")


def make_aws_history_repo(root: Path) -> str:
    """An access key id is added, then removed. HEAD looks clean."""
    root.mkdir()
    git(root, "init", "-b", "main")
    access_key = "AKIA" + ("FAKE" * 4)
    (root / "notes.txt").write_text(f"key={access_key}\n", encoding="utf-8")
    git(root, "add", "notes.txt")
    git(root, "commit", "-m", "add key")
    (root / "notes.txt").write_text("removed\n", encoding="utf-8")
    git(root, "add", "notes.txt")
    git(root, "commit", "-m", "remove key")
    return access_key


def make_oci_filename_repo(root: Path) -> None:
    """An empty OCI config file. The name is the problem, not the contents."""
    root.mkdir()
    git(root, "init", "-b", "main")
    config = root / ".oci"
    config.mkdir()
    (config / "config").write_text("", encoding="utf-8")
    git(root, "add", ".oci/config")
    git(root, "commit", "-m", "add empty oci config")


class Progress:
    """A spinner on one line while a slow step runs."""

    _FRAMES = "|/-\\"

    def __init__(self, label: str):
        self.label = label
        self._stop = threading.Event()
        self._thread = None

    def __enter__(self):
        self._thread = threading.Thread(target=self._spin, daemon=True)
        self._thread.start()
        return self

    def _spin(self) -> None:
        index = 0
        while not self._stop.is_set():
            frame = self._FRAMES[index % len(self._FRAMES)]
            print(f"\r{frame} {self.label}", end="", flush=True)
            index += 1
            self._stop.wait(0.1)

    def __exit__(self, exc_type, exc, tb):
        self._stop.set()
        if self._thread is not None:
            self._thread.join()
        print("\r" + (" " * (len(self.label) + 2)) + "\r", end="", flush=True)
        return False


def topic_arn() -> str:
    result = subprocess.run(
        [
            "aws",
            "cloudformation",
            "describe-stacks",
            "--stack-name",
            STACK,
            "--region",
            REGION,
            "--query",
            "Stacks[0].Outputs[?OutputKey=='TopicArn'].OutputValue",
            "--output",
            "text",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    arn = result.stdout.strip()
    if result.returncode != 0 or not arn or arn == "None":
        raise RuntimeError("could not read the SNS topic from the stack")
    return arn


def send_email(subject: str, body: str) -> None:
    arn = topic_arn()
    result = subprocess.run(
        [
            "aws",
            "sns",
            "publish",
            "--region",
            REGION,
            "--topic-arn",
            arn,
            "--subject",
            subject[:100],
            "--message",
            body,
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "the email was not sent").replace(arn, "the topic")
        raise RuntimeError(detail.strip())


def _issue_groups(findings: list[dict]) -> list[tuple]:
    groups = []
    index_by_key = {}
    for finding in findings:
        key = issue_key(finding)
        if key not in index_by_key:
            index_by_key[key] = len(groups)
            groups.append((key, []))
        groups[index_by_key[key]][1].append(finding)
    return groups


def prompt_for_issue_tickets(findings: list[dict]) -> dict:
    """Ask for a ticket per issue. No prompt when nothing was found. 'none' leaves it blank."""
    if not findings:
        print("No issues found.")
        return {}
    if not sys.stdin.isatty():
        raise SystemExit("Run the demo in a terminal to enter a ticket for each issue.")
    print("Enter a GitHub ticket number for each issue. Press Enter for none.")
    print("A configured remediation can also be recorded with: python3 record_ticket.py <number>")
    print()
    tickets = {}
    for number, (key, rows) in enumerate(_issue_groups(findings), start=1):
        repository, commit, path, kind = key
        branches = ", ".join(dict.fromkeys(row.get("branch", "") for row in rows))
        remediation = next((row.get("remediation", "") for row in rows if row.get("remediation")), "")
        print(f"Issue {number}")
        print(f"repository: {repository}")
        print(f"branches: {branches}")
        print(f"commit: {commit}")
        print(f"path: {path}")
        print(f"kind: {kind}")
        if remediation:
            print(f"remediation: {remediation}")
        while True:
            entered = normalize_ticket(input("GitHub ticket number [none]: "))
            if entered is not None:
                break
            print("Enter a ticket number, or press Enter for none.")
        tickets[key] = entered
        try:
            if entered:
                save_issue_ticket(repository, commit, path, kind, entered)
                print(f"Recorded GitHub ticket {entered}.")
            else:
                clear_issue_ticket(repository, commit, path, kind)
                print("No ticket for this issue.")
        except StateUnavailable as exc:
            if entered:
                raise SystemExit(str(exc)) from exc
            print("No ticket for this issue.")
        except RuntimeError as exc:
            raise SystemExit(str(exc)) from exc
        print()
    return tickets


def main() -> None:
    show_section(SECTION_1)
    time.sleep(5)
    show_section(readme_between("## Components", "## What is flagged"))
    time.sleep(5)
    show_section(readme_between("## What is flagged", "## Notification"))
    time.sleep(10)
    show_section("Scanning")
    try:
        resolve_bucket()
    except StateUnavailable:
        print("Ticket state bucket is not in the stack yet. Tickets already stored will not be shown.")
    hidden = []
    base = ROOT / ".tmp-tests" / "demo-fixtures"
    shutil.rmtree(base, ignore_errors=True)
    base.mkdir(parents=True)
    try:
        print("Local fixture: AWS access key added and then deleted.")
        aws_root = base / "demo-aws-history"
        hidden.append(make_aws_history_repo(aws_root))
        print("Local fixture: empty .oci/config committed.")
        oci_root = base / "demo-oci-config"
        make_oci_filename_repo(oci_root)
        findings = scan_git_dir(aws_root, "demo-aws-history")
        findings.extend(scan_git_dir(oci_root, "demo-oci-config"))

        names = [name for name in REPOSITORIES if name != SKIPPED]
        failures = []
        print()
        print(f"Scanning {len(names)} public repositories, excluding {SKIPPED}.")
        for index, name in enumerate(names, start=1):
            label = f"[{index}/{len(names)}] scanning {name}"
            found = []
            failure = None
            with Progress(label):
                try:
                    found = scan_repository(name)
                except ScanFailure as exc:
                    failure = exc.reason
            if failure:
                failures.append({"repository": name, "reason": failure})
                print(f"[{index}/{len(names)}] {name}: {failure}")
            else:
                findings.extend(found)
                print(f"[{index}/{len(names)}] {name}: {len(found)} match(es)")

        print()
        tickets = prompt_for_issue_tickets(findings)

        message = build_message(findings, failures)
        apply_issue_tickets(message["findings"], tickets)
        body = json.dumps(message, indent=2, sort_keys=True)
        for secret in hidden:
            if secret in body:
                raise RuntimeError("refusing to print a message that contains a fixture value")
        subject = (
            f"repo-scan-893: {len(findings)} match(es)"
            if findings
            else "repo-scan-893: scan problem"
        )
        with Progress("sending the email"):
            send_email(subject, body)
        print()
        print(subject)
        print_table(
            message["findings"],
            ["repository", "branch", "commit", "path", "kind", "remediation", "githubTicket"],
        )
        if failures:
            print()
            print_table(failures, ["repository", "reason"])
    finally:
        shutil.rmtree(base, ignore_errors=True)
        print()
        print("Removed the local fixture repositories.")


if __name__ == "__main__":
    main()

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
from remediation import read_ticket, recorded_message, save_github_ticket
from scan import ScanFailure, scan_git_dir, scan_repository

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


def show_section(text: str) -> None:
    print("\033[2J\033[H", end="", flush=True)
    print(text, flush=True)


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


def main() -> None:
    show_section(SECTION_1)
    time.sleep(5)
    show_section(readme_between("## Components", "## What is flagged"))
    time.sleep(5)
    show_section(readme_between("## What is flagged", "## Notification"))
    time.sleep(10)
    show_section("Scanning")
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
        print("Record the GitHub ticket for the commit that stays in history.")
        print("Outside this demo: python3 record_ticket.py <number>")
        print()
        ticket = read_ticket(sys.argv, "Usage: python3 demo.py [github-ticket]")
        try:
            print(recorded_message(save_github_ticket(ticket)))
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
        print()

        message = build_message(findings, failures)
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

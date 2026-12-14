"""Clone configured public repositories and scan every branch's history.

Commits that are not reachable from a branch are out of scope. This function
does not delete them, rewrite history, or list forks owned by other accounts.
"""

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

from config import KINDS, OWNER, REPOSITORIES, TOKEN_SECRET_ID
from matchers import classify_added_line, excluded_path, filename_kinds, is_committed_env
from notify import attach_remediation
from redact import redact

logger = logging.getLogger()

COMMIT_LINE = re.compile(r"^COMMIT ([0-9a-f]{40})$")


class ScanFailure(Exception):
    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


def select_repositories(event) -> list[str]:
    if not isinstance(event, dict):
        event = {}
    requested = event.get("repository")
    if requested in (None, ""):
        return list(REPOSITORIES)
    if not isinstance(requested, str) or requested not in REPOSITORIES:
        raise ValueError("repository is not in the configured list")
    return [requested]


def skip_reason(metadata: dict, owner: str) -> str | None:
    login = str(metadata.get("owner", {}).get("login", ""))
    if login.lower() == owner.lower():
        return None
    if metadata.get("fork"):
        return "fork owned by another account"
    return "not owned by the configured owner"


def repo_api_url(owner: str, name: str) -> str:
    if owner != OWNER or name not in REPOSITORIES:
        raise ValueError("repository is not in the configured list")
    return f"https://api.github.com/repos/{owner}/{name}"


def _fetch_metadata(owner: str, name: str, token: str | None):
    request = urllib.request.Request(
        repo_api_url(owner, name),
        headers={
            "User-Agent": "repo-scan-893",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            **({"Authorization": f"Bearer {token}"} if token else {}),
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            body = json.load(response)
            status = response.status
    except urllib.error.HTTPError as exc:
        return None, exc.code
    except urllib.error.URLError:
        return None, 0
    return (
        {
            "owner": {"login": str(body.get("owner", {}).get("login", ""))},
            "fork": bool(body.get("fork")),
            "private": bool(body.get("private")),
        },
        status,
    )


def _parse_token(raw: str) -> str:
    text = (raw or "").strip()
    if not text:
        return ""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return text
    if not isinstance(data, dict):
        return ""
    for key in ("token", "github_token", "GITHUB_TOKEN"):
        value = data.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def load_github_token() -> str | None:
    """Read a token only when a repository is private. Never log the value."""
    secret_id = os.environ.get("GITHUB_TOKEN_SECRET_ID", TOKEN_SECRET_ID).strip()
    if not secret_id:
        return None
    try:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError

        response = boto3.client("secretsmanager").get_secret_value(SecretId=secret_id)
    except ImportError:
        return None
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        logger.info("github token secret is not available (%s)", code or "ClientError")
        return None
    except BotoCoreError:
        logger.info("github token secret is not available")
        return None
    token = _parse_token(response.get("SecretString") or "")
    return token or None


def _git_base() -> list[str]:
    return ["git", "-c", "credential.helper=", "-c", "safe.directory=*"]


def _clone(owner: str, name: str, dest: Path, token: str | None) -> None:
    url = f"https://github.com/{owner}/{name}.git"
    command = _git_base()
    if token:
        command.extend(["-c", f"http.extraHeader=AUTHORIZATION: bearer {token}"])
    command.extend(
        ["clone", "--quiet", "--no-tags", "--no-single-branch", url, str(dest)]
    )
    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=180,
        check=False,
    )
    if result.returncode != 0:
        detail = redact(result.stderr)
        if token:
            detail = detail.replace(token, "[redacted]")
        logger.warning("clone failed for %s: %s", name, detail[:200])
        raise ScanFailure("clone failed")


def _branch_refs(dest: Path) -> list[tuple[str, str]]:
    def read_refs(prefix: str) -> list[str]:
        result = subprocess.run(
            _git_base() + ["for-each-ref", "--format=%(refname)", prefix],
            cwd=dest,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=60,
            check=False,
        )
        if result.returncode != 0:
            return []
        return [line.strip() for line in result.stdout.splitlines() if line.strip()]

    origin = [ref for ref in read_refs("refs/remotes/origin") if not ref.endswith("/HEAD")]
    if origin:
        base = "refs/remotes/origin/"
        return [(ref[len(base) :], ref) for ref in origin]
    heads = read_refs("refs/heads")
    base = "refs/heads/"
    return [(ref[len(base) :], ref) for ref in heads]


def _parse_new_path(diff_line: str) -> str | None:
    marker = " b/"
    index = diff_line.rfind(marker)
    if index == -1:
        return None
    path = diff_line[index + len(marker) :].strip().strip('"')
    if path in {"/dev/null", "dev/null"}:
        return None
    return path.replace("\n", "")


def _emit(findings, emitted, repository, branch, commit, path, kind) -> None:
    if kind not in KINDS or not commit or not path:
        return
    key = (branch, commit, path, kind)
    if key in emitted:
        return
    emitted.add(key)
    findings.append(
        attach_remediation(
            {
                "repository": repository,
                "branch": branch,
                "commit": commit,
                "path": path,
                "kind": kind,
            }
        )
    )


def scan_ref(dest: Path, repository: str, branch: str, ref: str) -> list[dict]:
    command = _git_base() + [
        "-c",
        "core.bigFileThreshold=2m",
        "log",
        "--reverse",
        "-m",
        "-p",
        "--unified=5",
        "--no-color",
        "--no-textconv",
        "--no-ext-diff",
        "--pretty=format:COMMIT %H",
        ref,
    ]
    with tempfile.TemporaryDirectory(prefix="repo-scan-err-") as error_dir:
        error_path = Path(error_dir) / "stderr"
        with error_path.open("w", encoding="utf-8") as error_file:
            process = subprocess.Popen(
                command,
                cwd=dest,
                stdout=subprocess.PIPE,
                stderr=error_file,
                text=True,
                errors="replace",
            )
            findings: list[dict] = []
            emitted: set[tuple] = set()
            commit = None
            path = None
            skip_path = False
            code = 1
            assert process.stdout is not None
            try:
                for raw in process.stdout:
                    line = raw.rstrip("\n")
                    header = COMMIT_LINE.fullmatch(line)
                    if header:
                        commit = header.group(1)
                        path = None
                        skip_path = False
                        continue
                    if line.startswith("diff --git "):
                        path = _parse_new_path(line)
                        skip_path = path is None or excluded_path(path)
                        if path is not None:
                            for kind in filename_kinds(path):
                                _emit(
                                    findings,
                                    emitted,
                                    repository,
                                    branch,
                                    commit,
                                    path,
                                    kind,
                                )
                        if path and not skip_path and is_committed_env(path):
                            _emit(
                                findings,
                                emitted,
                                repository,
                                branch,
                                commit,
                                path,
                                "committed_env_file",
                            )
                        continue
                    if (
                        skip_path
                        or path is None
                        or commit is None
                        or line.startswith("+++")
                        or line.startswith("Binary files ")
                        or not line.startswith("+")
                    ):
                        continue
                    for kind in classify_added_line(path, line[1:]):
                        _emit(findings, emitted, repository, branch, commit, path, kind)
                try:
                    code = process.wait(timeout=300)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=30)
                    raise ScanFailure("scan failed")
            finally:
                process.stdout.close()
        if code != 0:
            detail = redact(error_path.read_text(encoding="utf-8", errors="replace"))
            logger.warning("history scan failed for %s %s: %s", repository, branch, detail[:200])
            raise ScanFailure("scan failed")
    return findings


def scan_git_dir(dest: Path, repository: str) -> list[dict]:
    findings = []
    for branch, ref in _branch_refs(dest):
        findings.extend(scan_ref(dest, repository, branch, ref))
    return findings


def scan_repository(name: str) -> list[dict]:
    if name not in REPOSITORIES:
        raise ScanFailure("repository not found")
    metadata, status = _fetch_metadata(OWNER, name, token=None)
    token = None
    if status == 404:
        token = load_github_token()
        if not token:
            raise ScanFailure(
                "private repository and no GitHub token is available in Secrets Manager"
            )
        metadata, status = _fetch_metadata(OWNER, name, token=token)
    if status == 404:
        raise ScanFailure("repository not found")
    if status != 200 or metadata is None:
        raise ScanFailure("repository metadata request failed")
    reason = skip_reason(metadata, OWNER)
    if reason:
        raise ScanFailure(reason)
    if metadata.get("private"):
        token = token or load_github_token()
        if not token:
            raise ScanFailure(
                "private repository and no GitHub token is available in Secrets Manager"
            )
    else:
        token = None
    dest = Path("/tmp/repo-scan-893") / f"{name}-{os.getpid()}"
    if dest.exists():
        shutil.rmtree(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        _clone(OWNER, name, dest, token)
        return scan_git_dir(dest, name)
    except ScanFailure:
        raise
    except Exception as exc:
        logger.warning("scan failed for %s (%s)", name, type(exc).__name__)
        raise ScanFailure("scan failed")
    finally:
        shutil.rmtree(dest, ignore_errors=True)


def scan_repositories(names: list[str]) -> tuple[list[dict], list[dict]]:
    findings: list[dict] = []
    failures: list[dict] = []
    for name in names:
        try:
            findings.extend(scan_repository(name))
        except ScanFailure as exc:
            failures.append({"repository": name, "reason": exc.reason})
    return findings, failures

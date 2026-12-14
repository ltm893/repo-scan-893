"""Ticket numbers stored as one private S3 object.

The object is state.json. Each ticket is keyed by repository, commit, path,
and kind. The bucket name comes from STATE_BUCKET or the stack output.
"""

import json
import logging
import os
import subprocess
import tempfile
from pathlib import Path

logger = logging.getLogger()

OBJECT_KEY = "state.json"
STACK = "repo-scan-893"
REGION = "us-east-1"

_cache = None


class StateUnavailable(RuntimeError):
    """The stack has no state bucket yet."""


def apply_ticket(state: dict, repository: str, commit: str, path: str, kind: str, ticket: str) -> dict:
    """Return state with this issue updated. A blank ticket removes it."""
    commit = commit.lower()
    kept = []
    for item in state.get("tickets", []):
        if not isinstance(item, dict):
            continue
        same = (
            item.get("repository") == repository
            and str(item.get("commit", "")).lower() == commit
            and item.get("path") == path
            and item.get("kind") == kind
        )
        if not same:
            kept.append(item)
    if ticket:
        kept.append(
            {
                "repository": repository,
                "commit": commit,
                "path": path,
                "kind": kind,
                "githubTicket": ticket,
            }
        )
    return {"tickets": kept}


def tickets_in(state: dict) -> dict:
    found = {}
    for item in state.get("tickets", []):
        if not isinstance(item, dict):
            continue
        ticket = str(item.get("githubTicket", "")).strip()
        if not ticket:
            continue
        key = (
            item.get("repository", ""),
            str(item.get("commit", "")).lower(),
            item.get("path", ""),
            item.get("kind", ""),
        )
        found[key] = ticket
    return found


def resolve_bucket() -> str:
    name = os.environ.get("STATE_BUCKET", "").strip()
    if name:
        return name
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
            "Stacks[0].Outputs[?OutputKey=='StateBucket'].OutputValue",
            "--output",
            "text",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    name = result.stdout.strip()
    if result.returncode != 0 or not name or name == "None":
        raise StateUnavailable(
            "Ticket state bucket is not in the stack yet. Deploy the template, then record the ticket."
        )
    os.environ["STATE_BUCKET"] = name
    return name


def ticket_for(repository: str, commit: str, path: str, kind: str) -> str:
    if not os.environ.get("STATE_BUCKET", "").strip():
        return ""
    try:
        return tickets_in(load_state()).get((repository, commit.lower(), path, kind), "")
    except Exception:
        logger.warning("ticket state was not read")
        return ""


def load_state() -> dict:
    global _cache
    if not os.environ.get("STATE_BUCKET", "").strip():
        return {"tickets": []}
    if _cache is not None:
        return _cache
    raw = _read_raw()
    if not raw:
        state = {"tickets": []}
    else:
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict) and isinstance(parsed.get("tickets"), list):
            state = {"tickets": parsed["tickets"]}
        else:
            state = {"tickets": []}
    _cache = state
    return state


def save_issue_ticket(repository: str, commit: str, path: str, kind: str, ticket: str) -> None:
    cleaned = ticket.strip()
    if not cleaned.isdigit():
        raise ValueError("GitHub ticket must be a number")
    resolve_bucket()
    _store(apply_ticket(_fresh_state(), repository, commit, path, kind, cleaned))


def clear_issue_ticket(repository: str, commit: str, path: str, kind: str) -> None:
    try:
        resolve_bucket()
    except StateUnavailable:
        return
    _store(apply_ticket(_fresh_state(), repository, commit, path, kind, ""))


def _fresh_state() -> dict:
    global _cache
    _cache = None
    try:
        return load_state()
    except Exception as exc:
        raise RuntimeError("could not read ticket state") from exc


def _store(state: dict) -> None:
    global _cache
    body = json.dumps(state, indent=2, sort_keys=True).encode("utf-8")
    try:
        _write_raw(body)
    except Exception as exc:
        raise RuntimeError("could not write ticket state") from exc
    _cache = state


def _read_raw() -> bytes | None:
    bucket = resolve_bucket()
    try:
        import boto3
    except ImportError:
        return _cli_read(bucket)
    try:
        response = boto3.client("s3", region_name=REGION).get_object(Bucket=bucket, Key=OBJECT_KEY)
    except Exception as exc:
        code = ""
        response = getattr(exc, "response", None)
        if isinstance(response, dict):
            code = response.get("Error", {}).get("Code", "")
        if code in {"NoSuchKey", "404", "NotFound"}:
            return None
        raise
    return response["Body"].read()


def _write_raw(body: bytes) -> None:
    bucket = resolve_bucket()
    try:
        import boto3
    except ImportError:
        _cli_write(bucket, body)
        return
    boto3.client("s3", region_name=REGION).put_object(
        Bucket=bucket,
        Key=OBJECT_KEY,
        Body=body,
        ContentType="application/json",
        ServerSideEncryption="AES256",
    )


def _cli_read(bucket: str) -> bytes | None:
    with tempfile.TemporaryDirectory() as tmp:
        destination = Path(tmp) / "state.json"
        result = subprocess.run(
            [
                "aws",
                "s3api",
                "get-object",
                "--bucket",
                bucket,
                "--key",
                OBJECT_KEY,
                "--region",
                REGION,
                str(destination),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        detail = result.stderr or ""
        if result.returncode != 0:
            if "NoSuchKey" in detail or "Not Found" in detail:
                return None
            raise RuntimeError("could not read ticket state")
        return destination.read_bytes()


def _cli_write(bucket: str, body: bytes) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp) / "state.json"
        source.write_bytes(body)
        result = subprocess.run(
            [
                "aws",
                "s3api",
                "put-object",
                "--bucket",
                bucket,
                "--key",
                OBJECT_KEY,
                "--region",
                REGION,
                "--server-side-encryption",
                "AES256",
                "--content-type",
                "application/json",
                "--body",
                str(source),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            raise RuntimeError("could not write ticket state")

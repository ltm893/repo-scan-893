"""Publish match locations. The message has no secret values."""

import json
import logging
import os

logger = logging.getLogger()

NOTE = (
    "Secret values are omitted. This scan reports matches on commits reachable "
    "from branches. It does not delete history. A commit reachable only by an "
    "old SHA is not something this function can remove."
)

MAX_FINDINGS = 100


def _stored_ticket(repository: str, commit: str, path: str, kind: str) -> str:
    if not os.environ.get("STATE_BUCKET", "").strip():
        return ""
    from state import ticket_for

    return ticket_for(repository, commit, path, kind)


def attach_remediation(finding: dict) -> dict:
    """Add remediation and githubTicket when this finding is listed in config or state."""
    from config import GITHUB_TICKET, REMEDIATIONS

    repository = finding.get("repository", "")
    commit = str(finding.get("commit", "")).lower()
    path = finding.get("path", "")
    kind = finding.get("kind", "")
    for recorded_repository, recorded_commit, recorded_path, recorded_kind, remediation, ticket in REMEDIATIONS:
        if (
            repository == recorded_repository
            and commit == recorded_commit.lower()
            and path == recorded_path
            and kind == recorded_kind
        ):
            finding["remediation"] = remediation
            chosen = str(ticket).strip() or str(GITHUB_TICKET).strip()
            if chosen:
                finding["githubTicket"] = chosen
            break
    if not finding.get("githubTicket"):
        stored = _stored_ticket(repository, commit, path, kind)
        if stored:
            finding["githubTicket"] = stored
    return finding


def build_message(findings: list[dict], failures: list[dict]) -> dict:
    shown = [attach_remediation(dict(item)) for item in findings[:MAX_FINDINGS]]
    return {
        "scanner": "repo-scan-893",
        "findingCount": len(findings),
        "truncated": len(findings) > len(shown),
        "findings": shown,
        "failures": failures,
        "note": NOTE,
    }


def publish(findings: list[dict], failures: list[dict]) -> bool:
    if not findings and not failures:
        return False
    topic = os.environ.get("SNS_TOPIC_ARN", "").strip()
    if not topic:
        logger.warning("SNS_TOPIC_ARN is not set; findings were not published")
        return False
    message = build_message(findings, failures)
    subject = (
        f"repo-scan-893: {len(findings)} match(es)"
        if findings
        else "repo-scan-893: scan problem"
    )
    import boto3

    response = boto3.client("sns").publish(
        TopicArn=topic,
        Subject=subject[:100],
        Message=json.dumps(message, sort_keys=True),
    )
    kinds = sorted({item["kind"] for item in findings})
    logger.info(
        "published findingCount=%s kinds=%s failureCount=%s messageId=%s",
        len(findings),
        ",".join(kinds),
        len(failures),
        response.get("MessageId", ""),
    )
    return True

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


def build_message(findings: list[dict], failures: list[dict]) -> dict:
    shown = findings[:MAX_FINDINGS]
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

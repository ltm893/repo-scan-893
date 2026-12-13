"""EventBridge entry point. A manual event may name one configured repository."""

import logging

from notify import publish
from scan import scan_repositories, select_repositories

logger = logging.getLogger()
logger.setLevel(logging.INFO)


def lambda_handler(event, context):
    try:
        repositories = select_repositories(event)
    except ValueError as exc:
        logger.info("rejected event: %s", exc)
        return {"ok": False, "error": str(exc)}
    requested = event.get("repository") if isinstance(event, dict) else None
    logger.info("scan start repository=%s", requested or "all")
    findings, failures = scan_repositories(repositories)
    published = publish(findings, failures)
    logger.info(
        "scan done repositories=%s findingCount=%s failureCount=%s published=%s",
        len(repositories),
        len(findings),
        len(failures),
        published,
    )
    return {
        "ok": not failures,
        "repositories": repositories,
        "findingCount": len(findings),
        "kinds": sorted({item["kind"] for item in findings}),
        "failureCount": len(failures),
        "published": published,
        "findings": findings,
    }

"""Prometheus metrics for the API. Labels: none on these; no IP, user or chat ids (0008.22)."""

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, generate_latest

ALERT_LAST_SUCCESS = Gauge(
    "security_shield_alert_last_success_timestamp",
    "Unix time of the last Telegram alert that was sent",
)
ALERT_FAILURES = Counter(
    "security_shield_alert_failures_total", "Telegram alerts that could not be sent"
)


def render() -> tuple[bytes, str]:
    return generate_latest(), CONTENT_TYPE_LATEST

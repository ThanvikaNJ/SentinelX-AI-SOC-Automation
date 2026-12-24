"""Correlate synthetic endpoint, identity and network events for SOC review."""
from __future__ import annotations
import json
import sys
from collections import defaultdict
from pathlib import Path

SUPPORTED = {
    "process_burst", "edr_disabled", "external_ai_api_egress",
    "auth_failure_burst", "privilege_change",
}


def hunt(events: list[dict]) -> list[dict]:
    by_host: dict[str, list[dict]] = defaultdict(list)
    for event in events:
        for field in ("event_id", "timestamp", "host", "event_type"):
            if not event.get(field):
                raise ValueError(f"event missing required field: {field}")
        if event["event_type"] not in SUPPORTED:
            continue
        by_host[str(event["host"])].append(event)

    alerts = []
    for host, host_events in sorted(by_host.items()):
        kinds = {event["event_type"] for event in host_events}
        reasons = []
        if "edr_disabled" in kinds:
            reasons.append("endpoint_protection_disabled")
        if sum(e["event_type"] == "process_burst" for e in host_events) >= 2:
            reasons.append("repeated_process_automation_burst")
        if "external_ai_api_egress" in kinds and (
            "process_burst" in kinds or "privilege_change" in kinds
        ):
            reasons.append("external_api_egress_correlated_with_host_activity")
        if "auth_failure_burst" in kinds and "privilege_change" in kinds:
            reasons.append("authentication_burst_with_privilege_change")
        if len(kinds.intersection({"edr_disabled", "process_burst",
                                   "external_ai_api_egress", "auth_failure_burst",
                                   "privilege_change"})) >= 2:
            reasons.append("multiple_independent_signal_types")

        if reasons:
            severity = "high" if len(reasons) >= 2 or "edr_disabled" in kinds else "medium"
            alerts.append({
                "host": host,
                "severity": severity,
                "reasons": sorted(set(reasons)),
                "evidence_event_ids": [e["event_id"] for e in host_events],
                "analyst_action": "Validate context and correlate authorised endpoint, identity and network logs."
            })
    return alerts


def main() -> int:
    base = Path(__file__).resolve().parent
    input_path = Path(sys.argv[1]) if len(sys.argv) > 1 else base / "sample_events.json"
    output_path = Path(sys.argv[2]) if len(sys.argv) > 2 else None
    alerts = hunt(json.loads(input_path.read_text(encoding="utf-8")))
    rendered = json.dumps(alerts, indent=2) + "\n"
    if output_path:
        output_path.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

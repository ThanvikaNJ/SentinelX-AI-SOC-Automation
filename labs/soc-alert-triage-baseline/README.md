# SOC Alert Triage Baseline

A beginner-friendly, explainable SOC alert triage lab. It converts structured endpoint and authentication events into priority suggestions and investigation steps.

## Features
- Scores repeated failed logins, privileged account changes, endpoint protection changes, and suspicious outbound connections.
- Explains which signals contributed to the score.
- Produces a suggested severity and analyst checklist.
- Includes synthetic JSONL events and unit tests.

## Run
```bash
python -m unittest discover -s tests -v
python src/triage.py samples/events.jsonl
```

## Analyst workflow
1. Validate the source and timestamp.
2. Correlate with identity, endpoint, DNS, and firewall telemetry.
3. Confirm whether the activity is expected.
4. Preserve relevant evidence.
5. Escalate confirmed suspicious activity according to the incident process.

## Safety and limitations
All sample data is synthetic. Scores are triage hints, not proof of compromise. Do not automatically isolate hosts or disable accounts based only on this output.

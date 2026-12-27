# SOC Alert Triage Lab

A beginner-friendly, offline SOC L1 practice project. It parses synthetic JSON alerts, assigns transparent severity and investigation priority, and produces analyst-ready triage notes.

## Features
- Rule-based baseline for suspicious login bursts, endpoint protection tampering, and unusual outbound traffic.
- Explainable reasons and recommended first-response checks.
- JSON input and CSV output.
- Synthetic sample data; no real credentials or telemetry.
- Python standard library only.

## Run
```bash
python src/triage.py --input data/sample_alerts.json --output triage_report.csv
python -m unittest discover -s tests -v
```

## Safety and limitations
This is a learning aid, not an autonomous response tool. It does not block accounts, kill processes, or contact external systems. Rules are illustrative and require tuning against an organisation's environment. Validate every alert with endpoint, identity, and network evidence before escalation.
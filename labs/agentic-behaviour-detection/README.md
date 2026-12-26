# Agentic Behaviour Detection — SOC Lab

A defensive, offline detection-engineering exercise based on CISA's December 2026 guidance on malicious use of agentic offensive frameworks. It focuses on behavioural signals rather than identifying a particular tool.

## Detection scenarios
1. High-volume process or authentication activity in a short window.
2. Security control/service unexpectedly stopped.
3. Unusual outbound connections following suspicious process activity.
4. Multiple correlated signals on the same host.

## Files
- `detect.py` — standard-library CSV analyser.
- `sample_events.csv` — synthetic endpoint/network telemetry.
- `test_detect.py` — unit tests.

## Run
```bash
python labs/agentic-behaviour-detection/detect.py \
  labs/agentic-behaviour-detection/sample_events.csv
python -m unittest discover -s labs/agentic-behaviour-detection -p 'test_*.py' -v
```

Input columns: `timestamp,host,event_type,details`. Timestamps use ISO 8601. Event types include `process_burst`, `security_tool_stopped`, and `unusual_outbound`.

## Analyst workflow
Validate the host and time range, preserve original logs, correlate with EDR/SIEM telemetry, identify the initiating account/process, assess business impact, and follow the organisation's approved escalation and containment process. Do not isolate or modify production systems based solely on this demo alert.

## References
- CISA, *Defending Against Malicious Use of Agentic Offensive Frameworks* (30 Nov 2026; updated 15 Dec 2026): https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks
- OWASP AI/LLM Application Security Testing: https://owasp.github.io/DevSecOpsGuideline/2-Process/2-4-Test/2-4-6-AI-LLM-Application-Security-Testing/

All sample events are fictional. This is a learning detector, not a production EDR replacement.

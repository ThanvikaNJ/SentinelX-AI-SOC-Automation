# Agentic Activity Monitoring — SOC Lab

A defensive detection-engineering exercise based on public guidance about AI-enabled automated intrusions. It demonstrates how to correlate high-volume activity, security-control changes and unusual outbound connections.

## Included
- Sigma-style detection rule for suspicious automation bursts and defense impairment
- Synthetic event data for repeatable practice
- Analyst triage checklist

## Investigation workflow
1. Validate the time window and affected host/user.
2. Correlate authentication, process, endpoint and network telemetry.
3. Check whether the activity matches an approved automation job.
4. Preserve relevant logs and hashes; avoid altering evidence.
5. Contain only under the organisation's incident-response procedure.
6. Record false-positive rationale and escalation decision.

## Safe use
The events are synthetic. This lab is for defensive monitoring in an authorised environment and does not include exploit code or offensive automation.

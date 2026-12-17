# Alert Disposition Record

Use one record for each alert that reaches analyst review. Keep evidence factual and distinguish observed events from assumptions.

## Alert identity
- Case / alert ID:
- Detection rule:
- First observed (UTC):
- Last observed (UTC):
- Analyst:
- Severity proposed:

## Evidence reviewed
| Evidence source | Event IDs / time range | Relevant observation |
|---|---|---|
| Authentication logs | | |
| Endpoint / EDR | | |
| Network / DNS | | |
| Identity provider | | |

## Assessment
- **Disposition:** True positive / False positive / Benign expected activity / Inconclusive
- **Observed facts:**
- **Alternative explanations checked:** VPN or proxy, NAT, shared device, service account, scheduled job, clock skew, duplicate ingestion.
- **Why the disposition was selected:**
- **Confidence:** Low / Medium / High (explain; do not treat as a calibrated probability)

## Escalation and response
- Escalated to / team:
- Recommended next step:
- Approval required from:
- Approval recorded by / time:
- Action actually taken (if any):
- Validation after action:

Do not perform account disablement, IP blocking, or other containment based solely on an automated score. Follow the organisation's approved incident-response process and record human approval.

## Data handling
- Sensitive fields redacted before sharing: Yes / No / N/A
- Data source authorised for this investigation: Yes / No
- Evidence stored in approved location:
- Retention / case reference:

## Closure
- Final disposition:
- Follow-up detection tuning:
- Reviewer and review date:

# Fintech Attacker Behaviour Detections

Sigma detection rules, test datasets, and validation scripts modeling high-impact threat behaviours in an African fintech environment (mobile/web portals, payment/application servers, and OAuth integrations).

## Detections Overview

1. **Credential Stuffing (`rules/credential_stuffing.yml`)** — Detects high-volume failed logins (`401`/`403`) across multiple distinct accounts from a single client IP within 5 minutes against auth/token/agent endpoints, excluding internal payment/USSD switch addresses.
2. **Web Shell Execution (`rules/web_shell_execution.yml`)** — Detects web server processes spawning shells or scripting runtimes outside expected build/healthcheck tasks.
3. **Suspicious OAuth Grant (`rules/suspicious_oauth_grant.yml`)** — Detects consent grants requesting high-privilege financial or broad account scopes for clients outside approved application/partner identifiers.

## Validation & Testing

Run the local schema and test-case check:

```bash
python3 scripts/validate_rules.py
```

- `tests/test_credential_stuffing.json` — Verifies true-positive firing and benign carrier-NAT noise suppression.
- `tests/test_web_shell.json` — Verifies true-positive shell execution and benign batch/worker activity.
- `tests/test_oauth_grant.json` — Verifies unverified high-scope grants versus approved clients.

## Production Tuning Notes

- **Carrier CGNAT & Peak Traffic:** Mobile subscribers often share carrier NAT IPs; pair thresholds with user-agent/ASN context and exclude known payment/USSD switches during high-traffic windows.
- **Container & Worker Runtimes:** Scope parent process paths tightly and separate scheduled jobs/health probes from web worker processes.
- **OAuth Client & Environment Hygiene:** Keep verified client IDs synced with service inventories and isolate sandbox/staging consent logs from production.

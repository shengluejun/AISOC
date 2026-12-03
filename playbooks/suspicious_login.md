# Suspicious Login Response Playbook

## Detection
A successful authentication occurs after repeated failed authentication attempts.

## Investigation
- Identify the account that successfully authenticated.
- Review authentication events immediately before the success.
- Determine the source IP.
- Review active sessions and available post-login telemetry.
- Check threat intelligence for the source IP.

## Containment
If unauthorized access is suspected:
- Consider terminating the active session.
- Rotate affected credentials.
- Consider blocking the source IP.

## Escalation
Escalate when:
- A privileged account is involved.
- Evidence suggests unauthorized access.
- Suspicious commands or post-login behaviour are observed.
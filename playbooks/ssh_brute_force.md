# SSH Brute Force Response Playbook

## Detection
Repeated failed SSH authentication attempts from the same source IP within a short time period.

## Investigation
- Review failed authentication events.
- Identify targeted usernames.
- Check whether any successful login followed the failures.
- Build a timeline of authentication activity.
- Check threat intelligence for the source IP.

## Containment
If compromise is suspected:
- Consider blocking the source IP.
- Review active SSH sessions.
- Disable or rotate affected credentials when appropriate.

## Escalation
Escalate when:
- A successful login follows repeated failures.
- Privileged accounts such as root are targeted successfully.
- Post-login suspicious activity is observed.
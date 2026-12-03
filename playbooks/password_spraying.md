# Password Spraying Response Playbook

## Detection
A source attempts authentication against multiple different user accounts within a short time period.

## Investigation
- Identify all targeted usernames.
- Determine whether any authentication attempts succeeded.
- Check whether the same source targeted other systems.
- Review the activity timeline.
- Check threat intelligence for the source IP.

## Containment
If malicious activity is confirmed or strongly suspected:
- Consider blocking the source IP.
- Review affected accounts.
- Reset exposed credentials when appropriate.

## Escalation
Escalate when:
- Authentication succeeds for any targeted account.
- Privileged accounts are affected.
- The activity affects multiple systems.
from dataclasses import dataclass
from typing import List


# ============================================================
# AISOC 2.0 - MITRE ATT&CK Mapper
#
# Purpose:
# Map investigation evidence / detected behaviour
# to MITRE ATT&CK techniques.
#
# IMPORTANT:
# This module does NOT execute response actions.
# It only enriches investigation results.
# ============================================================


@dataclass
class MitreTechnique:
    technique_id: str
    name: str
    tactic: str
    reason: str


# ------------------------------------------------------------
# Technique definitions used by AISOC
# ------------------------------------------------------------

SSH_BRUTE_FORCE = MitreTechnique(
    technique_id="T1110",
    name="Brute Force",
    tactic="Credential Access",
    reason="Repeated authentication attempts may indicate brute-force activity."
)


VALID_ACCOUNTS = MitreTechnique(
    technique_id="T1078",
    name="Valid Accounts",
    tactic="Initial Access / Persistence / Privilege Escalation / Defense Evasion",
    reason="Successful authentication may indicate use of a valid account."
)


REMOTE_SERVICES = MitreTechnique(
    technique_id="T1021",
    name="Remote Services",
    tactic="Lateral Movement",
    reason="SSH is a remote service that may be used to access another system."
)


# ------------------------------------------------------------
# Mapping logic
# ------------------------------------------------------------

def map_ssh_activity(failed_login: int, successful_logins: int) -> List[MitreTechnique]:

    techniques = []

        # Repeated failed SSH logins
    if failed_login >= 5:
        techniques.append(SSH_BRUTE_FORCE)

        # Successful login detected
    if successful_logins > 0:
        techniques.append(VALID_ACCOUNTS)
        techniques.append(REMOTE_SERVICES)

    return techniques

# ------------------------------------------------------------
# Formatting helper
# ------------------------------------------------------------

def format_mitre_results(techniques: List[MitreTechnique]) -> str:

    if not techniques:
        return "No MITRE ATT&CK techniques identified."

    lines = []

    for technique in techniques:

        lines.append(
            f"{technique.technique_id} - {technique.name}\n"
            f"Tactic: {technique.tactic}\n"
            f"Reason: {technique.reason}"
        )

    return "\n\n".join(lines)


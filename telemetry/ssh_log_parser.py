import re

from telemetry.security_event import SecurityEvent

FAILED_PATTERN = re.compile(
    r"Failed password for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\S+)"
)

SUCCESS_PATTERN = re.compile(
    r"Accepted (?:password|publickey) for "
    r"(?P<user>\S+) from (?P<ip>\S+)"
)

def parse_ssh_line(line):

    failed = FAILED_PATTERN.search(line)

    if failed:
        return{
            "event_type": "authentication_failure",
            "user": failed.group("user"),
            "src_ip": failed.group("ip")
        }

    success = SUCCESS_PATTERN.search(line)

    if success:
        return{
            "event_type": "authentication_success",
            "user": success.group("user"),
            "src_ip": success.group("ip")
        }

    return None
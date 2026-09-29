from dataclasses import dataclass, field
from typing import Any, Dict, Optional

@dataclass
class SecurityEvent:

    timestamp: str

    source: str

    event_type: str

    host: Optional[str] = None

    src_ip: Optional[str] = None

    dst_ip: Optional[str] = None

    user: Optional[str] = None

    severity: Optional[str] = None

    message: Optional[str] = None

    raw_event: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self):

        return {
            "timestamp": self.timestamp,
            "source": self.source,
            "event_type": self.event_type,
            "host": self.host,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "user": self.user,
            "severity": self.severity,
            "message": self.message,
            "raw_event": self.raw_event
        }
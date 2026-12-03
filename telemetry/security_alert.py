from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

@dataclass
class SecurityAlert:

    alert_id: str
    title: str
    severity: str
    source: str
    timestamp: str

    description: Optional[str] = None
    status: str = "NEW"

    related_ips: List[str] = field(default_factory=list)
    related_users: List[str] = field(default_factory=list)
    related_hosts: List[str] = field(default_factory=list)

    event_ids: List[str] = field(default_factory=list)
    raw_alert: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self):
        return {
            "alert_id": self.alert_id,
            "title": self.title,
            "severity": self.severity,
            "source": self.source,
            "timestamp": self.timestamp,
            "description": self.description,
            "status": self.status,
            "related_ips": self.related_ips,
            "related_users": self.related_users,
            "related_hosts": self.related_hosts,
            "event_ids": self.event_ids,
            "raw_alert": self.raw_alert
        }
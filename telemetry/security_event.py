from dataclasses import dataclass, field
from typing import Any, Dict, Optional
from uuid import uuid4
import hashlib
import json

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

    event_uid: str = field(default_factory=lambda: str(uuid4()))

    # Windows / Endpoint
    event_id: Optional[int] = None
    process_id: Optional[int] = None
    parent_process_id: Optional[int] = None
    process_name: Optional[str] = None
    command_line: Optional[str] = None

    # Network
    dst_port: Optional[int] = None
    src_port: Optional[int] = None
    protocol: Optional[str] = None

    # Event correlation
    event_id_source: Optional[str] = None
    
    def fingerprint(self):

        if self.event_id_source:
            identity = {
                "source": self.source,
                "host": self.host,
                "event_id_source": self.event_id_source
            }

        else:
            identity = self.to_dict()
            identity.pop("event_uid", None)

        content = json.dumps(identity, sort_keys=True, default=str)

        return hashlib.sha256(content.encode("utf-8")).hexdigest()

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
            "raw_event": self.raw_event,
            "event_id": self.event_id,
            "process_id": self.process_id,
            "parent_process_id": self.parent_process_id,
            "process_name": self.process_name,
            "command_line": self.command_line,
            "dst_port": self.dst_port,
            "src_port": self.src_port,
            "protocol": self.protocol,
            "event_id_source": self.event_id_source,
            "event_uid": self.event_uid
        }
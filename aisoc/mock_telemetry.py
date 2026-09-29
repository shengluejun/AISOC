from security_event import SecurityEvent


MOCK_EVENTS = [

    SecurityEvent(

        timestamp=
            "2026-09-23T10:30:00Z",

        source="mock",

        event_type=
            "authentication_failure",

        host="linux-server-01",

        src_ip="198.51.100.25",

        dst_ip="10.0.0.20",

        user="root",

        severity=5,

        message=
            "Failed SSH login for root"
    ),

    SecurityEvent(

        timestamp=
            "2026-09-23T10:30:20Z",

        source="mock",

        event_type=
            "authentication_failure",

        host="linux-server-01",

        src_ip="198.51.100.25",

        dst_ip="10.0.0.20",

        user="root",

        severity=5,

        message=
            "Failed SSH login for root"
    ),

    SecurityEvent(

        timestamp=
            "2026-09-23T10:30:40Z",

        source="mock",

        event_type=
            "authentication_failure",

        host="linux-server-01",

        src_ip="198.51.100.25",

        dst_ip="10.0.0.20",

        user="root",

        severity=5,

        message=
            "Failed SSH login for root"
    ),

    SecurityEvent(

        timestamp=
            "2026-09-23T10:31:00Z",

        source="mock",

        event_type=
            "authentication_failure",

        host="linux-server-01",

        src_ip="198.51.100.25",

        dst_ip="10.0.0.20",

        user="root",

        severity=5,

        message=
            "Failed SSH login for root"
    ),

    SecurityEvent(

        timestamp=
            "2026-09-23T10:31:20Z",

        source="mock",

        event_type=
            "authentication_failure",

        host="linux-server-01",

        src_ip="198.51.100.25",

        dst_ip="10.0.0.20",

        user="root",

        severity=5,

        message=
            "Failed SSH login for root"
    ),

    SecurityEvent(

        timestamp=
            "2026-09-23T10:31:40Z",

        source="mock",

        event_type=
            "authentication_success",

        host="linux-server-01",

        src_ip="198.51.100.25",

        dst_ip="10.0.0.20",

        user="root",

        severity=8,

        message=
            "Successful SSH login for root"
    ),

    SecurityEvent(

        timestamp=
            "2026-09-23T10:40:00Z",

        source="mock",

        event_type=
            "authentication_success",

        host="windows-client-01",

        src_ip="10.0.0.15",

        dst_ip="10.0.0.30",

        user="paul",

        severity=1,

        message=
            "Normal user authentication"
    )
]


def get_mock_events():

    return list(
        MOCK_EVENTS
    )
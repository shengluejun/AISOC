
CLASSIFIER_VERSION = "1.0"


DOMAIN_RULES = {

    "IDENTITY": {
        "event_types": {
            "authentication_failure",
            "authentication_success",
            "account_lockout",
            "password_change",
            "account_creation",
            "privilege_escalation"
        },

        "keywords": (
            "brute force",
            "password spraying",
            "failed login",
            "suspicious login",
            "account lockout",
            "credential stuffing"
        )
    },

    "ENDPOINT": {
        "event_types": {
            "process_creation",
            "process_termination",
            "malware_detection",
            "file_creation",
            "registry_modification",
            "service_creation"
        },

        "keywords": (
            "malware",
            "powershell",
            "suspicious process",
            "persistence",
            "ransomware",
            "process injection"
        )
    },

    "NETWORK": {
        "event_types": {
            "network_alert",
            "network_connection",
            "dns_query",
            "port_scan",
            "suricata_alert"
        },

        "keywords": (
            "port scan",
            "command and control",
            "dns anomaly",
            "suricata",
            "network intrusion",
            "data exfiltration"
        )
    }
}


def normalise_text(value):

    if not isinstance(value, str):

        return ""

    return value.strip().lower()


def collect_event_types(events):

    event_types = set()

    for event in events:

        if not isinstance(event, dict):

            raise TypeError(
                "Event must be a dictionary."
            )

        event_type = normalise_text(
            event.get("event_type")
        )

        if event_type:

            event_types.add(event_type)

    return event_types


def match_domain(
    domain,
    title,
    event_types
):

    rules = DOMAIN_RULES[domain]

    matched_event_types = sorted(
        event_types.intersection(
            rules["event_types"]
        )
    )

    matched_keywords = [

        keyword

        for keyword in rules["keywords"]

        if keyword in title
    ]

    score = (
        len(matched_event_types) * 3
        + len(matched_keywords) * 2
    )

    return {
        "domain": domain,
        "score": score,
        "matched_event_types": (
            matched_event_types
        ),
        "matched_keywords": matched_keywords
    }


def classify_alert(alert, events=None):

    if not isinstance(alert, dict):

        raise TypeError(
            "Alert must be a dictionary."
        )

    if events is None:

        events = []

    if not isinstance(events, list):

        raise TypeError(
            "Events must be a list."
        )

    title = normalise_text(
        alert.get("title")
    )

    event_types = collect_event_types(
        events
    )

    matches = []

    for domain in DOMAIN_RULES:

        match = match_domain(
            domain=domain,
            title=title,
            event_types=event_types
        )

        if match["score"] > 0:

            matches.append(match)

    matches.sort(
        key=lambda item: (
            -item["score"],
            item["domain"]
        )
    )

    if not matches:

        classification = "UNKNOWN"

        primary_domain = None

    elif len(matches) == 1:

        classification = matches[0]["domain"]

        primary_domain = classification

    else:

        classification = "MULTI_DOMAIN"

        primary_domain = matches[0]["domain"]

    return {
        "classifier_version": CLASSIFIER_VERSION,

        "alert_id": alert.get("alert_id"),

        "classification": classification,

        "primary_domain": primary_domain,

        "matched_domains": [

            match["domain"]

            for match in matches
        ],

        "domain_matches": matches,

        "event_types": sorted(event_types),

        "event_count": len(events),

        "classification_method": "RULE_BASED",

        "human_review_required": True,

        "response_execution_allowed": False
    }


def classify_investigation_context(context):

    if not isinstance(context, dict):

        raise TypeError(
            "Context must be a dictionary."
        )

    alert = context.get("alert")

    evidence = context.get("evidence")

    if not isinstance(evidence, dict):

        raise TypeError(
            "Evidence must be a dictionary."
        )

    events = evidence.get("events", [])

    return classify_alert(
        alert=alert,
        events=events
    )

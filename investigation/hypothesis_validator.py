from copy import deepcopy
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

from investigation.evidence_quality import (
    assess_investigation_state,
    is_valid_identifier
)

from investigation.evidence_conflict import (
    detect_investigation_conflicts
)

from investigation.investigation_tool_registry import (
    parse_timestamp
)

VALIDATOR_VERSION = "1.0"

MAX_VALIDATION_EVENTS = 200

AUTH_FAILURE_THRESHOLD = 5

AUTH_WINDOW_MINUTES = 5

LOGIN_FOLLOW_UP_MINUTES = 60

HYPOTHESIS_REGISTRY = {
    "H01": {
        "domain": "IDENTITY",
        "statement": "Possible credential attack."
    },
    "H02": {
        "domain": "IDENTITY",
        "statement": "Possible account compromise."
    },
    "H03": {
        "domain": "ENDPOINT",
        "statement": "Possible suspicious process execution."
    },
    "H04": {
        "domain": "ENDPOINT",
        "statement": "Possible endpoint compromise."
    },
    "H05": {
        "domain": "NETWORK",
        "statement": "Possible malicious network activity."
    },
    "H06": {
        "domain": "NETWORK",
        "statement": "Possible suspicious external communication."
    }
}

VALID_STATUSES = {
    "SUPPORTED",
    "PARTIALLY_SUPPORTED",
    "UNSUPPORTED",
    "CONTRADICTED",
    "INSUFFICIENT_EVIDENCE"
}

PROCESS_INDICATORS = {
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe"
}

PERSISTENCE_EVENT_TYPES = {
    "registry_modification",
    "service_creation",
    "scheduled_task_creation"
}

def current_timestamp():
    return datetime.now(timezone.utc).isoformat()

def collect_event_ids(events):
    return sorted({
        event["event_uid"]
        for event in events
        if is_valid_identifier(event.get("event_uid"))
    })

def filter_events(events, event_types):
    return [
        event
        for event in events
        if event.get("event_type") in event_types
    ]

def sort_events(events):
    return sorted(
        events,
        key=lambda event: (
            parse_timestamp(event["timestamp"]),
            event["event_uid"]
        )
    )

def normalise_process_name(value):
    if not isinstance(value, str):
        return ""

    value = value.strip().lower()
    value = value.replace("\\", "/")

    return value.rsplit("/", 1)[-1]

def is_global_ip(value):
    if not isinstance(value, str):
        return False

    try:
        return ip_address(value).is_global

    except ValueError:
        return False

def build_condition(
    condition_id,
    description,
    matched,
    events=None
):
    return {
        "condition_id": condition_id,
        "description": description,
        "matched": matched,
        "evidence_ids": collect_event_ids(events or [])
    }

def build_validation_result(
    hypothesis_id,
    status,
    conditions,
    reasoning,
    limitations=None
):
    if hypothesis_id not in HYPOTHESIS_REGISTRY:
        raise ValueError("Unknown hypothesis.")

    if status not in VALID_STATUSES:
        raise ValueError("Invalid validation status.")

    hypothesis = HYPOTHESIS_REGISTRY[hypothesis_id]

    supporting_ids = set()
    missing_conditions = []

    for condition in conditions:
        if condition["matched"]:
            supporting_ids.update(
                condition["evidence_ids"]
            )
        else:
            missing_conditions.append(
                condition["condition_id"]
            )

    return {
        "hypothesis_id": hypothesis_id,
        "domain": hypothesis["domain"],
        "statement": hypothesis["statement"],
        "status": status,
        "conditions": conditions,
        "supporting_evidence_ids": sorted(supporting_ids),
        "contradicting_evidence_ids": [],
        "missing_conditions": missing_conditions,
        "reasoning": reasoning,
        "limitations": limitations or [],
        "confirmed_attack": False,
        "human_review_required": True,
        "response_execution_allowed": False
    }

# ==================================================
# Evidence Eligibility
# ==================================================

def validate_state_identity(state):
    if not isinstance(state, dict):
        raise TypeError("State must be a dictionary.")

    if state.get("response_execution_allowed") is not False:
        raise ValueError("Invalid response permission.")

    if state.get("human_review_required") is not True:
        raise ValueError("Human review is required.")

    context = state["original_context"]

    if state["case_id"] != context["case_id"]:
        raise ValueError("Case ID mismatch.")

    if state["alert_id"] != context["alert"]["alert_id"]:
        raise ValueError("Alert ID mismatch.")

    if state["plan"]["case_id"] != state["case_id"]:
        raise ValueError("Plan Case ID mismatch.")

    if state["plan"]["alert_id"] != state["alert_id"]:
        raise ValueError("Plan Alert ID mismatch.")

    if not isinstance(state["evidence"], dict):
        raise TypeError("Invalid evidence collection.")

    if len(state["evidence"]) > MAX_VALIDATION_EVENTS:
        raise ValueError("Evidence limit exceeded.")

def build_source_lookup(event_lookup=None):
    if event_lookup is None:
        from storage.event_store import get_event

        event_lookup = get_event

    if not callable(event_lookup):
        raise TypeError("Event lookup must be callable.")

    cache = {}

    def cached_lookup(event_id):
        if event_id not in cache:
            try:
                record = event_lookup(event_id)

                cache[event_id] = (
                    True,
                    deepcopy(record)
                )

            except Exception:
                cache[event_id] = (
                    False,
                    None
                )

        success, record = cache[event_id]

        if not success:
            raise RuntimeError("Source lookup failed.")

        return deepcopy(record)

    return cached_lookup

def build_evidence_eligibility(
    state,
    event_lookup=None
):
    validate_state_identity(state)

    snapshot = deepcopy(state)

    lookup = build_source_lookup(event_lookup)

    quality_report = assess_investigation_state(
        snapshot,
        event_lookup=lookup
    )

    conflict_report = detect_investigation_conflicts(
        snapshot,
        event_lookup=lookup
    )

    for report in (quality_report, conflict_report):
        if report.get("success") is not True:
            raise ValueError("Evidence assessment failed.")

        if report["case_id"] != snapshot["case_id"]:
            raise ValueError("Assessment Case ID mismatch.")

        if report["alert_id"] != snapshot["alert_id"]:
            raise ValueError("Assessment Alert ID mismatch.")

        if report.get("response_execution_allowed") is not False:
            raise ValueError("Invalid assessment permission.")

    usable_ids = set(
        quality_report["usable_evidence_ids"]
    )

    verified_ids = set(
        conflict_report["source_verified_evidence_ids"]
    )

    conflict_free_ids = set(
        conflict_report["conflict_free_evidence_ids"]
    )

    blocked_ids = set(
        conflict_report["blocking_evidence_ids"]
    )

    available_ids = set(snapshot["evidence"])

    eligible_ids = (
        usable_ids
        & verified_ids
        & conflict_free_ids
        & available_ids
    ) - blocked_ids

    assessment_complete = (
        not quality_report["truncated"]
        and quality_report["invalid_record_count"] == 0
        and conflict_report["assessment_complete"]
        and conflict_report["omitted_event_count"] == 0
    )

    if not assessment_complete:
        eligible_ids = set()

    eligible_events = [
        deepcopy(snapshot["evidence"][event_id])
        for event_id in sorted(eligible_ids)
    ]

    eligible_events = sort_events(eligible_events)

    return {
        "case_id": snapshot["case_id"],
        "alert_id": snapshot["alert_id"],
        "assessment_complete": assessment_complete,
        "eligible_events": eligible_events,
        "eligible_evidence_ids": sorted(eligible_ids),
        "excluded_evidence_ids": sorted(
            available_ids - eligible_ids
        ),
        "quality_report": quality_report,
        "conflict_report": conflict_report,
        "human_review_required": True,
        "response_execution_allowed": False
    }

# ==================================================
# H01 - Credential Attack
# ==================================================

def find_authentication_clusters(events):
    failures = filter_events(
        events,
        {"authentication_failure"}
    )

    groups = defaultdict(list)

    for event in failures:
        key = (
            event["user"],
            event["src_ip"]
        )

        groups[key].append(event)

    clusters = []

    for group in groups.values():
        ordered = sort_events(group)

        left = 0

        for right, event in enumerate(ordered):
            current_time = parse_timestamp(
                event["timestamp"]
            )

            while left < right:
                first_time = parse_timestamp(
                    ordered[left]["timestamp"]
                )

                if (
                    current_time - first_time
                    <= timedelta(minutes=AUTH_WINDOW_MINUTES)
                ):
                    break

                left += 1

            if right - left + 1 >= AUTH_FAILURE_THRESHOLD:
                clusters.append(
                    ordered[left:right + 1]
                )

    return clusters

def find_password_spray_clusters(events):
    failures = filter_events(
        events,
        {"authentication_failure"}
    )

    groups = defaultdict(list)

    for event in failures:
        groups[event["src_ip"]].append(event)

    clusters = []

    for group in groups.values():
        ordered = sort_events(group)

        for index, event in enumerate(ordered):
            start = parse_timestamp(event["timestamp"])

            end = start + timedelta(minutes=10)

            window = [
                item
                for item in ordered[index:]
                if parse_timestamp(item["timestamp"]) <= end
            ]

            users = {
                item["user"]
                for item in window
            }

            if len(users) >= 5:
                clusters.append(window)

    return clusters

def flatten_clusters(clusters):
    unique_events = {}

    for cluster in clusters:
        for event in cluster:
            unique_events[event["event_uid"]] = event

    return sort_events(
        list(unique_events.values())
    )

def validate_credential_attack(events):
    failures = filter_events(
        events,
        {"authentication_failure"}
    )

    brute_force_events = flatten_clusters(
        find_authentication_clusters(events)
    )

    spray_events = flatten_clusters(
        find_password_spray_clusters(events)
    )

    conditions = [
        build_condition(
            "H01_C01",
            "Authentication failures are present.",
            bool(failures),
            failures
        ),
        build_condition(
            "H01_C02",
            "Repeated failures meet the brute-force threshold.",
            bool(brute_force_events),
            brute_force_events
        ),
        build_condition(
            "H01_C03",
            "Multiple accounts meet the password-spray threshold.",
            bool(spray_events),
            spray_events
        )
    ]

    if brute_force_events or spray_events:
        status = "SUPPORTED"

        reasoning = (
            "Authentication activity matches a configured "
            "credential-attack pattern."
        )

    elif failures:
        status = "INSUFFICIENT_EVIDENCE"

        reasoning = (
            "Authentication failures exist, but the configured "
            "attack-pattern thresholds were not met."
        )

    else:
        status = "INSUFFICIENT_EVIDENCE"

        reasoning = (
            "No eligible authentication failure evidence "
            "is available."
        )

    result = build_validation_result(
        "H01",
        status,
        conditions,
        reasoning,
        [
            "Repeated authentication failures may have benign causes.",
            "Threshold matching does not confirm malicious intent."
        ]
    )

    # Brute force and password spraying are alternative
    # supporting conditions, not mandatory joint conditions.
    if status == "SUPPORTED":
        result["missing_conditions"] = []

    return result

# ==================================================
# H02 - Account Compromise
# ==================================================

def find_related_successful_logins(events):
    failures = filter_events(
        events,
        {"authentication_failure"}
    )

    successes = filter_events(
        events,
        {"authentication_success"}
    )

    related_events = {}

    for success in successes:
        success_time = parse_timestamp(
            success["timestamp"]
        )

        for failure in failures:
            failure_time = parse_timestamp(
                failure["timestamp"]
            )

            same_user = (
                success["user"] == failure["user"]
            )

            same_ip = (
                success["src_ip"] == failure["src_ip"]
            )

            elapsed = success_time - failure_time

            valid_sequence = (
                timedelta(0)
                < elapsed
                <= timedelta(minutes=LOGIN_FOLLOW_UP_MINUTES)
            )

            if same_user and same_ip and valid_sequence:
                related_events[
                    failure["event_uid"]
                ] = failure

                related_events[
                    success["event_uid"]
                ] = success

    return sort_events(
        list(related_events.values())
    )

def validate_account_compromise(events):
    failures = filter_events(
        events,
        {"authentication_failure"}
    )

    successes = filter_events(
        events,
        {"authentication_success"}
    )

    related_events = find_related_successful_logins(
        events
    )

    conditions = [
        build_condition(
            "H02_C01",
            "Authentication failures are present.",
            bool(failures),
            failures
        ),
        build_condition(
            "H02_C02",
            "Successful authentication is present.",
            bool(successes),
            successes
        ),
        build_condition(
            "H02_C03",
            "Failure and success share account, IP and time proximity.",
            bool(related_events),
            related_events
        )
    ]

    if related_events:
        status = "PARTIALLY_SUPPORTED"

        reasoning = (
            "A successful login followed a related failure. "
            "Additional evidence is needed to establish "
            "unauthorised account access."
        )

    elif failures and successes:
        status = "UNSUPPORTED"

        reasoning = (
            "Available login records do not satisfy "
            "the configured correlation conditions."
        )

    else:
        status = "INSUFFICIENT_EVIDENCE"

        reasoning = (
            "Both failure and successful authentication "
            "evidence are needed for correlation."
        )

    result = build_validation_result(
        "H02",
        status,
        conditions,
        reasoning,
        [
            "A legitimate user may fail before logging in successfully.",
            "The identity of the actual operator is not established.",
            "Additional account activity or analyst verification is required."
        ]
    )

    result["missing_conditions"].append(
        "UNAUTHORISED_ACCESS_VERIFICATION"
    )

    return result

# ==================================================
# H03 - Suspicious Process Execution
# ==================================================

def find_process_indicators(events):
    processes = filter_events(
        events,
        {"process_creation"}
    )

    return [
        event
        for event in processes
        if normalise_process_name(
            event.get("process_name")
        ) in PROCESS_INDICATORS
    ]

def validate_suspicious_process(events):
    processes = filter_events(
        events,
        {"process_creation"}
    )

    indicators = find_process_indicators(events)

    conditions = [
        build_condition(
            "H03_C01",
            "Process creation evidence is available.",
            bool(processes),
            processes
        ),
        build_condition(
            "H03_C02",
            "Process name matches a configured indicator.",
            bool(indicators),
            indicators
        )
    ]

    if indicators:
        status = "PARTIALLY_SUPPORTED"

        reasoning = (
            "A process associated with potential dual-use "
            "activity was observed."
        )

    elif processes:
        status = "UNSUPPORTED"

        reasoning = (
            "Available process names do not match "
            "the configured indicators."
        )

    else:
        status = "INSUFFICIENT_EVIDENCE"

        reasoning = "No eligible process creation evidence."

    result = build_validation_result(
        "H03",
        status,
        conditions,
        reasoning,
        [
            "The listed processes have legitimate uses.",
            "Process name alone does not establish malicious execution.",
            "Command-line and parent-process context are required."
        ]
    )

    result["missing_conditions"].append(
        "PROCESS_BEHAVIOUR_VERIFICATION"
    )

    return result

# ==================================================
# H04 - Endpoint Compromise
# ==================================================

def find_related_endpoint_events(events):
    detections = filter_events(
        events,
        {"malware_detection"}
    )

    persistence = filter_events(
        events,
        PERSISTENCE_EVENT_TYPES
    )

    related = {}

    for detection in detections:
        detection_time = parse_timestamp(
            detection["timestamp"]
        )

        for event in persistence:
            event_time = parse_timestamp(
                event["timestamp"]
            )

            same_host = (
                detection["host"] == event["host"]
            )

            time_difference = abs(
                detection_time - event_time
            )

            if (
                same_host
                and time_difference <= timedelta(minutes=60)
            ):
                related[
                    detection["event_uid"]
                ] = detection

                related[
                    event["event_uid"]
                ] = event

    return sort_events(
        list(related.values())
    )

def validate_endpoint_compromise(events):
    detections = filter_events(
        events,
        {"malware_detection"}
    )

    persistence = filter_events(
        events,
        PERSISTENCE_EVENT_TYPES
    )

    related = find_related_endpoint_events(events)

    conditions = [
        build_condition(
            "H04_C01",
            "Malware detection telemetry is available.",
            bool(detections),
            detections
        ),
        build_condition(
            "H04_C02",
            "Persistence-related telemetry is available.",
            bool(persistence),
            persistence
        ),
        build_condition(
            "H04_C03",
            "Detection and persistence activity correlate by host and time.",
            bool(related),
            related
        )
    ]

    if detections or persistence:
        status = "PARTIALLY_SUPPORTED"

        reasoning = (
            "Endpoint indicators warrant investigation, "
            "but do not independently establish compromise."
        )

    else:
        status = "INSUFFICIENT_EVIDENCE"

        reasoning = (
            "No eligible malware detection or "
            "persistence-related evidence is available."
        )

    result = build_validation_result(
        "H04",
        status,
        conditions,
        reasoning,
        [
            "Malware detection may represent a blocked threat.",
            "Persistence-related changes may be legitimate.",
            "Host and time correlation does not prove causation."
        ]
    )

    result["missing_conditions"].append(
        "ENDPOINT_COMPROMISE_VERIFICATION"
    )

    return result

# ==================================================
# H05 - Malicious Network Activity
# ==================================================

def validate_malicious_network(events):
    alerts = filter_events(
        events,
        {
            "network_alert",
            "suricata_alert",
            "port_scan"
        }
    )

    connections = filter_events(
        events,
        {"network_connection"}
    )

    related = {}

    for alert in alerts:
        alert_time = parse_timestamp(
            alert["timestamp"]
        )

        for connection in connections:
            connection_time = parse_timestamp(
                connection["timestamp"]
            )

            same_source = (
                alert["src_ip"] == connection["src_ip"]
            )

            same_destination = (
                alert["dst_ip"] == connection["dst_ip"]
            )

            time_difference = abs(
                alert_time - connection_time
            )

            if (
                same_source
                and same_destination
                and time_difference <= timedelta(minutes=10)
            ):
                related[
                    alert["event_uid"]
                ] = alert

                related[
                    connection["event_uid"]
                ] = connection

    related_events = list(related.values())

    conditions = [
        build_condition(
            "H05_C01",
            "Network alert or scan telemetry is available.",
            bool(alerts),
            alerts
        ),
        build_condition(
            "H05_C02",
            "Network connection telemetry is available.",
            bool(connections),
            connections
        ),
        build_condition(
            "H05_C03",
            "Network alert and connection correlate by IP and time.",
            bool(related_events),
            related_events
        )
    ]

    if alerts:
        status = "PARTIALLY_SUPPORTED"

        reasoning = (
            "Network detection indicators are present, "
            "but malicious activity requires further verification."
        )

    else:
        status = "INSUFFICIENT_EVIDENCE"

        reasoning = (
            "No eligible network detection evidence is available."
        )

    result = build_validation_result(
        "H05",
        status,
        conditions,
        reasoning,
        [
            "Network alerts may be false positives.",
            "Matching IP addresses and timestamps do not prove causation.",
            "Alert and connection records may originate from the same source."
        ]
    )

    result["missing_conditions"].append(
        "NETWORK_THREAT_VERIFICATION"
    )

    return result

# ==================================================
# H06 - Suspicious External Communication
# ==================================================

def validate_external_communication(events):
    connections = filter_events(
        events,
        {"network_connection"}
    )

    external_connections = [
        event
        for event in connections
        if is_global_ip(event.get("dst_ip"))
    ]

    conditions = [
        build_condition(
            "H06_C01",
            "Network connection evidence is available.",
            bool(connections),
            connections
        ),
        build_condition(
            "H06_C02",
            "A globally routable destination is observed.",
            bool(external_connections),
            external_connections
        )
    ]

    if external_connections:
        status = "INSUFFICIENT_EVIDENCE"

        reasoning = (
            "Communication with a global IP was observed, "
            "but no reliable indicator establishes that "
            "the communication is suspicious."
        )

    elif connections:
        status = "UNSUPPORTED"

        reasoning = (
            "Available connections do not contain "
            "a globally routable destination."
        )

    else:
        status = "INSUFFICIENT_EVIDENCE"

        reasoning = (
            "No eligible network connection evidence."
        )

    result = build_validation_result(
        "H06",
        status,
        conditions,
        reasoning,
        [
            "Public IP communication is normal in most networks.",
            "A global IP does not establish communication direction.",
            "Threat intelligence and network context are required."
        ]
    )

    result["missing_conditions"].append(
        "SUSPICIOUS_DESTINATION_VERIFICATION"
    )

    return result

# ==================================================
# Hypothesis Validation Registry
# ==================================================

HYPOTHESIS_VALIDATORS = {
    "H01": validate_credential_attack,
    "H02": validate_account_compromise,
    "H03": validate_suspicious_process,
    "H04": validate_endpoint_compromise,
    "H05": validate_malicious_network,
    "H06": validate_external_communication
}

def collect_hypotheses(plan):
    hypotheses = plan.get("hypotheses", [])

    if not isinstance(hypotheses, list):
        raise TypeError("Hypotheses must be a list.")

    statement_map = {
        record["statement"]: hypothesis_id
        for hypothesis_id, record
        in HYPOTHESIS_REGISTRY.items()
    }

    recognised = []

    unsupported_count = 0

    for statement in hypotheses:
        if not isinstance(statement, str):
            unsupported_count += 1
            continue

        hypothesis_id = statement_map.get(statement)

        if hypothesis_id is None:
            unsupported_count += 1
            continue

        if hypothesis_id not in recognised:
            recognised.append(hypothesis_id)

    return {
        "hypothesis_ids": recognised,
        "unsupported_hypothesis_count": unsupported_count
    }

def build_validation_summary(results):
    status_counts = {
        status: 0
        for status in sorted(VALID_STATUSES)
    }

    missing_conditions = set()

    supporting_ids = set()

    for result in results:
        status_counts[result["status"]] += 1

        missing_conditions.update(
            result["missing_conditions"]
        )

        supporting_ids.update(
            result["supporting_evidence_ids"]
        )

    return {
        "total_hypotheses": len(results),
        "status_distribution": status_counts,
        "supporting_evidence_ids": sorted(supporting_ids),
        "missing_conditions": sorted(missing_conditions),
        "confirmed_attack_count": 0
    }

def validate_investigation_hypotheses(
    state,
    event_lookup=None
):
    validate_state_identity(state)

    snapshot = deepcopy(state)

    eligibility = build_evidence_eligibility(
        snapshot,
        event_lookup=event_lookup
    )

    events = eligibility["eligible_events"]

    selected = collect_hypotheses(
        snapshot["plan"]
    )

    results = []

    for hypothesis_id in selected["hypothesis_ids"]:
        validator = HYPOTHESIS_VALIDATORS[hypothesis_id]

        if not eligibility["assessment_complete"]:
            result = build_validation_result(
                hypothesis_id,
                "INSUFFICIENT_EVIDENCE",
                [],
                "Evidence assessment is incomplete.",
                [
                    "Validation requires a complete "
                    "evidence eligibility assessment."
                ]
            )

            result["missing_conditions"].append(
                "COMPLETE_EVIDENCE_ASSESSMENT"
            )

        else:
            result = validator(events)

        results.append(result)

    summary = build_validation_summary(results)

    requires_correction = (
        not eligibility["assessment_complete"]
        or bool(eligibility["excluded_evidence_ids"])
        or selected["unsupported_hypothesis_count"] > 0
        or eligibility["quality_report"]["requires_correction"]
        or eligibility["conflict_report"]["requires_correction"]
        or not results
        or any(
            result["status"] != "SUPPORTED"
            for result in results
        )
    )

    return {
        "success": True,
        "validator_version": VALIDATOR_VERSION,
        "case_id": snapshot["case_id"],
        "alert_id": snapshot["alert_id"],
        "plan_id": snapshot["plan"]["plan_id"],
        "plan_revision": snapshot["plan"]["revision"],
        "validated_at": current_timestamp(),
        "assessment_complete": eligibility[
            "assessment_complete"
        ],
        "summary": summary,
        "hypotheses": results,
        "eligible_evidence_ids": eligibility[
            "eligible_evidence_ids"
        ],
        "excluded_evidence_ids": eligibility[
            "excluded_evidence_ids"
        ],
        "unsupported_hypothesis_count": selected[
            "unsupported_hypothesis_count"
        ],
        "quality_report": eligibility["quality_report"],
        "conflict_report": eligibility["conflict_report"],
        "requires_correction": requires_correction,
        "validation_method": "RULE_BASED",
        "confirmed_attack": False,
        "human_review_required": True,
        "response_execution_allowed": False
    }
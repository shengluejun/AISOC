
from uuid import uuid4

from datetime import datetime, timezone

from investigation.alert_classifier import (
    classify_investigation_context
)


PLANNER_VERSION = "1.0"

MAX_PLAN_TASKS = 12


DOMAIN_PLANS = {

    "IDENTITY": {

        "hypotheses": [
            "Possible credential attack.",
            "Possible account compromise."
        ],

        "objectives": [
            "Identify affected accounts.",
            "Determine whether authentication succeeded.",
            "Identify related authentication activity."
        ],

        "tasks": [

            {
                "task_type": "SEARCH_AUTH_EVENTS",
                "description": (
                    "Review related authentication events."
                ),
                "priority": "HIGH"
            },

            {
                "task_type": "CHECK_SUCCESSFUL_LOGINS",
                "description": (
                    "Identify successful authentication "
                    "following suspicious failures."
                ),
                "priority": "HIGH"
            },

            {
                "task_type": "CHECK_RELATED_USERS",
                "description": (
                    "Identify other potentially affected accounts."
                ),
                "priority": "MEDIUM"
            }
        ]
    },

    "ENDPOINT": {

        "hypotheses": [
            "Possible suspicious process execution.",
            "Possible endpoint compromise."
        ],

        "objectives": [
            "Identify affected hosts.",
            "Review suspicious process activity.",
            "Identify related endpoint events."
        ],

        "tasks": [

            {
                "task_type": "SEARCH_PROCESS_EVENTS",
                "description": (
                    "Review related process activity."
                ),
                "priority": "HIGH"
            },

            {
                "task_type": "CHECK_HOST_ACTIVITY",
                "description": (
                    "Review other events on affected hosts."
                ),
                "priority": "HIGH"
            },

            {
                "task_type": "CHECK_PERSISTENCE_EVENTS",
                "description": (
                    "Identify available evidence "
                    "of persistence activity."
                ),
                "priority": "MEDIUM"
            }
        ]
    },

    "NETWORK": {

        "hypotheses": [
            "Possible malicious network activity.",
            "Possible suspicious external communication."
        ],

        "objectives": [
            "Identify relevant network connections.",
            "Identify affected hosts.",
            "Review related network alerts."
        ],

        "tasks": [

            {
                "task_type": "SEARCH_NETWORK_EVENTS",
                "description": (
                    "Review related network activity."
                ),
                "priority": "HIGH"
            },

            {
                "task_type": "CHECK_RELATED_IPS",
                "description": (
                    "Identify events involving related IPs."
                ),
                "priority": "HIGH"
            },

            {
                "task_type": "CHECK_DNS_ACTIVITY",
                "description": (
                    "Review available related DNS events."
                ),
                "priority": "MEDIUM"
            }
        ]
    },

    "UNKNOWN": {

        "hypotheses": [],

        "objectives": [
            "Determine the nature of the alert.",
            "Identify missing investigation evidence."
        ],

        "tasks": [

            {
                "task_type": "REVIEW_ALERT_EVIDENCE",
                "description": (
                    "Review available alert evidence."
                ),
                "priority": "HIGH"
            }
        ]
    }
}


COMMON_TASKS = (

    {
        "task_type": "REVIEW_HISTORICAL_CASES",
        "description": (
            "Review relevant historical investigations."
        ),
        "priority": "MEDIUM"
    },

    {
        "task_type": "IDENTIFY_EVIDENCE_GAPS",
        "description": (
            "Identify missing or insufficient evidence."
        ),
        "priority": "HIGH"
    }
)


PRIORITY_ORDER = {
    "HIGH": 0,
    "MEDIUM": 1,
    "LOW": 2
}


def collect_plan_domains(classification):

    domains = classification["matched_domains"]

    if not domains:

        return ["UNKNOWN"]

    for domain in domains:

        if domain not in DOMAIN_PLANS:

            raise ValueError(
                "Unsupported investigation domain."
            )

    return list(dict.fromkeys(domains))


def collect_scope_values(values):

    if not isinstance(values, list):

        raise TypeError(
            "Scope values must be a list."
        )

    result = set()

    for value in values:

        if not isinstance(value, str):

            raise TypeError(
                "Scope value must be a string."
            )

        value = value.strip()

        if value:

            result.add(value)

    return sorted(result)


def build_investigation_scope(context):

    alert = context["alert"]

    evidence = context["evidence"]

    events = evidence.get("events", [])

    related_ips = collect_scope_values(
        alert.get("related_ips", [])
    )

    related_users = collect_scope_values(
        alert.get("related_users", [])
    )

    related_hosts = collect_scope_values(
        alert.get("related_hosts", [])
    )

    evidence_ids = []

    for event in events:

        event_id = event.get("event_uid")

        if (
            not isinstance(event_id, str)
            or not event_id.strip()
        ):

            raise ValueError(
                "Invalid evidence identifier."
            )

        evidence_ids.append(event_id)

    return {

        "case_id": context["case_id"],

        "alert_id": alert["alert_id"],

        "related_ips": related_ips,

        "related_users": related_users,

        "related_hosts": related_hosts,

        "evidence_ids": sorted(
            set(evidence_ids)
        )
    }


def build_task(template, domain):

    return {

        "task_id": str(uuid4()),

        "task_type": template["task_type"],

        "domain": domain,

        "description": template["description"],

        "priority": template["priority"],

        "status": "PENDING",

        "attempt_count": 0,

        "read_only": True,

        "response_execution_allowed": False
    }


def deduplicate_tasks(tasks):

    unique_tasks = {}

    for task in tasks:

        task_type = task["task_type"]

        if task_type not in unique_tasks:

            unique_tasks[task_type] = task

    return list(unique_tasks.values())


def sort_tasks(tasks):

    return sorted(
        tasks,

        key=lambda task: (
            PRIORITY_ORDER[task["priority"]],
            task["task_type"]
        )
    )


def build_investigation_plan(context):

    if not isinstance(context, dict):

        raise TypeError(
            "Context must be a dictionary."
        )

    case_id = context.get("case_id")

    if (
        not isinstance(case_id, str)
        or not case_id.strip()
    ):

        raise ValueError(
            "Case ID is required."
        )

    classification = (
        classify_investigation_context(
            context
        )
    )

    domains = collect_plan_domains(
        classification
    )

    scope = build_investigation_scope(
        context
    )

    hypotheses = []

    objectives = []

    tasks = []

    for domain in domains:

        template = DOMAIN_PLANS[domain]

        hypotheses.extend(
            template["hypotheses"]
        )

        objectives.extend(
            template["objectives"]
        )

        for task_template in template["tasks"]:

            tasks.append(
                build_task(
                    template=task_template,
                    domain=domain
                )
            )

    for task_template in COMMON_TASKS:

        tasks.append(
            build_task(
                template=task_template,
                domain="COMMON"
            )
        )

    tasks = deduplicate_tasks(tasks)

    tasks = sort_tasks(tasks)

    total_tasks = len(tasks)

    tasks = tasks[:MAX_PLAN_TASKS]

    return {

        "planner_version": PLANNER_VERSION,

        "plan_id": str(uuid4()),

        "case_id": case_id,

        "alert_id": scope["alert_id"],

        "created_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "classification": classification[
            "classification"
        ],

        "primary_domain": classification[
            "primary_domain"
        ],

        "domains": domains,

        "scope": scope,

        "hypotheses": list(
            dict.fromkeys(hypotheses)
        ),

        "objectives": list(
            dict.fromkeys(objectives)
        ),

        "tasks": tasks,

        "task_count": len(tasks),

        "omitted_task_count": (
            total_tasks - len(tasks)
        ),

        "status": "PLANNED",

        "revision": 1,

        "constraints": {

            "read_only": True,

            "max_tasks": MAX_PLAN_TASKS,

            "allow_scope_expansion": False,

            "allow_response_execution": False,

            "human_review_required": True
        }
    }

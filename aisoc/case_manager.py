import json
import os
import uuid

from datetime import datetime, timezone

CASE_DIR = os.path.join("data", "cases")

VALID_STATUSES = {
    "OPEN",
    "INVESTIGATING",
    "AWAITING_APPROVAL",
    "CONTAINED",
    "CLOSED"
}

def ensure_case_directory():

    os.makedirs(CASE_DIR, exist_ok=True)

def current_time():

    return datetime.now(timezone.utc).isoformat()

def create_case(title, source, target=None):

    ensure_case_directory()

    case = {
        "case_id": (
            "CASE-"
            + str(uuid.uuid4())[:8]
        ),

        "title": title,

        "source": source,

        "target": target,

        "status": "OPEN",

        "created_at": current_time(),

        "updated_at": current_time(),

        "evidence": [],

        "findings": [],

        "recommendations": [],

        "response_proposals": []

    }

    save_case(case)

    return case

def get_case_path(case_id):

    ensure_case_directory()

    safe_case_id = str(case_id).replace("/", "").replace("\\","")

    return os.path.join(CASE_DIR, f"{safe_case_id}.json")

def save_case(case):

    case["updated_at"] = (current_time())

    path = get_case_path(case["case_id"])

    with open(path, "w", encoding="utf-8") as file:

        json.dump(case, file, indent=4, ensure_ascii=False)

    return case

def load_case(case_id):

    path = get_case_path(case_id)

    if not os.path.exists(path):

        return{
            "success": False,
            "error": "Case not found"
        }

    with open(path, "r", encoding="utf-8") as file:

        case = json.load(file)

    return{
        "success": True,
        "case": case
    }

def update_case_status(case, status):

    if status not in VALID_STATUSES:

        return  {
            "success": False,
            "error": "Invalid case status"
        }

    case["status"] = status

    save_case(case)

    return{
        "success": True,
        "case": case
    }

def add_evidence(case, evidence):

    case["evidence"].append(evidence)

    save_case(case)

    return case

def add_finding(case, finding):

    case["findings"].append(finding)

    save_case(case)

    return case

def add_recommendation(case, recommendation):

    case["recommendations"].append(recommendation)

    save_case(case)

    return case

def add_response_proposal(case, proposal):

    case["response_proposals"].append(proposal)

    save_case(case)

    return case
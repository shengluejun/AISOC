import os
import time
import requests

from security_event import SecurityEvent

from telemetry_utils import (
    normalise_timestamp,
    severity_to_number
)

def get_splunk_config():

    return {
        "host":
            os.getenv("SPLUNK_HOST"),

        "token":
            os.getenv("SPLUNK_TOKEN")

    }

def splunk_configured():

    config = get_splunk_config()

    return all(config.values())


def get_splunk_headers():

    config = get_splunk_config()

    return {
        "Authorization":
            f"Bearer {config['token']}"
    }

def create_search_job(search_query):

    if not splunk_configured():

        return {
            "success": False,
            "error": "Splunk is not configured"
        }

    config = get_splunk_config()

    url = {
        f"{config['host']}/"
        "services/search/jobs"
    }

    data = {
        "search": search_query,
        "output_mode": "json"
    }

    try: 

        response = requests.post(url, headers=get_splunk_config(), data=data, timeout=15)

        result = response.json()

        sid = result.get("sid")

        if not sid:

            return {
                "success": False,
                "error":
                    "Splunk did not return a search ID"
            }

        return {
            "success": True,
            "sid": sid
        }

    except requests.RequestException as error:

        return {
            "success": False,
            "error": str(error)
        }

def wait_for_search(sid, timeout_second=30):

    config = get_splunk_config()

    url = (
        f"{config['host']}/"
        f"services/search/jobs/{sid}"
    )

    start_time = time.time()

    while (time.time() - start_time < timeout_second):

        try:

            response = requests.get(url,
                                    headers=get_splunk_headers(),
                                    params={
                                        "output_mode": "json"
                                    },
                                    timeout=15
                                    )

            response.raise_for_status()

            data = response.json()

            entries = data.get("entry", [])

            if entries:

                content = entries[0].get("content", {})

                if content.get("isDone") is True:

                    return {"success": True}

            time.sleep(1)

        except requests.RequestException as error:

            return {
                "success": False,
                "error": str(error)
            }

    return {
        "success": False,
        "error": "Splunk search timed out"
    }

def get_search_results(sid, count=100):

    config = get_splunk_config()

    url = (
        f"{config['host']}/"
        f"services/search/jobs/{sid}/"
        "results"
    )

    try:

        response = requests.get(
            url,
            headers=get_splunk_headers(),
            params={
                "output_mode": "json",
                "count": count
            },
            timeout=15
        )

        response.raise_for_status()

        data = response.json()

        return {
            "success": True,
            "results":
                data.get("results", [])
        }

    except requests.RequestException as error:

        return {
            "success": False,
            "error": str(error),
            "results": []
        }

def run_splunk_search(search_query):

    job = create_search_job(search_query)

    if not job["success"]:

        return job

    sid = job["sid"]

    wait_result = wait_for_search(sid)

    if not wait_result["success"]:

        return wait_result

    return get_search_results(sid)

def normalise_splunk_event(event):

    return SecurityEvent(
        timestamp = normalise_timestamp(event.get("_time")),

        source = "splunk",

        event_type = event.get("event_type", "security_event"),

        host=event.get("host"),

        src_ip=(event.get("src_ip") or event.get("src")),

        dst_ip=(event.get("dst_ip") or event.get("dest")),

        user=event.get("user"),

        severity=severity_to_number(event.get("severity", event.get("urgency", 0))),

        message=(event.get("message") or event.get("_raw")),

        raw_event=event
    )

def search_splunk_events(search_query):

    result = run_splunk_search(search_query)

    if not result["success"]:

        return result

    events = []

    for item in result["result"]:

        events.append(normalise_splunk_event(item))

    return {
        "success": True,
        "events": events
    }
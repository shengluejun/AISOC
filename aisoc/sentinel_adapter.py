import os
import requests

from security_event import SecurityEvent

from telemetry_utils import (
    normalise_timestamp,
    severity_to_number
)

SENTINEL_API_VERSION = "2025-09-01"

def get_sentinel_config():

    return {
        "subscription_id":
            os.getenv("AZURE_SUBSCRIPTION_ID"),

        "resource_group":
            os.getenv("AZURE_RESOURCE_GROUP"),

        "workspace":
            os.getenv("AZURE_WORKSPACE_NAME"),

        "access_token":
            os.getenv("AZURE_ACCESS_TOKEN")
    }


def sentinel_configured():

    config = get_sentinel_config()

    return all(config.values())


def build_incidents_url():

    config = get_sentinel_config()

    return (
        "https://management.azure.com/"
        f"subscriptions/{config['subscription_id']}/"
        f"resourceGroups/{config['resource_group']}/"
        "providers/Microsoft.OperationalInsights/"
        f"workspaces/{config['workspace']}/"
        "providers/Microsoft.SecurityInsights/"
        "incidents"
    )

def get_sentinel_incidents(limit=20):

    if not sentinel_configured():

        return {
            "success": False,
            "error": (
                "Microsoft Sentinel is not configured"
            ),
            "incidents": []
        }

    config = get_sentinel_config()

    headers = {
        "Authorization":
            f"Bearer {config['access_token']}"
    }

    params = {
        "api-version": SENTINEL_API_VERSION,
        "$top": limit,
        "$orderby":
            "properties/createdTimeUtc desc"
    }

    try:

        response = requests.get(build_incidents_url(), 
                                headers=headers, 
                                params=params, 
                                timeout=15
                                )

        response.raise_for_status()

        data =response.json()

        return {
            "success": True,
            "incidents":
                data.get("value", [])
        }

    except requests.RequestException as error:

        return {
            "success": False,
            "error": str(error),
            "incidents": []
        }

def normalise_sentinel_incident(incident):

    properties = incident.get("properties", {})

    return SecurityEvent(
        timestamp = normalise_timestamp(properties.get("createdTimeUtc")),

        source = "microsoft_sentinel",

        event_type = "security_incident",

        host = properties.get("owner", {}).get("assignedTo"),

        severity = severity_to_number(properties.get("severity")),

        message = properties.get("title"),

        raw_event = incident
    )

def get_sentinel_events(limit=20):

    result = get_sentinel_incidents(limit)

    if not result["success"]:

        return result

    events = []

    for incident in result["incidents"]:

        events.append(normalise_sentinel_incident(incident))

    return {
        "success": True,
        "events": events
    }
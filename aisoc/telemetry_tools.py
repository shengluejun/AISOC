from telemetry_manager import get_events_from_source

from telemetry_investigation import (
    search_events_by_ip,
    search_events_by_user,
    search_events_by_host,
    build_event_timeline,
    summarise_events
)

def get_telemetry_events_tool(source="mock", query=None):

    result = get_events_from_source(source, query)

    if not result["success"]:

        return result

    return {
        "success": True,
        "source": source,
        "events": [event.to_dict()
            if hasattr(event, "to_dict")
            else event
            for event in result["events"]
        ]
    }

def investigate_telemetry_ip_tool(ip, source="mock", query=None):

    result = get_events_from_source(source, query)

    if not result["success"]:

        return result

    matches = search_events_by_ip(result["events"], ip)

    timeline = build_event_timeline(matches)

    summary = summarise_events(matches)

    return {
        "success": True,
        "ip": ip,
        "source": source,
        "summary": summary,
        "timeline": timeline
    }

def investigate_telemetry_user_tool(user, source="mock", query=None):

    result = get_events_from_source(source, query)

    if not result["success"]:

        return result

    matches = search_events_by_user(result["events"], user)

    return {
        "success": True,
        "user": user,
        "source": source,
        "summary": summarise_events(matches),
        "timeline": build_event_timeline(matches)
    }

def investigate_telemetry_host_tool(host, source="mock", query=None):

    result = get_events_from_source(source, query)

    if not result["success"]:

        return result

    matches = search_events_by_host(result["events"], host)

    return {
        "success": True,
        "host": host,
        "source": source,
        "summary": summarise_events(matches),
        "timeline": build_event_timeline(matches)
    }
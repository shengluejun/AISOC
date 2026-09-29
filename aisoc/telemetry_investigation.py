from datetime import datetime

def event_to_dict(event):

    if hasattr(event, "to_dict"):

        return event.to_dict()

    return event

def search_events_by_ip(events, ip):

    matches = []

    for event in events:

        data = event_to_dict(event)

        if (data.get("src_ip") == ip or data.get("dst_ip") == ip):

            matches.append(data)

    return matches

def search_events_by_user(events, user):

    matches = []

    for event in events:

        data = event_to_dict(event)

        if data.get("user") == user:

            matches.append(data)

    return matches

def search_events_by_host(events, host):

    matches = []

    for event in events:

        data = event_to_dict(
            event
        )

        if data.get("host") == host:

            matches.append(data)

    return matches

def build_event_timeline(events):

    normalised = []

    for event in events:

        normalised.append(event_to_dict(event))

    def get_time(item):

        timestamp = item.get("timestamp", "")

        try:

            return datetime.fromisoformat(timestamp.replace("Z","+00:00"))

        except ValueError:

            return datetime.min

    normalised.sort(key=get_time)

    return normalised

def summarise_events(events):

    summary = {
        "total_events": 0,
        "authentication_failures": 0,
        "authentication_successes": 0,
        "unique_source_ips": set(),
        "unique_users": set(),
        "unique_hosts": set()
    }

    for event in events:

        data = event_to_dict(event)

        summary["total_events"] += 1

        event_type = data.get("event_type")

        if (event_type == "authentication_failure"):

            summary["authentication_failures"] += 1

        if (event_type == "authentication_success"):

            summary["authentication_successes"] += 1

        src_ip = data.get("src_ip")

        if src_ip:

            summary["unique_source_ips"].add(src_ip)

        user = data.get("user")

        if user:

            summary["unique_users"].add(user)

        host = data.get("host")

        if host:

            summary["unique_hosts"].add(host)


    summary["unique_source_ips"] = list(summary["unique_source_ips"])

    summary["unique_users"] = list(summary["unique_users"])

    summary["unique_hosts"] = list(summary["unique_hosts"])

    return summary
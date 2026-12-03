
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
import hashlib

from telemetry.security_alert import SecurityAlert

def parse_timestamp(value):
    if not isinstance(value, str):
        return None

    try:
        timestamp = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if timestamp.tzinfo is None:
            return None

        return timestamp.astimezone(timezone.utc)

    except ValueError:
        return None

def build_activity_alert_id(rule, entity, first_timestamp):
    identity = (
        f"{rule}:{entity}:"
        f"{first_timestamp.isoformat()}"
    )

    digest = hashlib.sha256(
        identity.encode("utf-8")
    ).hexdigest()[:16]

    return f"AISOC-{digest}"

def make_alert_id(rule, entity, timestamp, window_minutes):
    bucket_seconds = window_minutes * 60
    bucket = int(timestamp.timestamp()) // bucket_seconds

    identity = f"{rule}:{entity}:{bucket}"

    digest = hashlib.sha256(
        identity.encode("utf-8")
    ).hexdigest()[:16]

    return f"AISOC-{digest}"

def _detect_in_windows(events, rule, threshold, window_minutes):
    if threshold < 1 or window_minutes <= 0:
        raise ValueError(
            "threshold and window_minutes must be positive"
        )

    groups = defaultdict(list)

    for event in events:
        if event.get("event_type") != "authentication_failure":
            continue

        ip = event.get("src_ip")
        user = event.get("user")
        timestamp = parse_timestamp(event.get("timestamp"))
        uid = event.get("event_uid")

        if not ip or not user or timestamp is None or not uid:
            continue

        if rule == "brute_force":
            key = (ip, user)
        else:
            key = ip

        groups[key].append((timestamp, event))

    alerts = []
    window = timedelta(minutes=window_minutes)

    for key, records in groups.items():
        records.sort(
            key=lambda item: (
                item[0],
                str(item[1].get("event_uid"))
            )
        )

        recent = deque()
        episode = None

        def emit_episode(current_episode):
            if current_episode is None:
                return

            evidence = current_episode["events"]
            first_time = current_episode["first_time"]
            last_time = current_episode["last_time"]

            ips = sorted({
                event.get("src_ip")
                for event in evidence
                if event.get("src_ip")
            })

            users = sorted({
                event.get("user")
                for event in evidence
                if event.get("user")
            })

            hosts = sorted({
                event.get("host")
                for event in evidence
                if event.get("host")
            })

            event_ids = list(dict.fromkeys(
                event["event_uid"]
                for event in evidence
            ))

            if rule == "brute_force":
                title = "Possible Account Brute Force"

                description = (
                    f"{len(event_ids)} failed logins "
                    f"for {key[1]} from {key[0]}."
                )

                entity = f"{key[0]}:{key[1]}"

            else:
                title = "Possible Password Spraying"

                description = (
                    f"{key} attempted authentication "
                    f"against {len(users)} accounts."
                )

                entity = key

            alert = SecurityAlert(
                alert_id=build_activity_alert_id(
                    rule,
                    entity,
                    first_time
                ),
                title=title,
                severity="HIGH",
                source="aisoc_detection",
                timestamp=last_time.isoformat(),
                description=description,
                related_ips=ips,
                related_users=users,
                related_hosts=hosts,
                event_ids=event_ids
            )

            alerts.append(alert)

        for timestamp, event in records:
            recent.append((timestamp, event))

            while (
                recent
                and timestamp - recent[0][0] > window
            ):
                recent.popleft()

            if rule == "brute_force":
                qualifies = len(recent) >= threshold

            else:
                unique_users = {
                    item.get("user")
                    for _, item in recent
                }

                qualifies = len(unique_users) >= threshold

            if qualifies:
                if episode is None:
                    episode = {
                        "first_time": recent[0][0],
                        "last_time": timestamp,
                        "events": [
                            item for _, item in recent
                        ]
                    }

                else:
                    episode["last_time"] = timestamp

                    known = {
                        item["event_uid"]
                        for item in episode["events"]
                    }

                    for _, candidate in recent:
                        candidate_id = candidate["event_uid"]

                        if candidate_id not in known:
                            episode["events"].append(candidate)
                            known.add(candidate_id)

            elif episode is not None:
                emit_episode(episode)
                episode = None

        emit_episode(episode)

    return alerts

def detect_brute_force(
    events,
    threshold=5,
    window_minutes=5
):
    return _detect_in_windows(
        events,
        "brute_force",
        threshold,
        window_minutes
    )

def detect_password_spraying(
    events,
    threshold=5,
    window_minutes=10
):
    return _detect_in_windows(
        events,
        "password_spraying",
        threshold,
        window_minutes
    )

def correlate_events(events):
    alerts = []

    alerts.extend(detect_brute_force(events))
    alerts.extend(detect_password_spraying(events))

    return alerts
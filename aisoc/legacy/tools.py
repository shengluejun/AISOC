from collections import defaultdict
from datetime import datetime

def get_ip_activity(log_path: str):
    """
    Read an SSH auth log and group activity by source IP
    """
    activity = defaultdict(lambda:{
        "failed_logins": 0,
        "successful_logins": 0,
        "events":[]
    })

    with open(log_path, "r", encoding="utf-8") as file:
        for line in file:
            parts = line.split()

            if "from" not in parts:
                continue

            from_index = parts.index("from")

            if from_index + 1 >= len(parts):
                continue

            ip = parts[from_index + 1]

            if "Failed password" in line:
                activity[ip]["failed_logins"] += 1
            elif "Accepted password" in line:
                activity[ip]["successful_logins"] += 1

            activity[ip]["events"].append(line.strip())

    return dict(activity)

def analyse_ip(data):

    failed = data["failed_logins"]
    successful = data["successful_logins"]

    password_spray = detect_password_spray(data["events"])
    suspicious_sequence = failed_then_success(data["events"])
    brute_force = detect_brute_force(data["events"])

    evidence = []
    detections = []
    risk_score = 0

    if failed > 0:
        evidence.append(f"{failed} failed login attempt(s) detected")

    if successful > 0:
        evidence.append(f"{successful} successful login(s) detected")

    
    if brute_force:
        detections.append("SSH_BRUTE_FORCE")
        evidence.append("Repeated failed SSH login attempts detected")
        risk_score += 40

    if password_spray:
        detections.append("PASSWORD_SPRAYING")
        evidence.append("Multiple usernames were targeted within 5 minutes")
        risk_score += 40
        
    if suspicious_sequence:
        detections.append("SUSPICIOUS_LOGIN_SUCCESS")
        evidence.append("Successful login occurred after repeated failures")
        risk_score += 40

    if successful > 0:
        risk_score += 10

    if risk_score >= 80:
        risk = "CRITICAL"

    elif risk_score >= 50:
        risk = "HIGH"

    elif risk_score >= 20:
        risk = "MEDIUM"

    else:
        risk = "LOW"

    if detections:
        reason = ", ".join(detections)
    else:
        reason = "No obvious suspicious login pattern detected."

    return risk, reason, evidence, detections, risk_score

def get_event_time(event):
    parts = event.split()

    time_string = parts[2]

    return datetime.strptime(time_string, "%H:%M:%S")

def failed_then_success(events, window_seconds=300):

    failed_times = []

    for event in events:

        event_time = get_event_time(event)

        if "Failed password" in event:
            failed_times.append(event_time)

        elif "Accepted password" in event:
            recent_failures = 0

            for failed_time in failed_times:

                difference = event_time - failed_time

                if 0 <= difference.total_seconds() <= window_seconds:
                    recent_failures += 1

            if recent_failures >= 5:
                return True

    return False

def detect_brute_force(events, window_seconds=300, threshold=5):
    failed_times = []

    for event in events:

        if "Failed password" not in event:
            continue

        event_time = get_event_time(event)
        failed_times.append(event_time)

        recent_failures = 0

        for failed_time in failed_times:

            difference = event_time - failed_time

            if 0<= difference.total_seconds() <= window_seconds:
                recent_failures += 1

        if recent_failures >= threshold:
            return True

    return False

def get_ip_events(activity, ip):

    if ip not in activity:
        return[]

    return activity[ip]["events"]

def get_user_activity(log_path: str, username: str):

    activity = {
        "failed_logins": 0,
        "successful_logins": 0,
        "source_ips": [],
        "events": []
    }

    with open(log_path, "r", encoding="utf-8") as file:

        for line in file:

            parts = line.split()

            if username not in parts:
                continue

            if "Failed password" in line:
                activity["failed_logins"] += 1

            elif "Accepted password" in line:
                activity["successful_logins"] += 1

            if "from" in parts:
                from_index = parts.index("from")

                if from_index + 1 < len(parts):
                    ip = parts[from_index + 1]

                    if ip not in activity["source_ips"]:
                        activity["source_ips"].append(ip)


            activity["events"].append(line.strip())

    return activity

def build_timeline(events):

    timeline = []

    for event in events:

        parts = event.split()

        if len(parts) < 6:
            continue

        time = parts[2]

        if "Failed password" in event:
            status = "FAIL"

        elif "Accepted password" in event:
            status = "SUCCESS"

        else:
            status = "OTHER"

        if "for" in parts:
            for_index = parts.index("for")

            if for_index + 1 < len(parts):
                username = parts[for_index + 1]
            else:
                username = "unknown"

        else:
            username = "unknown"

        if "from" in parts:
            form_index = parts.index("from")

            if form_index + 1 < len(parts):
                ip = parts[form_index + 1]
            else:
                ip = "unknown"

        else: 
            ip = "unknown"

        timeline.append({
            "time": time,
            "status": status,
            "username": username,
            "ip": ip
        })

    return timeline

def map_mitre(data):

    techniques = []

    risk, reason, evidence, detections, risk_score = analyse_ip(data)

    if "SSH_BRUTE_FORCE" in detections:
        techniques.append({
            "id": "T1110",
            "name": "Brute Force"
        })

    if "SUSPICIOUS_LOGIN_SUCCESS" in detections:
        techniques.append({
            "id": "T1078",
            "name": "Valid Accounts"
        })

    if "PASSWORD_SPRAYING" in detections:
        techniques.append({
            "id": "T1110.003",
            "name": "Password Spraying"
    })

    return techniques

def detect_password_spray(events, window_seconds=300, user_threshold=5):

    attempts = []

    for event in events:

        if "Failed password" not in event:
            continue


        username = get_event_username(event)

        if username is None:
            continue

        event_time = get_event_time(event)

        attempts.append({
            "time": event_time,
            "username": username
        })

        recent_users = set()

        for attempt in attempts:

            difference = event_time - attempt["time"]

            if 0 <= difference.total_seconds() <= window_seconds:
                recent_users.add(attempt["username"])

        if len(recent_users) >= user_threshold:
            return True

    return False

def get_event_username(event):

    parts = event.split()

    if "for" not in parts:
        return None

    for_index = parts.index("for")

    if for_index + 1 >= len(parts):
        return None

    if parts[for_index + 1] == "invalid":

        if(for_index + 3 < len(parts) and parts[for_index + 2] == "user"):
            return parts[for_index + 3]

    return parts[for_index + 1]
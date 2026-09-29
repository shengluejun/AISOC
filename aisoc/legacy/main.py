from tools import get_ip_activity, analyse_ip, get_ip_events, get_user_activity, build_timeline, map_mitre
from difflib import get_close_matches

LOG_PATH = "logs/test_auth.log"


try:
    activity = get_ip_activity(LOG_PATH)

except FileNotFoundError:
    print(f"Error: Log file not found: {LOG_PATH}")
    exit()

except PermissionError:
    print(f"Error: Permission denied: {LOG_PATH}")
    exit()


print("=== AI SOC Consol v0.1 ===")
print("Commands: show ips | inspect <IP> | analyse <IP> | events <IP> | scan | exit")

while True:
    command = input("\nsoc> ").strip()

    if not command:
        continue

    if command == 'exit':
        print("Goodbye.")
        break

    elif command == "show ips":

        for ip in activity:
            print(ip)

    elif command.startswith("inspect "):

        parts = command.split()

        if len(parts) != 2:
            print("Usage: inspect <IP>")
            continue

        target_ip=parts[1]

        if target_ip not in activity:
            print("IP not found.")
            continue

        data = activity[target_ip]

        print(f"\nIP: {target_ip}")
        print(f"Failed logins: {data['failed_logins']}")
        print(f"Successful logins: {data['successful_logins']}")

    elif command.startswith("analyse "):

        parts = command.split()

        if len(parts) != 2:
            print("Usage: analyse <IP>")
            continue

        target_ip = parts[1]

        if target_ip not in activity:
            print("IP not found.")
            continue

        data = activity[target_ip]

        risk, reason, evidence, detections, risk_score = analyse_ip(data)



        print(f"\nIP: {target_ip}")
        print(f"Risk: {risk}")
        print(f"Reason: {reason}")
        print("Evidence: ")

        for item in evidence:
            print(f"- {item}")

        print(f"Risk Score: {risk_score}")

        print("Detection:")

        if detections:
            for detection in detections:
                print(f"- {detection}")
        else:
            print("- None")

        mitre = map_mitre(data)

        print("MITRE ATT&CK:")

        if mitre:
            for technique in mitre:
                print(f"- {technique['id']} - {technique['name']}")
        else:
            print("- No ATT&CK techniques identified")

    elif command == "scan":
        print("\n=== Detection Scan ===")

        for ip in activity:

            data = activity[ip]

            risk, reason, evidence, detections, risk_score = analyse_ip(data)

            print(f"\nIP: {ip}")
            print(f"Risk: {risk}")
            print(f"Reason: {reason}")

    elif command.startswith("events "):
         parts = command.split()

         if len(parts) != 2:
             print("Usage: events <IP>")
             continue

         target_ip = parts[1]

         events = get_ip_events(activity, target_ip)

         if not events:
             print("No events found.")
             continue

         print(f"\n=== Events for {target_ip} ===")

         for event in events:
             print(event)

    elif command == "help":

        print("\nAvailable commands:")
        print("show ips             Show all detected IP addresses")
        print("inspect <IP>         Show login statistics for an IP")
        print("analyse <IP>         Analyse an IP for suspicious activity")
        print("events <IP>          Show raw events for an IP")
        print("user <username>       Show activity for a user")
        print("timeline <IP>         Show timeline for an IP")
        print("scan                  Analyse all IP addresses")
        print("help                  Show available commands")
        print("exit                  Exit AISOC")



    elif command.startswith("user "):

        parts = command.split()

        if len(parts) != 2:
            print("Usage: user <username>")
            continue

        username = parts[1]

        data = get_user_activity(LOG_PATH, username)

        if not data["events"]:
            print(f"No activity found for user: {username}")
            continue

        print(f"\n=== User Activity: {username} ===")
        print(f"Failed logins: {data['failed_logins']}")
        print(f"Successful logins: {data['successful_logins']}")
        print("Source IPs:")

        for ip in data["source_ips"]:
            print(f"- {ip}")

        print("Events:")

        for event in data["events"]:
            print(f"- {event}")


    elif command.startswith("timeline "):
        parts = command.split()

        if len(parts) != 2:
            print("Usage: timeline <IP>")
            continue

        target_ip = parts[1]

        events = get_ip_events(activity, target_ip)

        if not events:
            print("No events found.")
            continue

        timeline = build_timeline(events)

        print(f"\n=== Timeline for {target_ip} ===")

        for item in timeline:
            print(
                f"{item['time']} |"
                f"{item['status']:<7} | "
                f"{item['username']:<8} | "
                f"{item['ip']}"
            )

    else:

        available_commands = [
            "show ips",
            "inspect",
            "analyse",
            "events",
            "user",
            "timeline",
            "scan",
            "help",
            "exit"]

        command_name = command.split()[0]

        matches = get_close_matches(
            command_name,
            available_commands,
            n=1,
            cutoff=0.6
        )

        if matches:
            print(f"Unknown command. Did you mean '{matches[0]}'?")
        else:
            print("Unknown command. Type 'help' to see available commands.")



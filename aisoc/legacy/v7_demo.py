from telemetry_tools import (
    get_telemetry_events_tool,
    investigate_telemetry_ip_tool,
    investigate_telemetry_user_tool,
    investigate_telemetry_host_tool
)

def main():

    print("\n=== AISOC V7 SOC Integration Demo ===\n")

    print("--- All Normalized Events ---")

    result = get_telemetry_events_tool("mock")

    for event in result["events"]:

        print(event)

    print("\n--- Investigate IP ---")

    investigation = (investigate_telemetry_ip_tool("198.51.100.25", "mock"))

    print(investigation)

    print("\n--- Investigate User ---")

    user_result = investigate_telemetry_user_tool("root", "mock")

    print(user_result)

    print("\n--- Investigate Host ---")

    host_result = investigate_telemetry_host_tool("linux-server-01", "mock")

    print(host_result)

if __name__ == "__main__":

    main()
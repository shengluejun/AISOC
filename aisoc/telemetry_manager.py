from mock_telemetry import (
    get_mock_events
)

from sentinel_adapter import (
    get_sentinel_events
)

from splunk_adapter import (
    search_splunk_events
)

def get_events_from_source(source, query=None):

    if source == "mock":

        return {
            "success": True,
            "source": "mock",
            "events": get_mock_events()
        }

    if source == "sentinel":

        result = get_sentinel_events()

        result["source"] = "sentinel"

        return result

    if source =="splunk":

        if not query:

            query = (
                "search index=* "
                "earliest=-15m"
            )

        result = search_splunk_events(query)

        result["source"] = "splunk"

        return result

    return {
        "success": False,
        "error":
            f"Unsupported telemetry source: {source}",
        "events": []
    }
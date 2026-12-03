from types import MappingProxyType

APP_NAME = "AISOC 2.0"
GUI_VERSION = "1.0"

WINDOW_WIDTH = 1440
WINDOW_HEIGHT = 900

MIN_WINDOW_WIDTH = 1000
MIN_WINDOW_HEIGHT = 650

SIDEBAR_WIDTH = 230

NAVIGATION_ITEMS = (
    "Overview",
    "Security Events",
    "Alerts",
    "Cases",
    "AI Investigation",
    "Reliability",
    "Secure Tools",
    "Audit Logs"
)

SECURITY_SETTINGS = MappingProxyType({
    "read_only": True,
    "response_execution_allowed": False,
    "human_approval_required": True,
    "direct_tool_execution_allowed": False
})

SEVERITY_COLORS = MappingProxyType({
    "CRITICAL": "#FB7185",
    "HIGH": "#F87171",
    "MEDIUM": "#FBBF24",
    "LOW": "#60A5FA",
    "INFO": "#94A3B8",
    "UNKNOWN": "#94A3B8"
})

CHART_COLORS = MappingProxyType({
    **SEVERITY_COLORS,
    "ELIGIBLE": "#22C55E",
    "EXCLUDED": "#F87171",
    "COMPLETED": "#22C55E",
    "DENIED": "#F87171",
    "FAILED": "#FB7185",
    "TIMEOUT": "#FBBF24",
    "AUDIT_FAILED": "#FB7185",
    "NOT_FOUND": "#94A3B8"
})
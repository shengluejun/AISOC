THREAT_INTEL_DB = {

    "198.51.100.25": {
        "reputation": "malicious",
        "confidence": "high",
        "category": "SSH brute force",
        "source": "AISOC test threat intelligence"
    },

    "203.0.113.50": {
        "reputation": "suspicious",
        "confidence": "medium",
        "category": "Password spraying",
        "source": "AISOC test threat intelligence"
    }
}

def check_ip_reputation(ip):

    if ip in THREAT_INTEL_DB:
        return THREAT_INTEL_DB[ip]

    return {
        "reputation": "unknown",
        "confidence": "none",
        "category": None,
        "source": "AISOC test threat intelligence"

    }
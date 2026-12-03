
import re

from copy import deepcopy


PROTECTION_VERSION = "1.0"

REDACTED = "[REDACTED]"


SENSITIVE_FIELDS = {
    "password",
    "passwd",
    "pwd",
    "secret",
    "client_secret",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "token",
    "authorization",
    "cookie",
    "set_cookie",
    "private_key",
    "session_id",
    "session_token",
    "signing_key",
    "signingkey",
    "aisoc_signing_key",
    "aisoc_signingkey",
    "aisocsigning_key",
    "aisocsigningkey"
}


PROTECTED_ID_FIELDS = {
    "event_uid",
    "event_ids",
    "evidence_ids",
    "missing_event_ids",
    "case_id",
    "alert_id"
}


SECRET_PATTERNS = (

    # Bearer tokens
    re.compile(
        r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+"
    ),

    # Basic authentication
    re.compile(
        r"(?i)\bBasic\s+[A-Za-z0-9+/=]+"
    ),

    # OpenAI-style API keys
    re.compile(
        r"\bsk-[A-Za-z0-9_-]{16,}"
    ),

    # AWS access key IDs
    re.compile(
        r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"
    ),

    # JSON Web Tokens
    re.compile(
        r"\beyJ[A-Za-z0-9_-]+\."
        r"[A-Za-z0-9_-]+\."
        r"[A-Za-z0-9_-]+\b"
    ),

    # PEM private keys
    re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
        r".*?"
        r"-----END [A-Z0-9 ]*PRIVATE KEY-----",
        re.DOTALL
    ),

    # Labeled passwords, tokens and keys
    re.compile(
        r"""(?i)["']?\b"""
        r"(?:password|passwd|pwd|secret|"
        r"client[_-]?secret|api[_-]?key|"
        r"access[_-]?token|refresh[_-]?token|"
        r"session[_-]?token|token|(?:aisoc[_ -]?)?signing[_ -]?key)"
        r"""["']?\s*[:=]\s*"""
        r"""(?:"[^"]*"|'[^']*'|[^\s,;]+)"""
    )
)


def normalise_field_name(field):

    return re.sub(
        r"[^a-z0-9]+",
        "_",
        field.lower()
    ).strip("_")


def redact_text(text):

    if not isinstance(text, str):

        raise TypeError(
            "Text must be a string."
        )

    redaction_count = 0

    for pattern in SECRET_PATTERNS:

        text, count = pattern.subn(
            REDACTED,
            text
        )

        redaction_count += count

    return text, redaction_count


def validate_identifier(value):

    if not isinstance(value, str):

        raise TypeError(
            "Identifier must be a string."
        )

    if not re.fullmatch(
        r"[A-Za-z0-9_-]{1,128}",
        value
    ):

        raise ValueError(
            "Invalid investigation identifier."
        )

    _, count = redact_text(value)

    if count:

        raise ValueError(
            "Sensitive identifier detected."
        )


def protect_identifier(value):

    if isinstance(value, list):

        for item in value:

            validate_identifier(item)

        return value

    validate_identifier(value)

    return value


def protect_value(value, stats):

    if isinstance(value, str):

        cleaned, count = redact_text(value)

        stats["redacted_matches"] += count

        return cleaned

    if isinstance(value, list):

        return [
            protect_value(item, stats)
            for item in value
        ]

    if isinstance(value, dict):

        result = {}

        for key, item in value.items():

            if not isinstance(key, str):

                raise TypeError(
                    "Field name must be a string."
                )

            _, count = redact_text(key)

            if count:

                raise ValueError(
                    "Sensitive dictionary key detected."
                )

            field = normalise_field_name(key)

            if field in SENSITIVE_FIELDS:

                result[key] = REDACTED

                stats["redacted_fields"] += 1

            elif field in PROTECTED_ID_FIELDS:

                result[key] = protect_identifier(
                    item
                )

            else:

                result[key] = protect_value(
                    item,
                    stats
                )

        return result

    if value is None:

        return None

    if type(value) in (bool, int, float):

        return value

    raise TypeError(
        "Unsupported data protection value."
    )


def protect_investigation_context(context):

    if not isinstance(context, dict):

        raise TypeError(
            "Context must be a dictionary."
        )

    if not context.get("case_id"):

        raise ValueError(
            "Case ID is required."
        )

    stats = {
        "redacted_fields": 0,
        "redacted_matches": 0
    }

    protected_context = protect_value(
        deepcopy(context),
        stats
    )

    return {
        "success": True,
        "protection_version": PROTECTION_VERSION,
        "context": protected_context,
        "redacted_fields": stats["redacted_fields"],
        "redacted_matches": stats["redacted_matches"],
        "original_context_modified": False
    }

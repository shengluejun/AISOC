from copy import deepcopy
from ipaddress import ip_address
from types import MappingProxyType


REGISTRY_VERSION = "1.0"

MAX_PARAMETER_LENGTH = 128

MAX_REQUEST_PARAMETERS = 10

VALID_TOOL_CATEGORIES = frozenset({
    "READ_ONLY",
    "RESPONSE"
})

VALID_RISK_LEVELS = frozenset({
    "LOW",
    "MEDIUM",
    "HIGH",
    "CRITICAL"
})

VALID_PARAMETER_TYPES = frozenset({
    "IDENTIFIER",
    "IP_ADDRESS",
    "HOSTNAME",
    "USERNAME"
})


# ==================================================
# Tool Definitions
# ==================================================

def build_tool_definition(
    tool_name,
    description,
    category,
    risk_level,
    parameters,
    enabled=False
):
    if category not in VALID_TOOL_CATEGORIES:
        raise ValueError("Invalid tool category.")

    if risk_level not in VALID_RISK_LEVELS:
        raise ValueError("Invalid risk level.")

    if type(enabled) is not bool:
        raise TypeError("Enabled must be boolean.")

    if not isinstance(parameters, dict):
        raise TypeError("Parameters must be a dictionary.")

    if not parameters:
        raise ValueError("Tool parameters are required.")

    if len(parameters) > MAX_REQUEST_PARAMETERS:
        raise ValueError("Too many tool parameters.")

    for name, definition in parameters.items():
        if not isinstance(name, str) or not name:
            raise ValueError("Invalid parameter name.")

        if not isinstance(definition, dict):
            raise TypeError("Invalid parameter definition.")

        if definition.get("type") not in VALID_PARAMETER_TYPES:
            raise ValueError("Invalid parameter type.")

        if type(definition.get("required")) is not bool:
            raise TypeError("Invalid required flag.")

    is_response = category == "RESPONSE"

    if is_response and enabled:
        raise ValueError(
            "Response tools must remain disabled "
            "until secure integration."
        )

    if is_response and risk_level not in {
        "HIGH",
        "CRITICAL"
    }:
        raise ValueError("Invalid response risk level.")

    return {
        "tool_name": tool_name,
        "description": description,
        "category": category,
        "risk_level": risk_level,
        "parameters": deepcopy(parameters),
        "enabled": enabled,
        "read_only": not is_response,
        "policy_check_required": True,
        "human_approval_required": is_response,
        "scope_check_required": True,
        "audit_required": True,
        "allow_scope_expansion": False,
        "direct_execution_allowed": False
    }


_TOOL_DEFINITIONS = {
    "QUERY_EVENT": build_tool_definition(
        tool_name="QUERY_EVENT",
        description="Retrieve an existing security event.",
        category="READ_ONLY",
        risk_level="LOW",
        parameters={
            "event_uid": {
                "type": "IDENTIFIER",
                "required": True
            }
        },
        enabled=True
    ),

    "QUERY_ALERT": build_tool_definition(
        tool_name="QUERY_ALERT",
        description="Retrieve an existing security alert.",
        category="READ_ONLY",
        risk_level="LOW",
        parameters={
            "alert_id": {
                "type": "IDENTIFIER",
                "required": True
            }
        },
        enabled=True
    ),

    "QUERY_CASE": build_tool_definition(
        tool_name="QUERY_CASE",
        description="Retrieve an existing investigation case.",
        category="READ_ONLY",
        risk_level="LOW",
        parameters={
            "case_id": {
                "type": "IDENTIFIER",
                "required": True
            }
        },
        enabled=True
    ),

    "BLOCK_IP": build_tool_definition(
        tool_name="BLOCK_IP",
        description="Request an IP blocking operation.",
        category="RESPONSE",
        risk_level="HIGH",
        parameters={
            "ip_address": {
                "type": "IP_ADDRESS",
                "required": True
            }
        }
    ),

    "ISOLATE_HOST": build_tool_definition(
        tool_name="ISOLATE_HOST",
        description="Request endpoint isolation.",
        category="RESPONSE",
        risk_level="CRITICAL",
        parameters={
            "hostname": {
                "type": "HOSTNAME",
                "required": True
            }
        }
    ),

    "DISABLE_ACCOUNT": build_tool_definition(
        tool_name="DISABLE_ACCOUNT",
        description="Request account disabling.",
        category="RESPONSE",
        risk_level="CRITICAL",
        parameters={
            "username": {
                "type": "USERNAME",
                "required": True
            }
        }
    )
}


# ==================================================
# Immutable Registry
# ==================================================

def freeze_definition(definition):
    frozen_parameters = {
        name: MappingProxyType(dict(schema))
        for name, schema
        in definition["parameters"].items()
    }

    frozen_definition = {
        **definition,
        "parameters": MappingProxyType(
            frozen_parameters
        )
    }

    return MappingProxyType(frozen_definition)


TOOL_REGISTRY = MappingProxyType({
    name: freeze_definition(definition)
    for name, definition
    in _TOOL_DEFINITIONS.items()
})

del _TOOL_DEFINITIONS


# ==================================================
# Registry Access
# ==================================================

def is_registered_tool(tool_name):
    return (
        isinstance(tool_name, str)
        and tool_name in TOOL_REGISTRY
    )


def get_tool_definition(tool_name):
    if not is_registered_tool(tool_name):
        raise ValueError("Unknown secure tool.")

    definition = TOOL_REGISTRY[tool_name]

    return {
        **definition,
        "parameters": {
            name: dict(schema)
            for name, schema
            in definition["parameters"].items()
        }
    }


def list_secure_tools(
    category=None,
    enabled_only=False
):
    if type(enabled_only) is not bool:
        raise TypeError(
            "Enabled-only flag must be boolean."
        )

    if (
        category is not None
        and category not in VALID_TOOL_CATEGORIES
    ):
        raise ValueError("Invalid tool category.")

    tools = []

    for tool_name in sorted(TOOL_REGISTRY):
        definition = get_tool_definition(tool_name)

        if (
            category is not None
            and definition["category"] != category
        ):
            continue

        if enabled_only and not definition["enabled"]:
            continue

        tools.append(definition)

    return tools


def is_response_tool(tool_name):
    definition = get_tool_definition(tool_name)

    return definition["category"] == "RESPONSE"


def requires_human_approval(tool_name):
    definition = get_tool_definition(tool_name)

    return definition["human_approval_required"]


# ==================================================
# Parameter Validation
# ==================================================

def is_valid_text(value):
    return (
        isinstance(value, str)
        and bool(value)
        and len(value) <= MAX_PARAMETER_LENGTH
        and value == value.strip()
        and value.isascii()
        and value.isprintable()
    )


def validate_identifier(value):
    if not is_valid_text(value):
        return False

    return all(
        character.isalnum()
        or character in "_-"
        for character in value
    )


def validate_ip_address(value):
    if not is_valid_text(value):
        return False

    if "%" in value:
        return False

    try:
        ip_address(value)
        return True

    except ValueError:
        return False


def validate_hostname(value):
    if not is_valid_text(value):
        return False

    labels = value.split(".")

    for label in labels:
        if not label or len(label) > 63:
            return False

        if label.startswith("-"):
            return False

        if label.endswith("-"):
            return False

        if not all(
            character.isalnum()
            or character == "-"
            for character in label
        ):
            return False

    return True


def validate_username(value):
    if not is_valid_text(value):
        return False

    if not value[0].isalnum():
        return False

    if ".." in value:
        return False

    return all(
        character.isalnum()
        or character in "_.-@"
        for character in value
    )


PARAMETER_VALIDATORS = MappingProxyType({
    "IDENTIFIER": validate_identifier,
    "IP_ADDRESS": validate_ip_address,
    "HOSTNAME": validate_hostname,
    "USERNAME": validate_username
})


def validate_parameter_value(
    parameter_type,
    value
):
    validator = PARAMETER_VALIDATORS.get(
        parameter_type
    )

    if validator is None:
        return False

    return validator(value)


# ==================================================
# Tool Request Validation
# ==================================================

def validate_tool_parameters(
    tool_name,
    parameters
):
    definition = get_tool_definition(tool_name)

    if not isinstance(parameters, dict):
        raise TypeError(
            "Tool parameters must be a dictionary."
        )

    if len(parameters) > MAX_REQUEST_PARAMETERS:
        raise ValueError("Too many parameters.")

    if any(
        not isinstance(name, str)
        for name in parameters
    ):
        raise ValueError("Invalid parameter name.")

    schema = definition["parameters"]

    unexpected = (
        set(parameters) - set(schema)
    )

    if unexpected:
        raise ValueError(
            "Unexpected tool parameters."
        )

    validated = {}

    for name, parameter_schema in schema.items():
        if name not in parameters:
            if parameter_schema["required"]:
                raise ValueError(
                    f"Missing required parameter: {name}"
                )

            continue

        value = parameters[name]

        parameter_type = parameter_schema["type"]

        if not validate_parameter_value(
            parameter_type,
            value
        ):
            raise ValueError(
                f"Invalid parameter: {name}"
            )

        if parameter_type == "IP_ADDRESS":
            value = str(ip_address(value))

        elif parameter_type == "HOSTNAME":
            value = value.lower()

        validated[name] = value

    return validated


# ==================================================
# Security Metadata
# ==================================================

def build_tool_security_profile(tool_name):
    definition = get_tool_definition(tool_name)

    return {
        "registry_version": REGISTRY_VERSION,
        "tool_name": tool_name,
        "category": definition["category"],
        "risk_level": definition["risk_level"],
        "enabled": definition["enabled"],
        "read_only": definition["read_only"],
        "policy_check_required": True,
        "human_approval_required": definition[
            "human_approval_required"
        ],
        "scope_check_required": True,
        "audit_required": True,
        "allow_scope_expansion": False,
        "direct_execution_allowed": False
    }


def inspect_tool_request(
    tool_name,
    parameters
):
    validated_parameters = validate_tool_parameters(
        tool_name,
        parameters
    )

    profile = build_tool_security_profile(
        tool_name
    )

    return {
        "registry_version": REGISTRY_VERSION,
        "tool_name": tool_name,
        "parameters": validated_parameters,
        "security_profile": profile,
        "parameters_validated": True,
        "tool_enabled": profile["enabled"],
        "authorization_status": "NOT_EVALUATED",
        "execution_status": "NOT_EXECUTED",
        "execution_allowed": False
    }


def build_registry_summary():
    tools = list_secure_tools()

    category_distribution = {
        category: 0
        for category in sorted(
            VALID_TOOL_CATEGORIES
        )
    }

    risk_distribution = {
        level: 0
        for level in sorted(
            VALID_RISK_LEVELS
        )
    }

    enabled_count = 0
    approval_required_count = 0

    for tool in tools:
        category_distribution[
            tool["category"]
        ] += 1

        risk_distribution[
            tool["risk_level"]
        ] += 1

        if tool["enabled"]:
            enabled_count += 1

        if tool["human_approval_required"]:
            approval_required_count += 1

    return {
        "registry_version": REGISTRY_VERSION,
        "total_tools": len(tools),
        "enabled_tools": enabled_count,
        "disabled_tools": (
            len(tools) - enabled_count
        ),
        "approval_required_tools":
            approval_required_count,
        "category_distribution":
            category_distribution,
        "risk_distribution":
            risk_distribution,
        "direct_execution_allowed": False
    }
import time
import uuid
import hashlib
import hmac
import os

def create_capability(action, target, ttl_seconds=300):

    now = int(time.time())

    return {
        "capability_id": str(uuid.uuid4()),
        "action": action,
        "target": target,
        "issued_at": now,
        "expires_at": now + ttl_seconds
    }

def validate_capability(capability, action, target):

    if capability.get("action") != action:
        return {
            "valid": False,
            "reason": "Capability action mismatch"

        }

    if capability.get("target") != target:
        return {
            "valid": False,
            "reason": "Capability target mismatch"
        }

    current_time = int (time.time())

    if current_time > capability.get("expires_at", 0):
        return {
            "valid": False,
            "reason": "Capability has expired"
        }

    if not verify_capability_signature(capability):
        return {
            "valid": False,
            "reason": "Invalid capability signature"
        }

    return {
        "valid": True,
        "reason": "Capability is valid"
    }

def get_signing_key():

    key = os.getenv("AISOC_SIGNING_KEY")

    if not key:
        raise ValueError(
            "AISOC_SIGNING_KEY is not set"
        )

    return key.encode()

def build_capability_message(capability):

    return (
        f"{capability['capability_id']}|"
        f"{capability['action']}|"
        f"{capability['target']}|"
        f"{capability['issued_at']}|"
        f"{capability['expires_at']}"
    )

def sign_capability(capability):

    key = get_signing_key()

    message = build_capability_message(capability).encode()

    signature = hmac.new(key, message, hashlib.sha256).hexdigest()

    capability["signature"] = signature

    return capability


def verify_capability_signature(capability):

    received_signature = capability.get("signature")

    if not received_signature:
        return False

    key = get_signing_key()

    message = build_capability_message(capability).encode()

    excepted_signature = hmac.new(key, message, hashlib.sha256).hexdigest()

    return hmac.compare_digest(received_signature, excepted_signature)



import unittest

from copy import deepcopy

from investigation.data_protection import (
    redact_text,
    protect_investigation_context,
    REDACTED
)


class TestDataProtection(unittest.TestCase):

    def protect(self, data):

        context = {
            "case_id": "CASE-001",
            "data": data
        }

        return protect_investigation_context(
            context
        )

    def test_password_field(self):

        result = self.protect({
            "password": "example123"
        })

        self.assertEqual(
            result["context"]["data"]["password"],
            REDACTED
        )

        self.assertEqual(
            result["redacted_fields"], 1
        )

    def test_nested_sensitive_fields(self):

        result = self.protect({
            "headers": {
                "Authorization": "example-token"
            },
            "credentials": [
                {
                    "client-secret": "example-secret"
                }
            ]
        })

        data = result["context"]["data"]

        self.assertEqual(
            data["headers"]["Authorization"],
            REDACTED
        )

        self.assertEqual(
            data["credentials"][0]["client-secret"],
            REDACTED
        )

    def test_password_in_message(self):

        text, count = redact_text(
            "Login failed password=example123"
        )

        self.assertNotIn("example123", text)
        self.assertEqual(count, 1)

    def test_bearer_token(self):

        text, count = redact_text(
            "Authorization: Bearer example-token"
        )

        self.assertNotIn("example-token", text)
        self.assertEqual(count, 1)

    def test_basic_authentication(self):

        text, count = redact_text(
            "Authorization: Basic ZXhhbXBsZQ=="
        )

        self.assertNotIn("ZXhhbXBsZQ==", text)
        self.assertEqual(count, 1)

    def test_api_key(self):

        key = "sk-" + "A" * 32

        text, count = redact_text(
            f"Credential: {key}"
        )

        self.assertNotIn(key, text)
        self.assertEqual(count, 1)

    def test_jwt(self):

        token = "eyJexample.payload.signature"

        text, count = redact_text(token)

        self.assertEqual(text, REDACTED)
        self.assertEqual(count, 1)

    def test_private_key(self):

        key = (
            "-----BEGIN PRIVATE KEY-----\n"
            "EXAMPLE-PRIVATE-DATA\n"
            "-----END PRIVATE KEY-----"
        )

        text, count = redact_text(key)

        self.assertEqual(text, REDACTED)
        self.assertEqual(count, 1)

    def test_evidence_ids_preserved(self):

        result = self.protect({
            "event_uid": "EV-001",
            "evidence_ids": [
                "EV-001",
                "EV-002"
            ]
        })

        data = result["context"]["data"]

        self.assertEqual(
            data["event_uid"], "EV-001"
        )

        self.assertEqual(
            data["evidence_ids"],
            ["EV-001", "EV-002"]
        )

    def test_invalid_identifier_rejected(self):

        with self.assertRaises(ValueError):

            self.protect({
                "event_uid": "../../secret"
            })

    def test_sensitive_identifier_rejected(self):

        with self.assertRaises(ValueError):

            self.protect({
                "event_uid": "sk-" + "A" * 32
            })

    def test_original_context_unchanged(self):

        context = {
            "case_id": "CASE-001",
            "evidence": {
                "password": "example123"
            }
        }

        original = deepcopy(context)

        protect_investigation_context(context)

        self.assertEqual(context, original)

    def test_normal_telemetry_preserved(self):

        data = {
            "event_uid": "EV-001",
            "event_type": "authentication_failure",
            "user": "alice",
            "src_ip": "192.0.2.10",
            "severity": "HIGH"
        }

        result = self.protect(data)

        self.assertEqual(
            result["context"]["data"],
            data
        )

        self.assertEqual(
            result["redacted_matches"], 0
        )

    def test_unsupported_type_rejected(self):

        with self.assertRaises(TypeError):

            self.protect({
                "invalid": {"a", "b"}
            })


if __name__ == "__main__":

    unittest.main(verbosity=2)

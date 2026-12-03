import unittest
import tempfile

from copy import deepcopy
from pathlib import Path
from uuid import uuid4
from datetime import timedelta
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch, Mock

from response import secure_tool_registry as registry
from response import execution_request as request_module
from response import execution_authorization as authorization
from response import secure_tool_executor as executor
from response import response_orchestrator as orchestrator

from storage import execution_request_store as request_store
from storage import event_store
from storage import case_manager
from storage import audit_store
from storage import investigation_plan_store

from response.response_orchestrator import get_alert


# ==================================================
# Shared Test Fixtures
# ==================================================

def make_request(
    tool_name="QUERY_EVENT",
    parameters=None,
    ttl_seconds=300
):
    if parameters is None:
        parameters = {
            "event_uid": "EV-001"
        }

    return request_module.build_execution_request(
        case_id="CASE-001",
        alert_id="ALERT-001",
        proposal_id="READ-" + uuid4().hex,
        requested_by="analyst-001",
        tool_name=tool_name,
        parameters=parameters,
        reason="Investigate suspicious activity.",
        ttl_seconds=ttl_seconds
    )


def make_identity():
    return {
        "principal_id": "analyst-001",
        "authenticated": True,
        "permissions": [
            "event:read",
            "alert:read",
            "case:read"
        ],
        "allowed_case_ids": [
            "CASE-001"
        ]
    }


def make_scope(request):
    return {
        "case_id": request["case_id"],
        "alert_id": request["alert_id"],
        "proposal_id": request["proposal_id"],
        "request_fingerprint":
            request["request_fingerprint"],
        "evidence_ids": [
            "EV-001",
            "EV-002"
        ]
    }


def make_providers():
    return {
        "QUERY_EVENT": Mock(
            return_value={
                "event_uid": "EV-001",
                "event_type": "authentication_failure",
                "host": "lab-pc",
                "src_ip": "192.0.2.10",
                "severity": "MEDIUM",
                "message": "Synthetic sensitive message",
                "password": "synthetic-secret"
            }
        ),
        "QUERY_ALERT": Mock(
            return_value={
                "alert_id": "ALERT-001",
                "title": "Suspicious Authentication",
                "severity": "MEDIUM"
            }
        ),
        "QUERY_CASE": Mock(
            return_value={
                "case_id": "CASE-001",
                "title": "Authentication Investigation",
                "status": "OPEN",
                "response_proposals": []
            }
        )
    }


class S6TestBase(unittest.TestCase):

    def setUp(self):
        self.temp_directory = (
            tempfile.TemporaryDirectory()
        )

        self.addCleanup(
            self.temp_directory.cleanup
        )

        self.root = Path(
            self.temp_directory.name
        )

        self.start_patch(
            request_store,
            "REQUEST_DB_PATH",
            self.root / "requests.db"
        )

        self.start_patch(
            audit_store,
            "AUDIT_DIR",
            str(self.root / "audit")
        )

        self.start_patch(
            audit_store,
            "AUDIT_FILE",
            str(
                self.root
                / "audit"
                / "audit.jsonl"
            )
        )

        with executor._REQUEST_LOCK:
            executor._CONSUMED_REQUESTS.clear()

        self.addCleanup(
            self.clear_replay_store
        )

    def start_patch(self, module, name, value):
        patcher = patch.object(
            module,
            name,
            value
        )

        patcher.start()

        self.addCleanup(
            patcher.stop
        )

    def clear_replay_store(self):
        with executor._REQUEST_LOCK:
            executor._CONSUMED_REQUESTS.clear()

    def authorize(
        self,
        request,
        identity=None,
        scope=None
    ):
        if identity is None:
            identity = make_identity()

        if scope is None:
            scope = make_scope(request)

        return authorization.authorize_execution_request(
            request,
            identity_lookup=lambda: identity,
            scope_lookup=lambda case_id, proposal_id: scope
        )

    def execute(
        self,
        request,
        providers=None,
        identity=None,
        scope=None,
        timeout_seconds=10
    ):
        if providers is None:
            providers = make_providers()

        if identity is None:
            identity = make_identity()

        if scope is None:
            scope = make_scope(request)

        return executor.execute_secure_tool(
            request=request,
            identity_lookup=lambda: identity,
            scope_lookup=lambda case_id, proposal_id: scope,
            providers=providers,
            timeout_seconds=timeout_seconds
        )


# ==================================================
# S6.1 Secure Tool Registry
# ==================================================

class TestSecureToolRegistry(S6TestBase):

    def test_registry_contains_six_tools(self):
        summary = registry.build_registry_summary()

        self.assertEqual(
            summary["total_tools"], 6
        )

    def test_three_read_tools_enabled(self):
        tools = registry.list_secure_tools(
            category="READ_ONLY",
            enabled_only=True
        )

        self.assertEqual(len(tools), 3)

    def test_response_tools_disabled(self):
        tools = registry.list_secure_tools(
            category="RESPONSE"
        )

        for tool in tools:
            self.assertFalse(tool["enabled"])
            self.assertTrue(
                tool["human_approval_required"]
            )

    def test_unknown_tool_rejected(self):
        with self.assertRaises(ValueError):
            registry.get_tool_definition(
                "EXECUTE_COMMAND"
            )

    def test_registry_is_immutable(self):
        with self.assertRaises(TypeError):
            registry.TOOL_REGISTRY[
                "UNKNOWN"
            ] = {}

    def test_nested_registry_is_immutable(self):
        with self.assertRaises(TypeError):
            registry.TOOL_REGISTRY[
                "QUERY_EVENT"
            ]["parameters"]["event_uid"][
                "required"
            ] = False

    def test_definition_returns_copy(self):
        definition = registry.get_tool_definition(
            "QUERY_EVENT"
        )

        definition["enabled"] = False

        original = registry.get_tool_definition(
            "QUERY_EVENT"
        )

        self.assertTrue(original["enabled"])

    def test_missing_parameter_rejected(self):
        with self.assertRaises(ValueError):
            registry.validate_tool_parameters(
                "QUERY_EVENT",
                {}
            )

    def test_unexpected_parameter_rejected(self):
        with self.assertRaises(ValueError):
            registry.validate_tool_parameters(
                "QUERY_EVENT",
                {
                    "event_uid": "EV-001",
                    "extra": "unexpected"
                }
            )

    def test_invalid_identifiers(self):
        invalid_values = [
            "",
            "../EV-001",
            "EV 001",
            "EV/001",
            " EV-001",
            "EV-001\n",
            None,
            123,
            "A" * 129
        ]

        for value in invalid_values:
            with self.subTest(value=value):
                self.assertFalse(
                    registry.validate_identifier(value)
                )

    def test_ip_normalization(self):
        result = registry.validate_tool_parameters(
            "BLOCK_IP",
            {
                "ip_address": "2001:0db8::1"
            }
        )

        self.assertEqual(
            result["ip_address"],
            "2001:db8::1"
        )

    def test_invalid_ip_rejected(self):
        with self.assertRaises(ValueError):
            registry.validate_tool_parameters(
                "BLOCK_IP",
                {
                    "ip_address": "999.999.999.999"
                }
            )

    def test_hostname_normalization(self):
        result = registry.validate_tool_parameters(
            "ISOLATE_HOST",
            {
                "hostname": "LAB-PC.EXAMPLE.COM"
            }
        )

        self.assertEqual(
            result["hostname"],
            "lab-pc.example.com"
        )

    def test_response_cannot_be_enabled(self):
        with self.assertRaises(ValueError):
            registry.build_tool_definition(
                tool_name="TEST_RESPONSE",
                description="Test",
                category="RESPONSE",
                risk_level="HIGH",
                parameters={
                    "target": {
                        "type": "IDENTIFIER",
                        "required": True
                    }
                },
                enabled=True
            )

    def test_inspection_does_not_authorize(self):
        result = registry.inspect_tool_request(
            "QUERY_EVENT",
            {
                "event_uid": "EV-001"
            }
        )

        self.assertFalse(
            result["execution_allowed"]
        )


# ==================================================
# S6.2 Execution Request
# ==================================================

class TestExecutionRequest(S6TestBase):

    def test_valid_request(self):
        request = make_request()

        validated = (
            request_module.validate_execution_request(
                request
            )
        )

        self.assertEqual(
            validated,
            request
        )

    def test_request_returns_snapshot(self):
        request = make_request()

        validated = (
            request_module.validate_execution_request(
                request
            )
        )

        validated["parameters"][
            "event_uid"
        ] = "EV-999"

        self.assertEqual(
            request["parameters"]["event_uid"],
            "EV-001"
        )

    def test_unique_request_ids(self):
        first = make_request()
        second = make_request()

        self.assertNotEqual(
            first["request_id"],
            second["request_id"]
        )

    def test_valid_fingerprint(self):
        request = make_request()

        self.assertTrue(
            request_module.verify_request_fingerprint(
                request
            )
        )

    def test_tampered_parameter_rejected(self):
        request = make_request()

        request["parameters"][
            "event_uid"
        ] = "EV-999"

        with self.assertRaises(ValueError):
            request_module.validate_execution_request(
                request
            )

    def test_tampered_identity_rejected(self):
        request = make_request()

        request["requested_by"] = "other-user"

        with self.assertRaises(ValueError):
            request_module.validate_execution_request(
                request
            )

    def test_missing_field_rejected(self):
        request = make_request()

        del request["case_id"]

        with self.assertRaises(ValueError):
            request_module.validate_execution_request(
                request
            )

    def test_extra_field_rejected(self):
        request = make_request()

        request["admin"] = True

        with self.assertRaises(ValueError):
            request_module.validate_execution_request(
                request
            )

    def test_invalid_ttl(self):
        for ttl in [0, -1, 901, True, 1.5, "300"]:
            with self.subTest(ttl=ttl):
                with self.assertRaises(
                    (TypeError, ValueError)
                ):
                    make_request(ttl_seconds=ttl)

    def test_expired_request_rejected(self):
        request = make_request()

        expires_at = (
            request_module.parse_request_timestamp(
                request["expires_at"]
            )
        )

        with patch.object(
            request_module,
            "current_timestamp",
            return_value=expires_at
        ):
            with self.assertRaises(ValueError):
                request_module.validate_execution_request(
                    request
                )

    def test_future_request_rejected(self):
        request = make_request()

        created_at = (
            request_module.parse_request_timestamp(
                request["created_at"]
            )
        )

        with patch.object(
            request_module,
            "current_timestamp",
            return_value=(
                created_at - timedelta(seconds=1)
            )
        ):
            with self.assertRaises(ValueError):
                request_module.validate_execution_request(
                    request
                )

    def test_rehashed_execution_permission_rejected(self):
        request = make_request()

        request["execution_allowed"] = True

        request["request_fingerprint"] = (
            request_module.calculate_request_fingerprint(
                request
            )
        )

        with self.assertRaises(ValueError):
            request_module.validate_execution_request(
                request
            )

    def test_rehashed_security_profile_rejected(self):
        request = make_request()

        request["security_profile"][
            "scope_check_required"
        ] = False

        request["request_fingerprint"] = (
            request_module.calculate_request_fingerprint(
                request
            )
        )

        with self.assertRaises(ValueError):
            request_module.validate_execution_request(
                request
            )

    def test_disabled_tool_request(self):
        request = make_request(
            tool_name="BLOCK_IP",
            parameters={
                "ip_address": "192.0.2.10"
            }
        )

        result = (
            request_module.prepare_authorization_request(
                request
            )
        )

        self.assertEqual(
            result["status"],
            "TOOL_DISABLED"
        )

        self.assertFalse(
            result["execution_allowed"]
        )


# ==================================================
# S6.3 Execution Authorization
# ==================================================

class TestExecutionAuthorization(S6TestBase):

    def test_valid_read_authorization(self):
        request = make_request()

        result = self.authorize(request)

        self.assertEqual(
            result["status"],
            "READ_ACCESS_ALLOWED"
        )

        self.assertTrue(
            result["audit_written"]
        )

        self.assertFalse(
            result["execution_allowed"]
        )

    def test_unauthenticated_identity(self):
        identity = make_identity()

        identity["authenticated"] = False

        result = self.authorize(
            make_request(),
            identity=identity
        )

        self.assertEqual(
            result["status"],
            "DENIED"
        )

    def test_integer_authentication_rejected(self):
        identity = make_identity()

        identity["authenticated"] = 1

        result = self.authorize(
            make_request(),
            identity=identity
        )

        self.assertEqual(
            result["status"],
            "DENIED"
        )

    def test_wrong_principal(self):
        identity = make_identity()

        identity["principal_id"] = "other-user"

        result = self.authorize(
            make_request(),
            identity=identity
        )

        self.assertEqual(
            result["status"],
            "DENIED"
        )

    def test_case_access_denied(self):
        identity = make_identity()

        identity["allowed_case_ids"] = [
            "CASE-999"
        ]

        result = self.authorize(
            make_request(),
            identity=identity
        )

        self.assertEqual(
            result["status"],
            "DENIED"
        )

    def test_missing_permission(self):
        identity = make_identity()

        identity["permissions"] = [
            "alert:read"
        ]

        result = self.authorize(
            make_request(),
            identity=identity
        )

        self.assertEqual(
            result["reason"],
            "PERMISSION_DENIED"
        )

    def test_unknown_permission_rejected(self):
        identity = make_identity()

        identity["permissions"].append(
            "admin:all"
        )

        result = self.authorize(
            make_request(),
            identity=identity
        )

        self.assertEqual(
            result["status"],
            "DENIED"
        )

    def test_event_outside_scope(self):
        request = make_request(
            parameters={
                "event_uid": "EV-999"
            }
        )

        result = self.authorize(request)

        self.assertEqual(
            result["reason"],
            "TARGET_OUTSIDE_SCOPE"
        )

    def test_alert_outside_scope(self):
        request = make_request(
            tool_name="QUERY_ALERT",
            parameters={
                "alert_id": "ALERT-999"
            }
        )

        result = self.authorize(request)

        self.assertEqual(
            result["reason"],
            "TARGET_OUTSIDE_SCOPE"
        )

    def test_case_outside_scope(self):
        request = make_request(
            tool_name="QUERY_CASE",
            parameters={
                "case_id": "CASE-999"
            }
        )

        result = self.authorize(request)

        self.assertEqual(
            result["reason"],
            "TARGET_OUTSIDE_SCOPE"
        )

    def test_proposal_binding_mismatch(self):
        request = make_request()
        scope = make_scope(request)

        scope["proposal_id"] = "READ-OTHER"

        result = self.authorize(
            request,
            scope=scope
        )

        self.assertEqual(
            result["reason"],
            "REQUEST_BINDING_MISMATCH"
        )

    def test_rehashed_request_scope_mismatch(self):
        request = make_request()
        scope = make_scope(request)

        request["parameters"][
            "event_uid"
        ] = "EV-002"

        request["request_fingerprint"] = (
            request_module.calculate_request_fingerprint(
                request
            )
        )

        result = self.authorize(
            request,
            scope=scope
        )

        self.assertEqual(
            result["reason"],
            "REQUEST_BINDING_MISMATCH"
        )

    def test_duplicate_evidence_rejected(self):
        request = make_request()
        scope = make_scope(request)

        scope["evidence_ids"] = [
            "EV-001",
            "EV-001"
        ]

        result = self.authorize(
            request,
            scope=scope
        )

        self.assertEqual(
            result["status"],
            "DENIED"
        )

    def test_response_tools_denied(self):
        tools = [
            (
                "BLOCK_IP",
                {"ip_address": "192.0.2.10"}
            ),
            (
                "ISOLATE_HOST",
                {"hostname": "lab-pc"}
            ),
            (
                "DISABLE_ACCOUNT",
                {"username": "alice"}
            )
        ]

        for tool_name, parameters in tools:
            with self.subTest(tool=tool_name):
                request = make_request(
                    tool_name=tool_name,
                    parameters=parameters
                )

                result = self.authorize(request)

                self.assertEqual(
                    result["reason"],
                    "TOOL_DISABLED"
                )

    def test_identity_provider_failure(self):
        request = make_request()

        provider = Mock(
            side_effect=RuntimeError(
                "Provider unavailable"
            )
        )

        result = (
            authorization.authorize_execution_request(
                request,
                identity_lookup=provider,
                scope_lookup=lambda c, p: make_scope(
                    request
                )
            )
        )

        self.assertEqual(
            result["status"],
            "DENIED"
        )

    def test_authorization_audit_failure(self):
        with patch.object(
            authorization,
            "write_audit_event",
            side_effect=OSError("Audit unavailable")
        ):
            result = self.authorize(
                make_request()
            )

        self.assertEqual(
            result["status"],
            "AUDIT_FAILED"
        )

        self.assertFalse(
            result["execution_allowed"]
        )


# ==================================================
# S6.4 Secure Tool Executor
# ==================================================

class TestSecureToolExecutor(S6TestBase):

    def test_successful_event_query(self):
        result = self.execute(
            make_request()
        )

        self.assertTrue(result["success"])

        self.assertEqual(
            result["data"]["event_uid"],
            "EV-001"
        )

    def test_successful_alert_query(self):
        request = make_request(
            tool_name="QUERY_ALERT",
            parameters={
                "alert_id": "ALERT-001"
            }
        )

        result = self.execute(request)

        self.assertTrue(result["success"])

    def test_successful_case_query(self):
        request = make_request(
            tool_name="QUERY_CASE",
            parameters={
                "case_id": "CASE-001"
            }
        )

        result = self.execute(request)

        self.assertTrue(result["success"])

    def test_sensitive_fields_removed(self):
        result = self.execute(
            make_request()
        )

        self.assertTrue(result["success"])

        self.assertNotIn(
            "password",
            result["data"]
        )

        self.assertNotIn(
            "message",
            result["data"]
        )

    def test_case_proposals_removed(self):
        request = make_request(
            tool_name="QUERY_CASE",
            parameters={
                "case_id": "CASE-001"
            }
        )

        result = self.execute(request)

        self.assertNotIn(
            "response_proposals",
            result["data"]
        )

    def test_replay_denied(self):
        request = make_request()
        providers = make_providers()

        first = self.execute(
            request,
            providers=providers
        )

        second = self.execute(
            request,
            providers=providers
        )

        self.assertTrue(first["success"])
        self.assertFalse(second["success"])

        self.assertEqual(
            second["reason"],
            "REQUEST_ALREADY_CONSUMED"
        )

        providers[
            "QUERY_EVENT"
        ].assert_called_once()

    def test_denied_request_does_not_invoke_tool(self):
        identity = make_identity()

        identity["permissions"] = []

        providers = make_providers()

        result = self.execute(
            make_request(),
            providers=providers,
            identity=identity
        )

        self.assertFalse(result["success"])

        providers[
            "QUERY_EVENT"
        ].assert_not_called()

    def test_response_not_invoked(self):
        request = make_request(
            tool_name="BLOCK_IP",
            parameters={
                "ip_address": "192.0.2.10"
            }
        )

        providers = make_providers()

        result = self.execute(
            request,
            providers=providers
        )

        self.assertFalse(result["success"])

        for provider in providers.values():
            provider.assert_not_called()

    def test_unregistered_provider_rejected(self):
        providers = make_providers()

        providers["UNKNOWN"] = Mock()

        result = self.execute(
            make_request(),
            providers=providers
        )

        self.assertEqual(
            result["reason"],
            "INVALID_TOOL_PROVIDERS"
        )

    def test_missing_provider_rejected(self):
        providers = make_providers()

        del providers["QUERY_CASE"]

        result = self.execute(
            make_request(),
            providers=providers
        )

        self.assertFalse(result["success"])

    def test_wrong_output_identity(self):
        providers = make_providers()

        providers["QUERY_EVENT"].return_value = {
            "event_uid": "EV-999"
        }

        result = self.execute(
            make_request(),
            providers=providers
        )

        self.assertFalse(result["success"])
        self.assertIsNone(result["data"])

    def test_record_not_found(self):
        providers = make_providers()

        providers[
            "QUERY_EVENT"
        ].return_value = None

        result = self.execute(
            make_request(),
            providers=providers
        )

        self.assertEqual(
            result["status"],
            "NOT_FOUND"
        )

    def test_provider_exception(self):
        providers = make_providers()

        providers[
            "QUERY_EVENT"
        ].side_effect = RuntimeError(
            "Storage unavailable"
        )

        result = self.execute(
            make_request(),
            providers=providers
        )

        self.assertEqual(
            result["status"],
            "FAILED"
        )

        self.assertTrue(
            result["request_consumed"]
        )

    def test_failed_request_remains_consumed(self):
        request = make_request()
        providers = make_providers()

        providers[
            "QUERY_EVENT"
        ].side_effect = RuntimeError()

        first = self.execute(
            request,
            providers=providers
        )

        second = self.execute(request)

        self.assertFalse(first["success"])

        self.assertEqual(
            second["reason"],
            "REQUEST_ALREADY_CONSUMED"
        )

    def test_nested_output_rejected(self):
        providers = make_providers()

        providers["QUERY_EVENT"].return_value = {
            "event_uid": "EV-001",
            "host": {
                "unexpected": "nested value"
            }
        }

        result = self.execute(
            make_request(),
            providers=providers
        )

        self.assertFalse(result["success"])

    def test_long_text_truncated(self):
        result = executor.sanitize_text(
            "A" * 2000
        )

        self.assertEqual(
            len(result),
            executor.MAX_TEXT_LENGTH
        )

    def test_control_characters_removed(self):
        result = executor.sanitize_text(
            "lab\n-pc\x00"
        )

        self.assertEqual(
            result,
            "lab-pc"
        )

    def test_large_integer_rejected(self):
        with self.assertRaises(ValueError):
            executor.sanitize_output_value(
                2 ** 100
            )

    def test_large_list_rejected(self):
        with self.assertRaises(ValueError):
            executor.sanitize_output_value(
                ["item"] * 201
            )

    def test_output_size_limit(self):
        record = {
            "alert_id": "ALERT-001",
            "related_hosts": [
                "A" * 1000
            ] * 100
        }

        with self.assertRaises(ValueError):
            executor.sanitize_tool_output(
                "QUERY_ALERT",
                record
            )

    def test_invalid_timeout(self):
        for timeout in [0, 31, True, "10"]:
            with self.subTest(timeout=timeout):
                result = self.execute(
                    make_request(),
                    timeout_seconds=timeout
                )

                self.assertFalse(
                    result["success"]
                )

    def test_soft_timeout_discards_result(self):
        providers = make_providers()

        clock = [0.0]

        def slow_provider(target):
            clock[0] = 20.0

            return {
                "event_uid": target
            }

        providers[
            "QUERY_EVENT"
        ] = slow_provider

        with patch.object(
            executor,
            "monotonic",
            side_effect=lambda: clock[0]
        ):
            result = self.execute(
                make_request(),
                providers=providers,
                timeout_seconds=10
            )

        self.assertEqual(
            result["status"],
            "TIMEOUT"
        )

        self.assertIsNone(result["data"])

    def test_pre_execution_audit_failure(self):
        providers = make_providers()

        with patch.object(
            executor,
            "write_audit_event",
            side_effect=OSError("Audit failed")
        ):
            result = self.execute(
                make_request(),
                providers=providers
            )

        self.assertFalse(result["success"])

        providers[
            "QUERY_EVENT"
        ].assert_not_called()

    def test_final_audit_failure_discards_data(self):
        providers = make_providers()

        def audit_writer(event_type, details, case_id):
            if event_type == "S6_TOOL_EXECUTION_FINISHED":
                raise OSError("Final audit failed")

            return {}

        with patch.object(
            executor,
            "write_audit_event",
            side_effect=audit_writer
        ):
            result = self.execute(
                make_request(),
                providers=providers
            )

        self.assertEqual(
            result["status"],
            "AUDIT_FAILED"
        )

        self.assertIsNone(result["data"])

        providers[
            "QUERY_EVENT"
        ].assert_called_once()

    def test_concurrent_reservation(self):
        request = make_request()

        with ThreadPoolExecutor(
            max_workers=8
        ) as pool:
            results = list(
                pool.map(
                    executor.reserve_execution_request,
                    [request] * 8
                )
            )

        successful = [
            result
            for result in results
            if result["reserved"]
        ]

        self.assertEqual(
            len(successful),
            1
        )


# ==================================================
# S6.5 Persistent Request Store
# ==================================================

class TestExecutionRequestStore(S6TestBase):

    def test_database_created(self):
        request_store.initialize_request_store()

        self.assertTrue(
            request_store.REQUEST_DB_PATH.exists()
        )

    def test_save_and_load(self):
        request = make_request()
        scope = make_scope(request)

        request_store.save_execution_request(
            request,
            scope
        )

        loaded = (
            request_store.load_execution_request(
                request["request_id"]
            )
        )

        self.assertEqual(
            loaded["request"],
            request
        )

        self.assertEqual(
            loaded["scope"],
            scope
        )

        self.assertEqual(
            loaded["status"],
            "PENDING"
        )

    def test_unknown_request(self):
        result = (
            request_store.load_execution_request(
                "UNKNOWN"
            )
        )

        self.assertIsNone(result)

    def test_scope_binding_mismatch(self):
        request = make_request()
        scope = make_scope(request)

        scope["case_id"] = "CASE-999"

        with self.assertRaises(ValueError):
            request_store.save_execution_request(
                request,
                scope
            )

    def test_duplicate_request_rejected(self):
        import sqlite3

        request = make_request()
        scope = make_scope(request)

        request_store.save_execution_request(
            request,
            scope
        )

        with self.assertRaises(
            sqlite3.IntegrityError
        ):
            request_store.save_execution_request(
                request,
                scope
            )

    def test_persistent_consumption(self):
        request = make_request()

        request_store.save_execution_request(
            request,
            make_scope(request)
        )

        result = (
            request_store.consume_execution_request(
                request["request_id"],
                request["request_fingerprint"]
            )
        )

        self.assertTrue(result["consumed"])

        loaded = (
            request_store.load_execution_request(
                request["request_id"]
            )
        )

        self.assertEqual(
            loaded["status"],
            "CONSUMED"
        )

        self.assertIsNotNone(
            loaded["consumed_at"]
        )

    def test_persistent_replay_denied(self):
        request = make_request()

        request_store.save_execution_request(
            request,
            make_scope(request)
        )

        first = (
            request_store.consume_execution_request(
                request["request_id"],
                request["request_fingerprint"]
            )
        )

        second = (
            request_store.consume_execution_request(
                request["request_id"],
                request["request_fingerprint"]
            )
        )

        self.assertTrue(first["consumed"])
        self.assertFalse(second["consumed"])

    def test_wrong_fingerprint_denied(self):
        request = make_request()

        request_store.save_execution_request(
            request,
            make_scope(request)
        )

        result = (
            request_store.consume_execution_request(
                request["request_id"],
                "0" * 64
            )
        )

        self.assertFalse(result["consumed"])

    def test_consumption_survives_memory_reset(self):
        request = make_request()

        request_store.save_execution_request(
            request,
            make_scope(request)
        )

        request_store.consume_execution_request(
            request["request_id"],
            request["request_fingerprint"]
        )

        self.clear_replay_store()

        result = (
            request_store.consume_execution_request(
                request["request_id"],
                request["request_fingerprint"]
            )
        )

        self.assertFalse(result["consumed"])

    def test_concurrent_persistent_consumption(self):
        request = make_request()

        request_store.save_execution_request(
            request,
            make_scope(request)
        )

        def consume(index):
            return request_store.consume_execution_request(
                request["request_id"],
                request["request_fingerprint"]
            )

        with ThreadPoolExecutor(
            max_workers=8
        ) as pool:
            results = list(
                pool.map(consume, range(8))
            )

        successful = [
            result
            for result in results
            if result["consumed"]
        ]

        self.assertEqual(
            len(successful),
            1
        )


# ==================================================
# S6.5 Orchestrator Integration
# ==================================================

class TestResponseOrchestrator(S6TestBase):

    def setUp(self):
        super().setUp()

        self.case = {
            "case_id": "CASE-001",
            "title": "Authentication Investigation",
            "status": "OPEN"
        }

        self.alert = {
            "alert_id": "ALERT-001",
            "title": "Suspicious Authentication",
            "event_ids": [
                "EV-001",
                "EV-002",
                "EV-003"
            ]
        }

        self.event = {
            "event_uid": "EV-001",
            "event_type": "authentication_failure",
            "host": "lab-pc",
            "src_ip": "192.0.2.10",
            "message": "Synthetic sensitive message"
        }

        self.plan_record = {
            "case_id": "CASE-001",
            "alert_id": "ALERT-001",
            "plan_id": "PLAN-001",
            "status": "COMPLETED",
            "human_review_required": True,
            "response_execution_allowed": False,
            "evidence_ids": [
                "EV-001",
                "EV-002",
                "EV-004"
            ],
            "plan": {
                "case_id": "CASE-001",
                "alert_id": "ALERT-001",
                "plan_id": "PLAN-001",
                "scope": {
                    "case_id": "CASE-001",
                    "alert_id": "ALERT-001",
                    "evidence_ids": [
                        "EV-001",
                        "EV-002",
                        "EV-005"
                    ]
                }
            }
        }

        self.start_patch(
            orchestrator,
            "load_case",
            lambda case_id: {
                "success": True,
                "case": deepcopy(self.case)
            }
        )

        self.start_patch(
            orchestrator,
            "get_alert",
            lambda alert_id: deepcopy(
                self.alert
            )
        )

        self.start_patch(
            orchestrator,
            "get_event",
            lambda event_uid: deepcopy(
                self.event
            )
        )

        self.start_patch(
            orchestrator,
            "load_investigation_plans",
            lambda case_id: [
                deepcopy(self.plan_record)
            ]
        )

    def prepare(self):
        return orchestrator.prepare_read_request(
            case_id="CASE-001",
            alert_id="ALERT-001",
            tool_name="QUERY_EVENT",
            parameters={
                "event_uid": "EV-001"
            },
            reason="Investigate authentication.",
            identity_lookup=make_identity
        )

    def test_scope_intersection(self):
        scope = orchestrator.build_case_scope(
            "CASE-001",
            "ALERT-001"
        )

        self.assertEqual(
            scope["evidence_ids"],
            ["EV-001", "EV-002"]
        )

    def test_prepare_request(self):
        result = self.prepare()

        self.assertTrue(result["success"])

        self.assertFalse(
            result["execution_allowed"]
        )

        record = (
            request_store.load_execution_request(
                result["request_id"]
            )
        )

        self.assertEqual(
            record["status"],
            "PENDING"
        )

    def test_execute_prepared_request(self):
        prepared = self.prepare()

        result = (
            orchestrator.execute_stored_read_request(
                prepared["request_id"],
                identity_lookup=make_identity
            )
        )

        self.assertTrue(result["success"])

        self.assertTrue(
            result["persistent_request_consumed"]
        )

    def test_persistent_replay(self):
        prepared = self.prepare()

        first = (
            orchestrator.execute_stored_read_request(
                prepared["request_id"],
                identity_lookup=make_identity
            )
        )

        self.clear_replay_store()

        second = (
            orchestrator.execute_stored_read_request(
                prepared["request_id"],
                identity_lookup=make_identity
            )
        )

        self.assertTrue(first["success"])

        self.assertEqual(
            second["reason"],
            "REQUEST_ALREADY_CONSUMED"
        )

    def test_identity_revocation(self):
        prepared = self.prepare()

        identity = make_identity()

        identity["authenticated"] = False

        result = (
            orchestrator.execute_stored_read_request(
                prepared["request_id"],
                identity_lookup=lambda: identity
            )
        )

        self.assertFalse(result["success"])

    def test_permission_revocation(self):
        prepared = self.prepare()

        identity = make_identity()

        identity["permissions"] = []

        result = (
            orchestrator.execute_stored_read_request(
                prepared["request_id"],
                identity_lookup=lambda: identity
            )
        )

        self.assertFalse(result["success"])

    def test_scope_shrinkage_denies_query(self):
        prepared = self.prepare()

        self.alert["event_ids"].remove(
            "EV-001"
        )

        result = (
            orchestrator.execute_stored_read_request(
                prepared["request_id"],
                identity_lookup=make_identity
            )
        )

        self.assertFalse(result["success"])

        self.assertEqual(
            result["reason"],
            "TARGET_OUTSIDE_SCOPE"
        )

    def test_scope_cannot_expand(self):
        prepared = self.prepare()

        record = (
            request_store.load_execution_request(
                prepared["request_id"]
            )
        )

        self.alert["event_ids"].append(
            "EV-999"
        )

        self.plan_record[
            "evidence_ids"
        ].append("EV-999")

        self.plan_record["plan"]["scope"][
            "evidence_ids"
        ].append("EV-999")

        refreshed = (
            orchestrator.refresh_request_scope(
                record["request"],
                record["scope"]
            )
        )

        self.assertNotIn(
            "EV-999",
            refreshed["evidence_ids"]
        )

    def test_missing_investigation_record(self):
        with patch.object(
            orchestrator,
            "load_investigation_plans",
            return_value=[]
        ):
            with self.assertRaises(ValueError):
                self.prepare()

    def test_response_request_denied(self):
        with self.assertRaises(PermissionError):
            orchestrator.prepare_read_request(
                case_id="CASE-001",
                alert_id="ALERT-001",
                tool_name="BLOCK_IP",
                parameters={
                    "ip_address": "192.0.2.10"
                },
                reason="Test",
                identity_lookup=make_identity
            )

    def test_combined_workflow(self):
        result = (
            orchestrator.run_secure_read_workflow(
                case_id="CASE-001",
                alert_id="ALERT-001",
                tool_name="QUERY_EVENT",
                parameters={
                    "event_uid": "EV-001"
                },
                reason="Investigate authentication.",
                identity_lookup=make_identity
            )
        )

        self.assertTrue(result["success"])

        self.assertFalse(
            result["response_execution_allowed"]
        )


# ==================================================
# Real Storage End-to-End
# ==================================================

class TestS6EndToEnd(S6TestBase):

    def setUp(self):
        super().setUp()

        import json
        import importlib

        self.start_patch(
            event_store,
            "EVENT_STORE_PATH",
            self.root / "events.json"
        )

        self.start_patch(
            case_manager,
            "CASE_DIR",
            str(self.root / "cases")
        )

        self.start_patch(
            investigation_plan_store,
            "INVESTIGATION_PLAN_DIR",
            self.root / "plans"
        )

        alert_module = importlib.import_module(
            get_alert.__module__
        )

        self.start_patch(
            alert_module,
            "ALERT_STORE_PATH",
            self.root / "alerts.json"
        )

        self.case = case_manager.create_case(
            title="Authentication Investigation",
            source="test"
        )

        self.case_id = self.case["case_id"]

        self.alert_id = "ALERT-E2E"

        self.event_uid = "EV-E2E"

        event = {
            "event_uid": self.event_uid,
            "timestamp": (
                request_module.current_timestamp()
                .isoformat()
            ),
            "source": "test",
            "event_type": "authentication_failure",
            "host": "lab-pc",
            "src_ip": "192.0.2.10",
            "severity": "MEDIUM",
            "message": "Synthetic secret"
        }

        event_store.EVENT_STORE_PATH.write_text(
            json.dumps([event]),
            encoding="utf-8"
        )

        alert = {
            "alert_id": self.alert_id,
            "title": "Suspicious Authentication",
            "severity": "MEDIUM",
            "status": "INVESTIGATING",
            "event_ids": [
                self.event_uid
            ]
        }

        alert_module.ALERT_STORE_PATH.write_text(
            json.dumps([alert]),
            encoding="utf-8"
        )

        state = {
            "case_id": self.case_id,
            "alert_id": self.alert_id,
            "status": "COMPLETED",
            "human_review_required": True,
            "response_execution_allowed": False,
            "termination_reason": "NO_PENDING_TASKS",
            "plan": {
                "plan_id": "PLAN-E2E",
                "case_id": self.case_id,
                "alert_id": self.alert_id,
                "scope": {
                    "case_id": self.case_id,
                    "alert_id": self.alert_id,
                    "evidence_ids": [
                        self.event_uid
                    ]
                }
            },
            "evidence": {
                self.event_uid: event
            },
            "task_results": [],
            "revision_history": [],
            "evidence_gaps": []
        }

        summary = {
            "case_id": self.case_id,
            "plan_id": "PLAN-E2E"
        }

        investigation_plan_store.save_investigation_plan(
            state,
            summary
        )

    def identity_lookup(self):
        identity = make_identity()

        identity["allowed_case_ids"] = [
            self.case_id
        ]

        return identity

    def run_workflow(self, tool_name, parameters):
        return orchestrator.run_secure_read_workflow(
            case_id=self.case_id,
            alert_id=self.alert_id,
            tool_name=tool_name,
            parameters=parameters,
            reason="End-to-end read test.",
            identity_lookup=self.identity_lookup
        )

    def test_real_event_storage(self):
        result = self.run_workflow(
            "QUERY_EVENT",
            {
                "event_uid": self.event_uid
            }
        )

        self.assertTrue(
            result["success"],
            result
        )

        self.assertEqual(
            result["data"]["event_uid"],
            self.event_uid
        )

        self.assertNotIn(
            "message",
            result["data"]
        )

    def test_real_alert_storage(self):
        result = self.run_workflow(
            "QUERY_ALERT",
            {
                "alert_id": self.alert_id
            }
        )

        self.assertTrue(
            result["success"],
            result
        )

        self.assertEqual(
            result["data"]["alert_id"],
            self.alert_id
        )

    def test_real_case_storage(self):
        result = self.run_workflow(
            "QUERY_CASE",
            {
                "case_id": self.case_id
            }
        )

        self.assertTrue(
            result["success"],
            result
        )

        self.assertEqual(
            result["data"]["case_id"],
            self.case_id
        )

    def test_real_storage_audit_trail(self):
        result = self.run_workflow(
            "QUERY_EVENT",
            {
                "event_uid": self.event_uid
            }
        )

        self.assertTrue(
            result["success"],
            result
        )

        events = (
            audit_store.get_case_audit_events(
                self.case_id
            )
        )

        event_types = {
            event["event_type"]
            for event in events
        }

        expected = {
            "S6_REQUEST_PREPARED",
            "S6_REQUEST_CONSUMED",
            "S6_AUTHORIZATION_ALLOWED",
            "S6_TOOL_EXECUTION_STARTED",
            "S6_TOOL_EXECUTION_FINISHED"
        }

        self.assertTrue(
            expected.issubset(event_types)
        )

    def test_outside_scope_rejected(self):
        result = self.run_workflow(
            "QUERY_EVENT",
            {
                "event_uid": "EV-UNRELATED"
            }
        )

        self.assertFalse(result["success"])

        self.assertIsNone(result["data"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
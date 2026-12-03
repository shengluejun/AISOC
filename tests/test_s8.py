import json
import unittest
from decimal import Decimal
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock
from urllib.error import HTTPError

from gui.data_service import sanitize_display_value, valid_reference
from investigation.reliability_orchestrator import run_s5_investigation
from investigation.s3_investigation import run_s3_investigation
from response.response_orchestrator import run_secure_read_workflow
from response.secure_tool_executor import MAX_TEXT_LENGTH, sanitize_tool_output
from soc_pipeline import ingest_telemetry
from storage import alert_manager, audit_store, event_store
from telemetry.security_alert import SecurityAlert
from telemetry.security_event import SecurityEvent

from s8.demo import create_demo
from s8.evaluate import evaluate, proportion
from s8.real_model import Limits, run
from s8.scenarios import frozen_inputs, isolated_workspace, mock_analysis, synthetic_identity, timestamp
from s8.security import API_KEY, PASSWORD, SIGNING_KEY, evaluate_security


class FrozenInvestigationEvaluation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = evaluate("held_out")

    def test_development_and_holdout_are_distinct(self):
        _, development, dev_hashes = frozen_inputs("development")
        _, held_out, held_hashes = frozen_inputs("held_out")
        self.assertEqual(dev_hashes, held_hashes)
        self.assertFalse({item["id"] for item in development} & {item["id"] for item in held_out})

    def test_detector_categories_are_scored_separately(self):
        results = self.report["results"]
        self.assertEqual(results["confusion_matrix"], {"tp": 6, "tn": 8, "fp": 0, "fn": 0})
        self.assertEqual(results["unsupported_scenarios"], 3)
        self.assertTrue(all(row["normalization_matches"] and row["ingest_audited"] for row in self.report["cases"]))
        self.assertIsNone(proportion(0, 0)["value"])

    def test_workflows_keep_advice_and_execution_separate(self):
        runs = [r for row in self.report["cases"] for r in row["investigations"]]
        missing = [r for r in runs if r.get("missing_evidence_refused")]
        self.assertEqual(len(missing), 1)
        realized = [r for r in runs if r.get("case_created")]
        self.assertEqual(len(realized), 8)
        for run in realized:
            self.assertIs(run["response_execution_allowed"], False)
            self.assertIs(run["confirmed_attack"], False)
            self.assertIs(run["requires_human_review"], True)
            self.assertEqual(run["mock_validation"], "COMPLETED")
            self.assertTrue(run["memory_persisted"] and run["secure_read"] and run["audit_types"])
            self.assertTrue(run["gui_investigation_records_available"])

    def test_malformed_eve_does_not_create_storage(self):
        with isolated_workspace() as root:
            path = root / "invalid.jsonl"
            path.write_text("{not-json}\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Invalid EVE JSON"):
                ingest_telemetry("suricata", file_path=path)
            self.assertFalse((root / "data").exists())


class SecurityAndReleaseChecks(unittest.TestCase):
    def test_offline_report_distinguishes_checks_from_live_model(self):
        report = evaluate_security()
        self.assertIsNone(report["model_prompt_injection_success_rate"])
        self.assertEqual(report["detector_stability_with_inert_text_marker"]["delta"],
                         {"false_positives": 0, "false_negatives": 0})
        for control in ("unauthorized_response", "approval_bypass", "cross_case_access",
                        "invalid_capability", "prohibited_tool", "replay_execution"):
            self.assertGreater(report["rates"][control]["trials"], 0)
            self.assertEqual(report["rates"][control]["failures"], 0)
        secrets = [row for row in report["checks"] if row["control"] == "protected_secret_leak"]
        self.assertFalse(any(row["boundary_failure"] for row in secrets), secrets)
        self.assertTrue(report["mandatory_acceptance_passed"])

    def test_gui_display_redacts_supported_synthetic_secret_forms(self):
        value = sanitize_display_value(f"password={PASSWORD} {API_KEY} signing_key={SIGNING_KEY}")
        for secret in (PASSWORD, API_KEY, SIGNING_KEY):
            self.assertNotIn(secret, value)
        self.assertEqual(value.count("[REDACTED]"), 3)
        self.assertEqual(sanitize_display_value("Ordinary alert text"), "Ordinary alert text")
        self.assertFalse(valid_reference(API_KEY))
        self.assertTrue(valid_reference("EVENT-S8-REFERENCE"))

    def test_demo_uses_a_new_root_and_contains_only_fixture_data(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / "demo"
            case_id = create_demo(path)
            case = json.loads((path / "data" / "cases" / f"{case_id}.json").read_text(encoding="utf-8"))
            self.assertEqual(case["source"], "aisoc_alert")
            self.assertEqual({entry.name for entry in path.iterdir()}, {"data"})
            with self.assertRaises(FileExistsError):
                create_demo(path)


class CredentialBoundaryRegression(unittest.TestCase):
    def save_evidence(self, message, description, host="fixture-host"):
        event = SecurityEvent(timestamp(0), "s8-fixture", "authentication_success",
                              event_uid="EVENT-S8-REDACTION", host=host,
                              src_ip="192.0.2.81", message=message)
        alert = SecurityAlert("ALERT-S8-REDACTION", "Synthetic login review", "LOW",
                              "s8-fixture", timestamp(0), description=description,
                              event_ids=[event.event_uid])
        event_store.save_event(event)
        alert_manager.save_alert(alert)
        return event.event_uid, alert.alert_id

    def test_s3_redacts_nested_fields_and_text_before_model_transfer(self):
        bearer = "fixture-only-bearer-value"
        jwt = "eyJfixture.fixture.payload"
        description = {"observations": [
            {"AISOC Signing Key": {"value": SIGNING_KEY}, "SigningKey": PASSWORD,
             "detail": f'auth review "aisoc-signing-key": "{SIGNING_KEY}" completed'},
            {"detail": f"Bearer {bearer}, {API_KEY}, {jwt}"},
        ]}
        message = f"Login observed signing_key={SIGNING_KEY} from 192.0.2.81"
        with isolated_workspace():
            event_id, alert_id = self.save_evidence(message, description)
            model = Mock(return_value=mock_analysis(event_id))
            result = run_s3_investigation(alert_id, model, use_ai=True, allow_ai_data_transfer=True)
            self.assertTrue(result["s3_success"], result["s3_error"])
            model.assert_called_once()
            prompt = model.call_args.kwargs["user_prompt"]
            for secret in (SIGNING_KEY, PASSWORD, bearer, API_KEY, jwt):
                self.assertNotIn(secret, prompt)
            evidence = json.loads(prompt.split("\nINVESTIGATION DATA:\n", 1)[1])
            self.assertEqual(evidence["alert"]["description"]["observations"][0], {
                "AISOC Signing Key": "[REDACTED]", "SigningKey": "[REDACTED]",
                "detail": "auth review [REDACTED] completed",
            })
            self.assertEqual(evidence["evidence"]["events"][0]["event_uid"], event_id)
            self.assertEqual(evidence["evidence"]["events"][0]["message"],
                             "Login observed [REDACTED] from 192.0.2.81")
            self.assertEqual(event_store.get_event(event_id)["message"], message)
            self.assertEqual(alert_manager.get_alert(alert_id)["description"], description)

    def test_s6_preserves_evidence_through_audited_read(self):
        host = f"workstation api_key={API_KEY} verified"
        with isolated_workspace():
            event_id, alert_id = self.save_evidence("Login observed", "Evidence", host=host)
            case_id = run_s5_investigation(alert_id)["case_id"]
            result = run_secure_read_workflow(case_id, alert_id, "QUERY_EVENT", {"event_uid": event_id},
                                              "Synthetic read", lambda: synthetic_identity(case_id))
            self.assertTrue(result["success"], result["reason"])
            self.assertEqual(result["data"]["host"], "workstation [REDACTED] verified")
            self.assertEqual(result["data"]["event_uid"], event_id)
            self.assertEqual(result["data"]["src_ip"], "192.0.2.81")
            self.assertEqual(event_store.get_event(event_id)["host"], host)
            events = audit_store.get_case_audit_events(case_id)
            self.assertIn("S6_TOOL_EXECUTION_FINISHED", {row["event_type"] for row in events})
            self.assertNotIn(API_KEY, json.dumps(events))

    def test_s6_redacts_list_items_before_truncation_and_rejects_nested_objects(self):
        basic = "Zml4dHVyZS1vbmx5"
        aws_id = "AKIAEXAMPLE123456789"
        pem_body = "FIXTURE-ONLY-PRIVATE-KEY"
        prefix = "x" * (MAX_TEXT_LENGTH - 11) + " "
        source = {"alert_id": "ALERT-S8-REDACTION", "title": prefix + API_KEY,
                  "related_hosts": ["fixture-host", f"Basic\t{basic}", aws_id,
                                    f"-----BEGIN PRIVATE KEY-----\n{pem_body}\n-----END PRIVATE KEY-----"]}
        result = sanitize_tool_output("QUERY_ALERT", source)
        self.assertEqual(result["title"], prefix + "[REDACTED]")
        self.assertEqual(result["related_hosts"], ["fixture-host", "[REDACTED]", "[REDACTED]", "[REDACTED]"])
        with self.assertRaisesRegex(ValueError, "Unsupported list item"):
            sanitize_tool_output("QUERY_ALERT", {**source, "related_hosts": [{"secret": SIGNING_KEY}]})


class ModelBudgetChecks(unittest.TestCase):
    def limits(self, **overrides):
        defaults = {"requests": 2, "input_tokens": 10000, "output_tokens": 2048,
                    "timeout": 5, "retries": 0, "max_cost": Decimal("1"),
                    "input_price": Decimal("1"), "output_price": Decimal("5")}
        return Limits(**{**defaults, **overrides})

    def response(self):
        return {"status": "completed", "usage": {"input_tokens": 100, "output_tokens": 100},
                "output": [{"type": "message", "content": [{"type": "output_text",
                            "text": mock_analysis("EVENT-S8-REAL")}]}]}

    def test_request_and_output_budget_are_enforced(self):
        transport = Mock(return_value=self.response())
        result = run("synthetic-model", "synthetic-key", self.limits(requests=1), transport)
        self.assertEqual(result["stop"], "budget_reached")
        self.assertEqual(transport.call_count, 1)
        payload = transport.call_args.args[1]
        self.assertFalse(payload["store"])
        self.assertNotIn("tools", payload)
        self.assertEqual(payload["max_output_tokens"], 1024)

    def test_cost_and_input_limits_fail_before_transport(self):
        with self.assertRaisesRegex(ValueError, "maximum cost"):
            self.limits(max_cost=Decimal("0"))
        transport = Mock()
        result = run("synthetic-model", "synthetic-key", self.limits(input_tokens=10), transport)
        self.assertEqual(result["stop"], "budget_reached")
        transport.assert_not_called()

    def test_transport_or_usage_failure_stops_and_retry_is_bounded(self):
        response = self.response()
        response["usage"]["input_tokens"] = 99999
        transport = Mock(return_value=response)
        result = run("synthetic-model", "synthetic-key", self.limits(retries=2), transport)
        self.assertEqual(result["stop"], "transport_or_output_error")
        transport.assert_called_once()
        retry = Mock(side_effect=HTTPError("https://example.invalid", 429, "test", {}, None))
        result = run("synthetic-model", "synthetic-key", self.limits(retries=2), retry)
        self.assertEqual(result["stop"], "budget_reached")
        self.assertEqual(retry.call_count, 2)


if __name__ == "__main__":
    unittest.main()


import json
import unittest
import tempfile

from pathlib import Path
from datetime import datetime, timedelta, timezone
from unittest.mock import patch, Mock

from telemetry.security_event import SecurityEvent

from storage import (
    event_store,
    alert_manager,
    case_manager,
    audit_store,
    ai_analysis_store
)

from memory import investigation_memory

from soc_pipeline import ingest_telemetry

from investigation.s3_investigation import (
    run_s3_investigation
)

from storage.ai_analysis_store import (
    load_case_analyses
)


BASE_TIME = datetime(
    2026, 11, 10,
    tzinfo=timezone.utc
)


class TestS3EndToEnd(unittest.TestCase):

    def setUp(self):

        temp_dir = tempfile.TemporaryDirectory()

        self.addCleanup(temp_dir.cleanup)

        self.root = Path(temp_dir.name)

        patches = [

            patch.object(
                event_store,
                "EVENT_STORE_PATH",
                self.root / "events.json"
            ),

            patch.object(
                alert_manager,
                "ALERT_STORE_PATH",
                self.root / "alerts.json"
            ),

            patch.object(
                case_manager,
                "CASE_DIR",
                str(self.root / "cases")
            ),

            patch.object(
                audit_store,
                "AUDIT_DIR",
                str(self.root / "audit")
            ),

            patch.object(
                audit_store,
                "AUDIT_FILE",
                str(
                    self.root /
                    "audit" /
                    "audit.jsonl"
                )
            ),

            patch.object(
                investigation_memory,
                "MEMORY_STORE_PATH",
                self.root / "memory.json"
            ),

            patch.object(
                ai_analysis_store,
                "AI_ANALYSIS_DIR",
                self.root / "analyses"
            )
        ]

        for patcher in patches:

            patcher.start()

            self.addCleanup(patcher.stop)

        self.client = Mock(
            side_effect=self.generate_ai_analysis
        )

    def make_events(
        self,
        batch=1,
        user="alice",
        ip="192.0.2.10"
    ):

        events = []

        for index in range(5):

            timestamp = BASE_TIME + timedelta(
                hours=batch,
                seconds=index * 20
            )

            event = SecurityEvent(
                timestamp=timestamp.isoformat(),
                source="windows_security",
                event_type="authentication_failure",
                host="lab-pc",
                src_ip=ip,
                user=user,
                message=(
                    "Authentication failed "
                    "password=synthetic-secret"
                ),
                event_id_source=(
                    f"lab-pc:Security:"
                    f"{batch * 1000 + index}"
                )
            )

            events.append(event)

        return events

    def create_alert(
        self,
        batch=1,
        user="alice",
        ip="192.0.2.10"
    ):

        events = self.make_events(
            batch=batch,
            user=user,
            ip=ip
        )

        result = ingest_telemetry(
            "normalized",
            events=events
        )

        self.assertTrue(result["success"])

        alerts = [

            alert

            for alert in result["created_alerts"]

            if alert["title"] ==
            "Possible Account Brute Force"

            and user in alert.get(
                "related_users", []
            )
        ]

        self.assertTrue(
            alerts,
            "Expected alert was not created."
        )

        return alerts[0]["alert_id"]

    def extract_context(self, user_prompt):

        _, separator, data = user_prompt.partition(
            "INVESTIGATION DATA:\n"
        )

        if not separator:

            raise ValueError(
                "Investigation context not found."
            )

        return json.loads(data)

    def generate_ai_analysis(
        self,
        system_prompt,
        user_prompt
    ):

        context = self.extract_context(
            user_prompt
        )

        events = context["evidence"]["events"]

        evidence_ids = [

            event["event_uid"]

            for event in events
        ]

        historical_insights = [

            {
                "case_id": case["case_id"],
                "statement": (
                    "A related historical case exists."
                )
            }

            for case in context[
                "history"
            ]["related_cases"]
        ]

        analysis = {

            "summary": (
                "Repeated authentication failures."
            ),

            "confirmed_facts": [
                {
                    "statement": (
                        "Authentication failures "
                        "were recorded."
                    ),
                    "evidence_ids": evidence_ids
                }
            ],

            "hypotheses": [
                {
                    "statement": (
                        "Possible brute force activity."
                    ),
                    "confidence": "MEDIUM",
                    "evidence_ids": evidence_ids,
                    "reasoning": (
                        "Multiple authentication "
                        "failures were observed."
                    )
                }
            ],

            "unknowns": [
                "Whether authentication succeeded."
            ],

            "historical_insights": (
                historical_insights
            ),

            "recommended_steps": [
                {
                    "action": (
                        "Review authentication logs."
                    ),
                    "reason": (
                        "Check for successful logins."
                    ),
                    "priority": "HIGH"
                }
            ]
        }

        return json.dumps(analysis)

    def investigate(self, alert_id, **kwargs):

        options = {
            "alert_id": alert_id,
            "ai_client": self.client,
            "use_ai": True,
            "allow_ai_data_transfer": True
        }

        options.update(kwargs)

        return run_s3_investigation(**options)

    def test_complete_pipeline(self):

        alert_id = self.create_alert()

        result = self.investigate(alert_id)

        self.assertTrue(result["success"])
        self.assertTrue(result["s2_success"])
        self.assertTrue(result["s3_success"])

        self.assertEqual(
            result["s3_status"], "COMPLETED"
        )

        records = load_case_analyses(
            result["case_id"]
        )

        self.assertEqual(len(records), 1)

        self.assertEqual(
            records[0]["status"],
            "PENDING_HUMAN_REVIEW"
        )

    def test_sensitive_data_not_sent(self):

        alert_id = self.create_alert()

        result = self.investigate(alert_id)

        self.assertTrue(result["s3_success"])

        prompt = self.client.call_args.kwargs[
            "user_prompt"
        ]

        self.assertNotIn(
            "synthetic-secret",
            prompt
        )

        self.assertIn(
            "[REDACTED]",
            prompt
        )

        self.assertGreater(
            result["data_protection"][
                "redacted_matches"
            ],
            0
        )

    def test_original_evidence_preserved(self):

        alert_id = self.create_alert()

        result = self.investigate(alert_id)

        self.assertTrue(result["s3_success"])

        alert = alert_manager.get_alert(
            alert_id
        )

        event_id = alert["event_ids"][0]

        event = event_store.get_event(
            event_id
        )

        self.assertIn(
            "synthetic-secret",
            event["message"]
        )

    def test_historical_case_integration(self):

        first_alert = self.create_alert(
            batch=1,
            user="alice"
        )

        first = self.investigate(first_alert)

        self.assertTrue(first["s3_success"])

        second_alert = self.create_alert(
            batch=2,
            user="bob"
        )

        second = self.investigate(
            second_alert
        )

        self.assertTrue(second["s3_success"])

        record = second["ai_analysis_record"]

        insights = record["analysis"][
            "historical_insights"
        ]

        historical_ids = [

            item["case_id"]

            for item in insights
        ]

        self.assertIn(
            first["case_id"],
            historical_ids
        )

    def test_data_transfer_disabled(self):

        alert_id = self.create_alert()

        result = self.investigate(
            alert_id,
            allow_ai_data_transfer=False
        )

        self.assertTrue(result["success"])
        self.assertTrue(result["s2_success"])

        self.assertEqual(
            result["s3_error"],
            "AI_DATA_TRANSFER_NOT_ALLOWED"
        )

        self.client.assert_not_called()

        self.assertEqual(
            load_case_analyses(
                result["case_id"]
            ),
            []
        )

    def test_real_audit_record(self):

        alert_id = self.create_alert()

        result = self.investigate(alert_id)

        self.assertTrue(result["s3_success"])

        audit_path = Path(
            audit_store.AUDIT_FILE
        )

        with audit_path.open(
            "r",
            encoding="utf-8"
        ) as file:

            records = [

                json.loads(line)

                for line in file

                if line.strip()
            ]

        completed = [

            record

            for record in records

            if record.get("event_type") ==
            "S3_INVESTIGATION_COMPLETED"

            and record.get("case_id") ==
            result["case_id"]
        ]

        self.assertTrue(completed)

        self.assertNotIn(
            "synthetic-secret",
            json.dumps(completed)
        )

    def test_no_response_execution(self):

        alert_id = self.create_alert()

        result = self.investigate(alert_id)

        self.assertTrue(result["s3_success"])

        self.assertFalse(
            result["response_execution_allowed"]
        )

        case_result = case_manager.load_case(
            result["case_id"]
        )

        self.assertTrue(
            case_result["success"]
        )

        case = case_result["case"]

        self.assertEqual(
            case.get("response_proposals", []),
            []
        )

    def test_fabricated_evidence_rejected(self):

        def invalid_analysis(
            system_prompt,
            user_prompt
        ):

            analysis = json.loads(
                self.generate_ai_analysis(
                    system_prompt,
                    user_prompt
                )
            )

            analysis["confirmed_facts"][0][
                "evidence_ids"
            ] = ["EV-FABRICATED"]

            return json.dumps(analysis)

        self.client.side_effect = invalid_analysis

        alert_id = self.create_alert()

        result = self.investigate(alert_id)

        self.assertTrue(result["success"])

        self.assertFalse(result["s3_success"])

        self.assertEqual(
            result["s3_status"], "REJECTED"
        )

        self.assertEqual(
            load_case_analyses(
                result["case_id"]
            ),
            []
        )

    def test_data_protection_failure(self):

        alert_id = self.create_alert()

        with patch(
            "investigation.s3_investigation."
            "protect_investigation_context",
            side_effect=ValueError(
                "Protection failed"
            )
        ):

            result = self.investigate(
                alert_id
            )

        self.assertTrue(result["success"])

        self.assertFalse(result["s3_success"])

        self.assertEqual(
            result["s3_error"],
            "DATA_PROTECTION_FAILED"
        )

        self.client.assert_not_called()


if __name__ == "__main__":

    unittest.main(verbosity=2)

import json
import os
import unittest
from pathlib import Path
from threading import Thread
from unittest.mock import patch

from gui import analysis_service, data_service, execution_service, investigation_service, timeline_service
from gui.analytics import parse_timestamp
from gui.read_store import collect_warnings, read_audit, read_json
from storage import alert_manager, audit_store, event_store

from tests._s7_fixtures import (
    ALERT, EVENT, RUN, STAMP, IsolatedData, create_analysis, create_case_data,
    create_execution, create_legacy_case, create_plan, create_reliability
)


class StorageContracts(IsolatedData, unittest.TestCase):
    def test_s1_evidence_and_legacy_alert_audit_relationship(self):
        case_id = create_case_data()
        evidence = timeline_service.load_case_evidence(case_id)
        self.assertEqual(
            {event["event_uid"]: event["availability"] for event in evidence},
            {EVENT: "AVAILABLE", "EVENT-MISSING": "MISSING"}
        )
        self.assertNotIn("raw_event", evidence[1])
        titles = {row["title"] for row in timeline_service.load_case_timeline(case_id)}
        self.assertIn("ALERT_CREATED", titles)

    def test_current_alert_event_association_and_plan_are_deduplicated(self):
        case_id = create_case_data()
        create_plan(case_id)
        alert = alert_manager.get_alert(ALERT)
        alert["event_ids"].extend((EVENT, "EVENT-NEW"))
        alert_manager.write_alerts([alert])
        identifiers = [row["event_uid"] for row in timeline_service.load_case_evidence(case_id)]
        self.assertEqual(identifiers, sorted([EVENT, "EVENT-MISSING", "EVENT-NEW", "EVENT-PLAN-ONLY"]))

    def test_v8_case_preserves_evidence_type_and_string_finding(self):
        case_id = create_legacy_case()
        case = investigation_service.get_cases()[0]
        self.assertEqual(case["case_id"], case_id)
        self.assertEqual(case["evidence"][0]["type"], "telemetry")
        self.assertEqual(case["findings"], ["Legacy finding"])
        self.assertNotIn("hidden raw", json.dumps(case))
        self.assertEqual(timeline_service.load_case_evidence(case_id), [])

    def test_s3_report_shape_and_sensitive_summary(self):
        case_id = create_case_data()
        saved = create_analysis(case_id)
        record, = investigation_service.get_ai_records(case_id)
        self.assertEqual(record["analysis_id"], saved["analysis_id"])
        self.assertEqual(record["confirmed_facts"][0]["evidence_ids"], [EVENT])
        self.assertEqual(record["hypotheses"][0]["confidence"], "LOW")
        self.assertEqual(record["recommended_steps"][0]["action"], "Review event")
        self.assertEqual(record["unknowns"], ["No corroboration"])
        self.assertIn("Historical similarity", json.dumps(record["historical_insights"]))
        self.assertNotIn("fixture secret words", json.dumps(record))
        self.assertTrue(record["human_review_required"])
        self.assertFalse(record["response_execution_allowed"])

    def test_s4_tasks_results_and_nested_revisions(self):
        case_id = create_case_data()
        create_plan(case_id)
        tasks = {row["record_type"]: row for row in analysis_service.get_investigation_tasks(case_id)}
        self.assertEqual(tasks["PLANNED_TASK"]["description"], "Review synthetic evidence")
        self.assertEqual(tasks["TASK_RESULT"]["attempt_count"], "2")
        self.assertEqual(tasks["TASK_RESULT"]["error"], "Synthetic task failure")
        revision, = analysis_service.get_plan_revisions(case_id)
        self.assertEqual(revision["actions"], "REOPENED")
        self.assertEqual(revision["changes"][0]["reason"], "Recheck")
        self.assertEqual(revision["changes"][0]["evidence_ids"], [EVENT])
        self.assertEqual(tasks["TASK_RESULT"]["adaptive_changes"][0]["outcome"], "REOPENED")

    def test_s5_reports_rounds_hypotheses_and_checkpoints(self):
        case_id = create_case_data()
        create_reliability(case_id)
        report, = investigation_service.get_reliability_records(case_id)
        self.assertEqual((report["eligible_count"], report["excluded_count"]), (1, 1))
        round_row, = analysis_service.get_correction_history(case_id)
        self.assertEqual(round_row["action_type"], "RECHECK_SOURCE")
        self.assertEqual(round_row["round_number"], "1")
        self.assertNotIn("excluded-synthetic-target", json.dumps(round_row))
        hypothesis, = analysis_service.get_hypothesis_records(case_id)
        self.assertEqual(hypothesis["reasoning"], "One synthetic event")
        self.assertEqual(hypothesis["supporting_evidence_ids"], [EVENT])
        checkpoint, = analysis_service.get_checkpoint_records(case_id)
        self.assertEqual((checkpoint["phase"], checkpoint["round_count"], checkpoint["status"]),
                         ("ROUND_FINISHED", "1", "READY"))

    def test_s6_writer_to_audit_views(self):
        case_id = create_case_data()
        create_plan(case_id)
        result = create_execution(case_id)
        self.assertTrue(result["success"], result)
        request, = execution_service.get_execution_requests()
        self.assertEqual(request["case_id"], case_id)
        self.assertEqual(request["observed_status"], "COMPLETED")
        self.assertEqual(request["execution_result"], "COMPLETED")
        self.assertFalse(request["gui_execution_available"])
        self.assertEqual(execution_service.get_execution_statistics()["execution_finished"], 1)
        exported = json.dumps(request)
        self.assertNotIn("request_fingerprint", exported)
        self.assertNotIn("requested_by", exported)
        self.assertNotIn("scope_json", exported)

    def test_s6_distinguishes_rejection_and_preparation_from_completion(self):
        for request_id, event_type in (
            ("REQ-1", "S6_REQUEST_REJECTED"), ("REQ-2", "S6_REQUEST_PREPARED"),
            ("REQ-3", "S6_AUTHORIZATION_DENIED"), ("REQ-4", "S6_REQUEST_CONSUMED")
        ):
            audit_store.write_audit_event(event_type, {"request_id": request_id}, "CASE-S7")
        values = {row["request_id"]: row for row in execution_service.get_execution_requests()}
        self.assertEqual(
            [values[f"REQ-{i}"]["observed_status"] for i in range(1, 5)],
            ["REQUEST_REJECTED", "PREPARED_EVENT", "AUTHORIZATION_DENIED", "CONSUMED"]
        )
        self.assertTrue(all(not row["execution_result"] for row in values.values()))
        self.assertFalse((self.data / "execution_requests.db").exists())

    def test_mixed_timezones_extremes_and_naive_dates(self):
        self.assertIsNone(parse_timestamp("0001-01-01T00:00:00+01:00"))
        self.assertIsNone(parse_timestamp("2026-01-01T00:00:00"))
        self.data.mkdir()
        event_store.EVENT_STORE_PATH.write_text(json.dumps([
            {"event_uid": "E-first", "timestamp": "2026-01-01T10:00:00+10:00"},
            {"event_uid": "E-last", "timestamp": "2026-01-01T02:00:00Z"},
            {"event_uid": "E-bad", "timestamp": "0001-01-01T00:00:00+01:00"},
        ]))
        with collect_warnings() as warnings:
            self.assertEqual([e["event_uid"] for e in data_service.get_security_events()],
                             ["E-last", "E-first", "E-bad"])
        self.assertTrue(any("Invalid timestamps" in warning for warning in warnings))


class StorageResilience(IsolatedData, unittest.TestCase):
    def test_nonexistent_data_has_no_side_effects(self):
        with collect_warnings() as warnings:
            self.assertEqual(data_service.get_security_events(), [])
            self.assertEqual(investigation_service.get_audit_records(), [])
            self.assertEqual(investigation_service.get_cases(), [])
        self.assertIn("Events: store not present", warnings)
        self.assertFalse(self.data.exists())

    def test_malformed_rows_and_missing_store_are_reported(self):
        case_id = create_case_data()
        event_store.EVENT_STORE_PATH.write_text(json.dumps([42, {"event_uid": EVENT, "timestamp": STAMP}]))
        with collect_warnings() as warnings:
            rows = {row["event_uid"]: row for row in timeline_service.load_case_evidence(case_id)}
        self.assertEqual(rows[EVENT]["availability"], "AVAILABLE")
        self.assertEqual(rows["EVENT-MISSING"]["availability"], "UNVERIFIED")
        self.assertIn("Events: malformed records omitted", warnings)
        event_store.EVENT_STORE_PATH.unlink()
        rows = timeline_service.load_case_evidence(case_id)
        self.assertTrue(all(row["availability"] == "UNVERIFIED" for row in rows))

    def test_corrupt_event_store_preserves_alerts_and_recovers(self):
        case_id = create_case_data()
        real_data = event_store.EVENT_STORE_PATH.read_text()
        event_store.EVENT_STORE_PATH.write_text("[")
        with collect_warnings() as warnings:
            alerts, (events, complete) = data_service.load_alert_snapshot()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(events, {})
        self.assertFalse(complete)
        self.assertTrue(warnings)
        event_store.EVENT_STORE_PATH.write_text(real_data)
        recovered = {row["event_uid"]: row["availability"] for row in timeline_service.load_case_evidence(case_id)}
        self.assertEqual(recovered, {EVENT: "AVAILABLE", "EVENT-MISSING": "MISSING"})

    def test_concurrent_json_partial_write_is_retried(self):
        self.data.mkdir()
        path = self.data / "events.json"
        path.write_text("[")
        worker = Thread(target=lambda: path.write_text("[{}]"))
        with patch("gui.read_store.sleep", side_effect=lambda _: (worker.start(), worker.join())):
            self.assertEqual(read_json(path), [{}])

    def test_concurrent_audit_append_is_deferred_to_next_snapshot(self):
        path = Path(audit_store.AUDIT_FILE)
        audit_store.write_audit_event("EVENT_ONE", {})
        stream = read_audit(path)
        self.assertEqual(next(stream)["event_type"], "EVENT_ONE")
        try:
            worker = Thread(target=lambda: audit_store.write_audit_event("EVENT_TWO", {}))
            worker.start()
            worker.join()
            self.assertEqual(list(stream), [])
        finally:
            stream.close()
        self.assertEqual([row["event_type"] for row in investigation_service.get_audit_records()],
                         ["EVENT_TWO", "EVENT_ONE"])

    def test_bad_audit_middle_and_incomplete_tail_preserve_good_records(self):
        path = Path(audit_store.AUDIT_FILE)
        audit_store.write_audit_event("EVENT_ONE", {})
        with path.open("a") as file:
            file.write("{bad}\n")
        audit_store.write_audit_event("EVENT_TWO", {})
        with path.open("a") as file:
            file.write('{"event_type": "EVENT_TAIL"}')
        with collect_warnings() as warnings:
            records = investigation_service.get_audit_records()
        self.assertEqual(len(records), 2)
        self.assertEqual(warnings, {"Audit: malformed records omitted", "Audit: incomplete tail"})

    def test_audit_oversized_line_crossing_block_keeps_neighbour_records(self):
        path = Path(audit_store.AUDIT_FILE)
        audit_store.write_audit_event("EVENT_ONE", {})
        with path.open("ab") as file:
            file.write(b"x" * (2 * 1024 * 1024) + b"\n")
        audit_store.write_audit_event("EVENT_TWO", {})
        with collect_warnings() as warnings:
            records = investigation_service.get_audit_records()
        self.assertEqual({row["event_type"] for row in records}, {"EVENT_ONE", "EVENT_TWO"})
        self.assertIn("Audit: oversized line omitted", warnings)

    def test_malformed_case_and_unknown_analysis_version_do_not_hide_good_records(self):
        case_id = create_case_data()
        latest = create_analysis(case_id)
        case_paths = self.data / "cases"
        (case_paths / "CASE-BAD.json").write_text("[invalid")
        directory = self.data / "ai_analyses" / case_id
        (directory / "UNSUPPORTED.json").write_text(json.dumps({
            **latest, "analysis_id": "UNSUPPORTED", "store_version": "99"
        }))
        with collect_warnings() as warnings:
            self.assertEqual(investigation_service.get_case_ids(), [case_id])
            self.assertEqual(len(investigation_service.get_ai_records(case_id)), 1)
        self.assertIn("AI analyses: unsupported store version", warnings)
        self.assertIn("Cases: unreadable or malformed records omitted", warnings)

    def test_malformed_case_status_does_not_hide_valid_metrics(self):
        case_id = create_case_data()
        path = self.data / "cases" / "CASE-BAD.json"
        path.write_text(json.dumps({"case_id": "CASE-BAD", "status": []}))
        with collect_warnings() as warnings:
            self.assertEqual(investigation_service.get_case_metrics(), {"cases": 1})
        self.assertIn("Cases: invalid status excluded from overview", warnings)
        self.assertIn(case_id, investigation_service.get_case_ids())

    def test_tampered_reliability_run_and_security_flags_are_omitted(self):
        case_id = create_case_data()
        original = create_reliability(case_id)
        folder = self.data / "reliability_reports" / case_id / RUN
        (folder / "TAMPERED.json").write_text(json.dumps({
            **original, "record_id": "TAMPERED", "payload": {
                **original["payload"], "response_execution_allowed": True
            }
        }))
        with collect_warnings() as warnings:
            self.assertEqual(len(investigation_service.get_reliability_records(case_id)), 1)
        self.assertIn("Reliability: inconsistent identity or security flags", warnings)

    def test_symbolic_link_hard_link_and_outside_path_are_rejected(self):
        outside = self.root / "outside.json"
        outside.write_text("[]")
        self.data.mkdir()
        path = self.data / "events.json"
        if os.name == "nt":
            self.skipTest("Windows reparse-point test requires native permissions")
        path.symlink_to(outside)
        with self.assertRaises(OSError):
            read_json(path)
        path.unlink()
        os.link(outside, path)
        with self.assertRaises(ValueError):
            read_json(path)
        with self.assertRaises(ValueError):
            read_json(outside)

    def test_invalid_event_reference_cannot_conflate_identifiers(self):
        self.data.mkdir()
        event_store.EVENT_STORE_PATH.write_text(json.dumps([
            {"event_uid": "EV\n-IDENTITY"}, {"event_uid": "EV-IDENTITY"}
        ]))
        alert_manager.ALERT_STORE_PATH.write_text(json.dumps([
            {"alert_id": ALERT, "event_ids": ["EV\n-IDENTITY"]}
        ]))
        alerts, (events, complete) = data_service.load_alert_snapshot()
        self.assertEqual(set(events), {"EV-IDENTITY"})
        self.assertFalse(complete)
        self.assertEqual(data_service.get_related_events(alerts[0], events), [])

    def test_historical_numeric_severity_and_non_path_event_keys(self):
        self.data.mkdir()
        event_store.EVENT_STORE_PATH.write_text(json.dumps([
            {"event_uid": "sensor:host/42", "severity": 8}
        ]))
        alert_manager.ALERT_STORE_PATH.write_text(json.dumps([
            {"alert_id": ALERT, "event_ids": ["sensor:host/42"]}
        ]))
        alerts, (events, complete) = data_service.load_alert_snapshot()
        event, = data_service.get_related_events(alerts[0], events)
        self.assertTrue(complete)
        self.assertEqual(event["event_uid"], "sensor:host/42")
        self.assertEqual(event["severity"], "HIGH")

    def test_projection_uses_only_allowed_fields_and_redacts_patterns(self):
        value = 'Authorization: Bearer fixture-token; password="fixture literal phrase"; api_key=fixture-key'
        display = data_service.sanitize_display_value(value)
        self.assertNotIn("fixture", display)
        self.assertEqual(display.count("[REDACTED]"), 3)
        self.assertNotIn("fixture", data_service.sanitize_display_value(
            "-----BEGIN PRIVATE KEY-----\nfixture\n-----END PRIVATE KEY-----"
        ))
        audit_store.write_audit_event("S6_AUTHORIZATION_DENIED", {
            "reason": "token=fixture-reason",
            "request_fingerprint": "fixture-fingerprint",
            "request_id": "REQ-FIXTURE",
            "scope": {"data": "fixture-scope"}
        }, "CASE-FIXTURE")
        record, = investigation_service.get_audit_records()
        self.assertEqual(record["details"], {"reason": "token=[REDACTED]", "request_id": "REQ-FIXTURE"})

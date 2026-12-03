
import unittest
import tempfile
import json

from pathlib import Path
from unittest.mock import patch

from memory import investigation_memory as memory


class TestS21MemoryStore(unittest.TestCase):

    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)

        self.memory_path = (
            Path(temp_dir.name) / "memory.json"
        )

        patcher = patch.object(
            memory,
            "MEMORY_STORE_PATH",
            self.memory_path
        )

        patcher.start()
        self.addCleanup(patcher.stop)

    def make_record(self, case_id="CASE-001"):
        return memory.build_memory_record(
            case_id=case_id,
            alert_id="ALERT-001",
            summary={
                "title": "Brute Force",
                "severity": "HIGH",
                "related_ips": ["192.0.2.10"],
                "related_users": ["alice"],
                "related_hosts": ["PC-01"],
                "event_types": [
                    "authentication_failure"
                ]
            },
            findings=[
                {"description": "Failed login attempts"}
            ],
            evidence_ids=["EV-001"]
        )

    def test_01_empty_memory(self):
        self.assertEqual(
            memory.load_memories(), []
        )

    def test_02_save_memory(self):
        record = self.make_record()

        self.assertTrue(
            memory.save_memory(record)
        )

        self.assertTrue(
            self.memory_path.exists()
        )

    def test_03_read_memory(self):
        record = self.make_record()
        memory.save_memory(record)

        self.assertEqual(
            memory.get_memory("CASE-001"),
            record
        )

    def test_04_duplicate_case(self):
        record = self.make_record()

        self.assertTrue(memory.save_memory(record))
        self.assertFalse(memory.save_memory(record))

        self.assertEqual(
            len(memory.load_memories()), 1
        )

    def test_05_multiple_cases(self):
        memory.save_memory(
            self.make_record("CASE-001")
        )

        memory.save_memory(
            self.make_record("CASE-002")
        )

        self.assertEqual(
            len(memory.list_memories()), 2
        )

    def test_06_missing_case(self):
        self.assertIsNone(
            memory.get_memory("CASE-MISSING")
        )

    def test_07_normalise_values(self):
        result = memory.normalise_values([
            "alice",
            " alice ",
            None,
            "",
            "bob",
            "bob"
        ])

        self.assertEqual(
            result, ["alice", "bob"]
        )

    def test_08_invalid_case_id(self):
        with self.assertRaises(ValueError):
            self.make_record("")

    def test_09_invalid_summary(self):
        with self.assertRaises(TypeError):
            memory.build_memory_record(
                case_id="CASE-001",
                alert_id="ALERT-001",
                summary="invalid"
            )

    def test_10_invalid_json_structure(self):
        self.memory_path.write_text(
            json.dumps({"invalid": True}),
            encoding="utf-8"
        )

        with self.assertRaises(ValueError):
            memory.load_memories()

    def test_11_corrupted_json(self):
        self.memory_path.write_text(
            "{invalid json",
            encoding="utf-8"
        )

        with self.assertRaises(json.JSONDecodeError):
            memory.load_memories()

    def test_12_temporary_file_removed(self):
        memory.save_memory(
            self.make_record()
        )

        temp_path = self.memory_path.with_suffix(
            ".tmp"
        )

        self.assertFalse(temp_path.exists())

        self.assertTrue(
            self.memory_path.exists()
        )


if __name__ == "__main__":
    unittest.main()

"""AISOC 2.0 S1 integration tests. Run: python -m unittest tests.test_s1 -v

Tests isolate filesystem data via a temporary working directory and do not
use network, OpenAI, or any response execution tools.
"""
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from telemetry.security_event import SecurityEvent
from storage import event_store, alert_manager, audit_store, case_manager
from detection.pipeline import process_events
from detection.correlation_engine import detect_brute_force, detect_password_spraying
from telemetry.adapters.windows_event import load_windows_events
from telemetry.adapters.suricata import load_suricata_events
from investigation.alert_investigation import run_alert_investigation
from soc_pipeline import ingest_telemetry, investigate_soc_alert

BASE = datetime(2026, 11, 10, 0, 0, tzinfo=timezone.utc)


def auth_event(i, user='alice', ip='192.0.2.10', seconds=None):
    t = BASE + timedelta(seconds=i * 20 if seconds is None else seconds)
    return SecurityEvent(timestamp=t.isoformat(), source='windows_security',
                         event_type='authentication_failure', host='lab-pc',
                         src_ip=ip, user=user,
                         event_id_source=f'lab-pc:Security:{i + 100}')


def windows_xml(provider, event_id, record_id, data):
    fields = ''.join(f'<Data Name="{key}">{value}</Data>' for key, value in data.items())
    return (f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            f'<System><Provider Name="{provider}"/><EventID>{event_id}</EventID>'
            f'<TimeCreated SystemTime="2026-11-10T00:00:00Z"/>'
            f'<Computer>lab-pc</Computer><Channel>Security</Channel>'
            f'<EventRecordID>{record_id}</EventRecordID></System>'
            f'<EventData>{fields}</EventData></Event>')


class S1Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.patches = [
            patch.object(event_store, 'EVENT_STORE_PATH', root / 'events.json'),
            patch.object(alert_manager, 'ALERT_STORE_PATH', root / 'alerts.json'),
            patch.object(audit_store, 'AUDIT_DIR', str(root / 'audit')),
            patch.object(audit_store, 'AUDIT_FILE', str(root / 'audit' / 'audit.jsonl')),
            patch.object(case_manager, 'CASE_DIR', str(root / 'cases')),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)
        self.root = root

    def write(self, name, content):
        path = self.root / name
        path.write_text(content, encoding='utf-8')
        return path

    def test_01_brute_force_creates_alert_and_audit(self):
        result = process_events([auth_event(i) for i in range(5)])
        self.assertEqual(result['saved_events'], 5)
        self.assertTrue(any(a['title'] == 'Possible Account Brute Force'
                            for a in result['created_alerts']))
        self.assertTrue(any(e['event_type'] == 'ALERT_CREATED'
                            for e in audit_store.read_audit_event()))

    def test_02_same_events_are_not_stored_twice(self):
        events = [auth_event(i) for i in range(5)]
        process_events(events)
        second = process_events(events)
        self.assertEqual(second['saved_events'], 0)
        self.assertEqual(len(event_store.load_events()), 5)

    def test_03_reimported_events_keep_valid_alert_references(self):
        original = [auth_event(i) for i in range(5)]
        process_events(original)
        reimported = [auth_event(i) for i in range(5)]
        process_events(reimported)
        for alert in alert_manager.load_alerts():
            for uid in alert.get('event_ids', []):
                self.assertIsNotNone(event_store.get_event(uid),
                    f'Alert {alert["alert_id"]} references missing event {uid}')

    def test_04_password_spraying(self):
        events = [auth_event(i, user=f'user{i}') for i in range(5)]
        result = process_events(events)
        self.assertTrue(any(a['title'] == 'Possible Password Spraying'
                            for a in result['created_alerts']))

    def test_05_invalid_timestamps_are_not_correlated(self):
        events = [auth_event(i).to_dict() for i in range(5)]
        for e in events:
            e['timestamp'] = 'invalid-time'
        self.assertEqual(detect_brute_force(events), [])
        self.assertEqual(detect_password_spraying(events), [])

    def test_06_brute_force_requires_actual_five_minute_window(self):
        # Five failures 4 minutes apart must NOT meet 5 failures in 5 minutes.
        events = [auth_event(i, seconds=i * 240).to_dict() for i in range(5)]
        self.assertEqual(detect_brute_force(events), [])

    def test_07_invalid_status_and_closed_blocked(self):
        process_events([auth_event(i) for i in range(5)])
        alert_id = alert_manager.load_alerts()[0]['alert_id']
        with self.assertRaises((ValueError, PermissionError)):
            alert_manager.update_alert_status(alert_id, 'INVALID')
        with self.assertRaises((ValueError, PermissionError)):
            alert_manager.update_alert_status(alert_id, 'CLOSED')

    def test_08_windows_security_xml(self):
        xml = windows_xml('Microsoft-Windows-Security-Auditing', 4625, 101,
                          {'TargetUserName': 'alice', 'IpAddress': '192.0.2.10'})
        events = load_windows_events(self.write('security.xml', xml))
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, 'authentication_failure')
        self.assertEqual(events[0].user, 'alice')
        self.assertEqual(events[0].src_ip, '192.0.2.10')

    def test_09_sysmon_process_xml(self):
        xml = windows_xml('Microsoft-Windows-Sysmon', 1, 102,
                          {'Image': r'C:\Windows\System32\cmd.exe', 'ProcessId': '1234'})
        events = load_windows_events(self.write('sysmon.xml', xml))
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, 'process_creation')
        self.assertEqual(events[0].process_id, 1234)

    def test_10_suricata_alert_flow_dns(self):
        base = {'timestamp': '2026-11-10T00:00:00Z', 'src_ip': '192.0.2.10',
                'dest_ip': '198.51.100.5', 'proto': 'TCP'}
        records = [
            {**base, 'event_type': 'alert', 'alert': {'signature': 'Lab test', 'severity': 2, 'signature_id': 99}},
            {**base, 'event_type': 'flow', 'flow_id': 123},
            {**base, 'event_type': 'dns', 'dns': {'rrname': 'example.test'}}
        ]
        path = self.write('eve.json', '\n'.join(json.dumps(x) for x in records))
        events = load_suricata_events(path)
        self.assertEqual([e.event_type for e in events],
                         ['network_alert', 'network_flow', 'dns_query'])
        self.assertEqual(events[0].severity, 'HIGH')

    def test_11_bad_eve_json_reports_line(self):
        path = self.write('bad.json', '{}\nnot-json\n')
        with self.assertRaisesRegex(ValueError, 'line 2'):
            load_suricata_events(path)

    def test_12_alert_investigation_persists_case_and_audit(self):
        result = process_events([auth_event(i) for i in range(5)])
        alert_id = result['created_alerts'][0]['alert_id']
        investigation = run_alert_investigation(alert_id, use_ai=False)
        self.assertTrue(investigation['success'])
        self.assertEqual(investigation['summary']['event_count'], 5)
        case_id = investigation['case_id']
        self.assertTrue(case_manager.load_case(case_id)['success'])
        audit = audit_store.get_case_audit_events(case_id)
        self.assertTrue(any(x['event_type'] == 'ALERT_INVESTIGATION_COMPLETED' for x in audit))

    def test_13_missing_alert_fails_safely(self):
        result = investigate_soc_alert('AISOC-NOT-FOUND', use_ai=False)
        self.assertFalse(result['success'])

    def test_14_suricata_end_to_end_evidence_references(self):
        record = {'timestamp': '2026-11-10T00:00:00Z', 'event_type': 'alert',
                  'src_ip': '192.0.2.10', 'dest_ip': '198.51.100.5',
                  'alert': {'signature': 'Lab IDS Alert', 'severity': 2, 'signature_id': 99}}
        path = self.write('suricata.json', json.dumps(record) + '\n')
        first = ingest_telemetry('suricata', file_path=path)
        self.assertTrue(first['success'])
        self.assertTrue(first['created_alerts'])
        alert_id = first['created_alerts'][0]['alert_id']
        second = ingest_telemetry('suricata', file_path=path)
        self.assertEqual(second['saved_events'], 0)
        for alert in alert_manager.load_alerts():
            for uid in alert.get('event_ids', []):
                self.assertIsNotNone(event_store.get_event(uid),
                    f'Orphan evidence reference in {alert["alert_id"]}')
        investigation = investigate_soc_alert(alert_id, use_ai=False)
        self.assertTrue(investigation['success'])

    def test_15_normalized_ingestion(self):
        result = ingest_telemetry('normalized', events=[auth_event(i) for i in range(5)])
        self.assertTrue(result['success'])
        self.assertEqual(result['saved_events'], 5)

    def test_16_invalid_normalized_input(self):
        with self.assertRaises(TypeError):
            ingest_telemetry('normalized', events=[{'event_type': 'fake'}])


if __name__ == '__main__':
    unittest.main(verbosity=2)

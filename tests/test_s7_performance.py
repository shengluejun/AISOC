import unittest

from tests.benchmark_s7 import run_benchmark


class DesktopPerformance(unittest.TestCase):
    def test_large_snapshot_remains_searchable_and_paged(self):
        measurements = run_benchmark(10_000, 2)
        # A watchdog for gross regressions. Deployment budgets depend on hardware.
        self.assertLess(measurements["refresh_p95_ms"], 10_000)
        self.assertLess(measurements["search_p95_ms"], 10_000)
        self.assertLess(measurements["close_ms"], 500)

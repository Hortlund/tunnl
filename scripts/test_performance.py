import unittest

from check_performance import BUDGETS, check


class PerformanceTests(unittest.TestCase):
    def results(self, bad_samples=0, latency=1000, allocated=200, allocations=20):
        rows = ["PASS"]
        for name in BUDGETS:
            for i in range(3):
                ns, size, count = (latency, allocated, allocations) if i < bad_samples else (1000, 200, 20)
                rows.append(f"BenchmarkRelay/{name}-2   2000   {ns} ns/op    5.42 MB/s   {size} B/op   {count} allocs/op")
        return rows

    def test_one_outlier(self):
        self.assertIn("quic/ws1k: 1,000 ns/op", check(self.results(1, latency=50_000_000)))

    def test_invalid_runs(self):
        rows = self.results()
        for invalid in [[], rows[1:], rows[:-1], rows + rows, rows + ["BenchmarkRelay/unexpected"]]:
            with self.assertRaises(ValueError):
                check(invalid)

    def test_each_budget(self):
        for metric, unit in [("latency", "ns/op"), ("allocated", "B/op"), ("allocations", "allocs/op")]:
            with self.assertRaisesRegex(ValueError, unit):
                check(self.results(2, **{metric: 50_000_000}))

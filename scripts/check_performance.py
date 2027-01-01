"""Check three Go benchmark samples per relay workload against release budgets."""

import re
import statistics
import sys
from pathlib import Path

# Median limits on ns/op, allocated bytes/op, allocations/op. See docs/performance.md.
BUDGETS = {
    "quic/post1k": (1_500_000, 120_000, 540),
    "quic/post256k": (15_000_000, 2_500_000, 8_000),
    "quic/ws1k": (650_000, 17_000, 85),
    "tcp/post1k": (1_500_000, 160_000, 500),
    "tcp/post256k": (8_000_000, 2_300_000, 1_000),
    "tcp/ws1k": (650_000, 16_000, 55),
}
UNITS = ("ns/op", "B/op", "allocs/op")
SAMPLE = re.compile(
    r"BenchmarkRelay/(\w+/\w+)-2\s+[1-9]\d*\s+(\d+(?:\.\d+)?) ns/op"
    r"\s+[\d.]+ MB/s\s+(\d+) B/op\s+(\d+) allocs/op"
)


def check(lines):
    samples = {name: [] for name in BUDGETS}
    passed = False
    for line in lines:
        if line.strip() == "PASS":
            passed = True
        if not line.startswith("BenchmarkRelay/"):
            continue
        match = SAMPLE.fullmatch(line.strip())
        if not match or match[1] not in samples:
            raise ValueError(f"unrecognized benchmark result: {line.strip()}")
        values = tuple(map(float, match.groups()[1:]))
        if min(values) <= 0:
            raise ValueError(f"invalid sample for {match[1]}")
        samples[match[1]].append(values)
    if not passed or any(len(rows) != 3 for rows in samples.values()):
        raise ValueError("need a passing run with exactly three samples per workload")
    report = []
    failures = []
    for name, rows in samples.items():
        medians = map(statistics.median, zip(*rows))
        fields = []
        for median, limit, unit in zip(medians, BUDGETS[name], UNITS):
            fields.append(f"{median:,.0f} {unit}")
            if median > limit:
                failures.append(f"{name} exceeded {limit:,} {unit} (median {median:,.0f})")
        report.append(f"{name}: " + ", ".join(fields))
    if failures:
        raise ValueError("\n".join(failures))
    return "\n".join(report)


if __name__ == "__main__":
    try:
        print(check(Path(sys.argv[1]).read_text().splitlines()))
    except ValueError as error:
        sys.exit(str(error))

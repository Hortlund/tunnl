"""Bounded throughput and latency sample for a disposable relay canary."""
import argparse
from collections import Counter
import concurrent.futures
import http.client
import json
import math
import time
from urllib.parse import urlsplit


def run(url, duration, workers, rate):
    constructor = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
    started = time.monotonic()
    stop = started + duration

    def worker(index):
        timing = Counter()
        outcomes = Counter()
        received = 0
        # Spread workers across a second. Never catch up by bursting.
        scheduled = started + index / rate
        while scheduled < stop:
            time.sleep(max(0, scheduled - time.monotonic()))
            tick = time.monotonic()
            if tick >= stop:
                break
            conn = constructor(url.hostname, url.port, timeout=10)
            try:
                conn.request("GET", url.path or "/", headers={"User-Agent": "tunnl-soak/1"})
                response = conn.getresponse()
                block = response.read(1024 * 1024 + 1)
                received += len(block)
                if len(block) > 1024 * 1024:
                    outcomes["oversize"] += 1
                elif response.length and response.length > 0:
                    outcomes["truncated"] += 1
                else:
                    outcomes[str(response.status)] += 1
            except (OSError, http.client.HTTPException):
                outcomes["transport_error"] += 1
            finally:
                conn.close()
            finished = time.monotonic()
            timing[math.ceil(1000 * (finished - tick))] += 1
            scheduled = max(finished, tick + workers / rate)
        return timing, outcomes, received

    times = Counter()
    codes = Counter()
    size = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for timing, responses, received in pool.map(worker, range(workers)):
            times.update(timing)
            codes.update(responses)
            size += received

    total = sum(codes.values())
    elapsed = time.monotonic() - started
    percentile = math.ceil(total * 0.95)
    accumulated = 0
    p95 = 0
    for p95 in sorted(times):
        accumulated += times[p95]
        if accumulated >= percentile:
            break
    return {"requests": total, "elapsed_s": round(elapsed, 2),
            "rps": round(total / max(duration, elapsed), 2), "p95_ms": p95,
            "payload_bytes": size, "outcomes": codes}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("--confirm-host", required=True, help="host you operate and authorize for this test")
    parser.add_argument("--rate", type=int, default=2)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--max-p95-ms", type=int, default=2000)
    args = parser.parse_args()
    url = urlsplit(args.url)
    if url.hostname != args.confirm_host or url.username is not None or url.query or url.fragment:
        parser.error("use the confirmed canary host without credentials, query or fragment")
    if url.scheme != "https" and not (url.scheme == "http" and url.hostname in ("localhost", "127.0.0.1", "::1")):
        parser.error("use HTTPS outside loopback")
    if not (1 <= args.workers <= 16 and 1 <= args.rate <= 100 and 1 <= args.seconds <= 86400):
        parser.error("use 1–16 workers, 1–100 requests/s and 1–86400 seconds")
    result = run(url, args.seconds, args.workers, args.rate)
    print(json.dumps(result, sort_keys=True))
    if (result["requests"] < 0.95 * args.seconds * args.rate or
            result["outcomes"]["200"] != result["requests"] or result["p95_ms"] > args.max_p95_ms):
        raise SystemExit(1)


if __name__ == "__main__":
    main()

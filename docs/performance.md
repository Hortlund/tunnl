# Relay performance and stability

[Relay performance](../.github/workflows/performance.yml) runs benchmarks, a Chromium preview and a 30-second load test on pull requests and pushes to main or release branches. Monday runs and manual dispatches extend the load test to 15 minutes. The `relay-performance` artifact retains the commit, toolchain, host information, raw results, load summary and benchmark medians for 14 days.

All traffic stays on loopback. The client, relay, local origin and HTTP load generator share one Go process. This measures the complete forwarding path, including copies and allocations made by the test clients. Each run uses disposable certificates, names, credentials and SQLite storage.

## Benchmarks

Run from the repository root with the Go toolchain specified by `go.mod` and Python 3.

```bash
set -eo pipefail
results=$(mktemp)
GOMAXPROCS=2 go test -mod=readonly -run '^$' -bench '^BenchmarkRelay$' \
  -count 3 -benchtime 1s ./integration | tee "$results"
python3 scripts/check_performance.py "$results"
```

Each operation sends a payload and verifies its echo. POST uses a warm HTTPS connection with HTTP/2. WSS uses a persistent WebSocket. The Go throughput column counts the payload once. The medians below are a starting point for comparisons on Go 1.27.5, Apple M4 Pro, with two Go scheduler threads. Linux ran inside an Ubuntu 24.04 ARM64 container on the same host.

| Transport | Operation | macOS µs/op | Linux µs/op | Linux bytes allocated/op | Linux allocs/op |
|---|---|---:|---:|---:|---:|
| QUIC | POST 1 KiB | 159 | 213 | 75,020 | 351 |
| QUIC | POST 256 KiB | 2,333 | 1,715 | 1,523,600 | 2,555 |
| QUIC | WSS 1 KiB | 94 | 66 | 10,364 | 43 |
| TCP | POST 1 KiB | 171 | 231 | 107,448 | 328 |
| TCP | POST 256 KiB | 874 | 1,148 | 1,467,491 | 610 |
| TCP | WSS 1 KiB | 82 | 65 | 10,025 | 33 |

[The checker](../scripts/check_performance.py) requires exactly three passing samples for each case and checks the median of each metric. Time budgets allow for CPU contention on shared runners. Allocation limits are tighter because they vary less with CPU speed. Investigate regressions by repeating the same command on the base and candidate commits on the same idle host. Record both results and the reason for any threshold changes in the PR.

## Sustained traffic and reconnects

```bash
GOMAXPROCS=2 TUNNL_SOAK=15m go test -mod=readonly -count 1 -v \
  -timeout 20m -run '^TestRelaySoak$' ./integration
```

Use a duration of at least 20 seconds and allow extra time for setup and the final cycle. Four HTTP workers continuously post 1 KiB bodies while a live WSS connection echoes messages. Every five seconds the workers drain, the client disconnects and the test checks that the socket closes and the preview returns 404. The next cycle reconnects the same name over the other transport.

Each cycle reports HTTP requests per second, latency percentiles in 100 µs buckets, post-GC live heap, goroutines and the total size of database files including the WAL. Errors, corrupt echoes, idle workers and failed disconnects fail the run. After warming up both transports, growth above 64 MiB of live heap or 64 goroutines also fails it. Review trends across the full run for slower leaks.

An initial two-minute macOS run completed 1,466,498 requests with zero errors across 24 sessions. Per-cycle p99 was at most 1.9 ms. After teardown each sample had at most 21 goroutines and 1.7 MB of live heap. Database files grew from 230,536 to 325,296 bytes between the first and last sample. These figures describe a synthetic local workload with a shared token.

## Full-day stability rehearsal

Run `make stability` for a 30-second local check. Run `make stability-24h` for one continuous day on a dedicated host. To choose another duration and persist results in a new directory, run the following from the same reviewed checkout.

```sh
python3 scripts/stability.py --seconds 86400 --output .data/soak-day-1
```

Keep the host awake and the working tree unchanged. The command keeps one process, relay, SQLite database and test certificate throughout. The test-only certificate lasts through the final reconnect. The runner defaults to two scheduler threads and uses four HTTP workers. Plan for sustained use of both cores. No customer data or external relay is involved.

The runner prints the evidence directory. Keep `environment.json` and `soak.log` even on failure. A passing run also writes `report.json` after checking the cycle sequence, elapsed duration and request counts. The report includes commit, tracked edits, toolchain, timestamps, peak sampled live heap, goroutines, database size and throughput. Capture host CPU, memory and disk separately for capacity planning.

For hosted CI, manually dispatch [Extended relay stability](../.github/workflows/stability.yml) with `workload=24h`. The default is a two-minute rehearsal. The long option consumes six sequential four-hour jobs. Each starts a new process and stores a separate artifact for 30 days. Require all six reports for the same commit before recording 24 hours of aggregate coverage. Use the single local run for day-long leak detection. Neither exercise replaces a staging test with realistic traffic and network limits.

## Browser preview and account lifecycle

Use Node 24 and Chrome or Chromium. Adjust the browser path for your system. The test only trusts the disposable relay certificate key in its own browser process.

```bash
fixture=$(mktemp -d)
npm install --prefix "$fixture" --ignore-scripts --no-save playwright@1.66.1 vite@8.4.2
NODE_PATH="$fixture/node_modules" TUNNL_SMOKE_CHROMIUM="$(command -v google-chrome)" \
  TUNNL_VITE=1 go test -mod=readonly -v -count 1 -timeout 2m \
  -run '^TestVitePreview$' ./integration
```

The test opens a Vite app over HTTPS and edits a module. It checks the public WSS handshake and verifies the edit arrived without a full reload. It leaves the tab open, interrupts QUIC and reconnects the client with UDP packets going to a silent socket. After Vite reconnects over the automatic TCP fallback, a second edit must also hot reload.

The ordinary integration suite includes an HTTPS OIDC test provider. To isolate account, permission and quota behavior, run

```bash
go test -mod=readonly -race -v -count 1 -run '^Test(AccountLifecycle|AccountSuspensionClosesLiveTunnel|VisitorPolicyAndMonthlyQuota)$' ./integration
```

The lifecycle test signs in through the portal, reserves a name and verifies live HTTPS and WSS traffic. It verifies disconnection and rejects reconnects on both transports after device revocation, expiry, primary token revocation and account deletion. One short-lived device is inserted through the store for second-level expiry. The remaining credentials are issued through portal forms.

## Staging load and production health

Run an external [canary sampler](../deploy/ops/soak.py) from a second machine against a dedicated test tenant. Replace both example hosts with domains you operate. Start with a small fixed response and a rate below the account limit. Agree on a p95 threshold and transfer budget before increasing load.

```bash
curl -fsS --max-time 5 https://status.example.org/_tunnl/ready
python3 deploy/ops/soak.py https://canary.example.org/health \
  --confirm-host canary.example.org --rate 2 --workers 4 \
  --seconds 60 --max-p95-ms 500
```

The status host checks the relay and SQLite. A canary tunnel checks the path through a live client to its origin. Keep a low-rate probe on each in production and use [external monitoring](operations.md#observability) to page on failure. Exercise alert delivery on staging. Save the sampler’s JSON report alongside CPU, RSS, disk and egress graphs. Stop the load test if latency, errors or resource use exceed the agreed budget. Use a disposable staging tenant for intentional quota or overload tests.

## Release evidence

Repeat the [staging checks](roadmap.md) on the candidate build. Use a second device with real DNS and certificates, an actual identity provider and the target VM. Exercise access denials and metered accounts under representative traffic. Record external latency, throughput, error rates, database growth, CPU, RSS, bandwidth costs and alert delivery. Keep test credentials and visitor URLs out of release notes. The loopback tests cannot establish production capacity, OIDC provider behavior, edge compatibility or costs.

# Performance budgets

| Check | Threshold | How |
|---|---|---|
| Claude Code hook round-trip (HTTP over loopback, decision included) | **p99 < 5 ms** | `TestHookRoundTripLatency` (enforced) |
| Secret redaction, 4 KB text | informational | `BenchmarkRedact4KB` |
| Rule evaluation for one Bash command (parse + all rules: 36 since M4) | informational | `BenchmarkEvaluateBashCommand` |
| Gateway: added time-to-first-byte, streaming response, 80 KB request | **p50 < 25 ms** (regression guard) | `TestTTFBOverhead` (enforced) |
| Gateway: added TTFB, small request | informational | `TTFB_SMALL=1`, `TestTTFBOverhead` |
| Daemon working set | < 50 MB | `agentv status` + Task Manager (manual); automated in M3 |

Run alone (other load distorts tail latency):

```powershell
./scripts/bench.ps1
```

## Recorded results

Dev laptop, Intel i5-7200U (2 cores / 4 threads), Windows 10, Go 1.27.5, 2026-12-20:

- Hook round-trip, n=2000, three runs: p50 264–270 µs, p99 0.92–1.02 ms, max 1.5–4.1 ms.
- `BenchmarkRedact4KB`: ~64 µs/op.
- `BenchmarkEvaluateBashCommand`: ~240 µs/op, 778 allocs/op (optimisation target for M2: reuse CEL activations).

M2, same machine, same day (TLS on both legs, loopback upstream):

- Gateway TTFB, 80 KB request body, n=50: direct p50 0.19–0.20 ms; via gateway p50 1.74–1.85 ms, p95 3.85–3.96 ms; **added p50 1.54–1.64 ms**.
- Gateway TTFB, small request: direct p50 0.12 ms; via gateway 0.23 ms; **added p50 0.12 ms**.
- Real Claude Code calls (live, `overhead_ms` per event): 0.04–0.4 ms, one 1.4 ms.

M4, same machine (36 rules, supply checks, injection scanning):

- Hook round-trip, n=2000, idle machine: p50 0.26–0.28 ms, p99 0.75 ms, max 1.25–1.43 ms. With the daemon, tray and a build running alongside: p50 0.44 ms, p99 1.42 ms.
- `BenchmarkEvaluateBashCommand`: 525 µs/op with 36 rules before the fix below, **241 µs/op** (983 allocs/op) after. The CEL programs were recompiling every `matches()` pattern on each evaluation; `cel.OptOptimize` now precompiles constant patterns once. Occasional single evaluations of 5–8 ms remain under full-CPU benchmark load (garbage collection on a 2-core machine); the live hook p99 above is what agents see.
- Supply check, cached answer: 2.7 µs (`BenchmarkCheckCached`). Uncached lookups never run on the hook's path (Watch mode); in Enforce mode a held install waits at most 2.5 s for them.
- Prompt-injection scan, 64 KB: 2.7 ms plain text, 13.8 ms dense prose. Always off the agent's path (after the result is passed on).
- Daemon memory after the live runs: 33.8 MB working set, 60.9 MB private.
- Daemon: working set 23 MB idle / 34 MB after a session; committed private 53–60 MB.

Process watch, same machine, 2026-12-23, one Claude Code session followed, 20 s windows:

- Before: 9.3 s CPU (47% of one core). Each followed agent read the whole process table every 50 ms, at 8 ms a read (`BenchmarkList`).
- After: **1.0 s CPU (5%)**, 31 MB working set. A read costs 2.1 ms and is skipped unless a process in the tree used at least 600,000 CPU cycles since the last check; starting a process costs at least 3.5 million. 30 of 30 short commands (under 200 ms each) were still caught.

Note: Go's monotonic clock on Windows ticks at the system timer resolution,
so latencies are measured with QueryPerformanceCounter (`internal/hrtime`).

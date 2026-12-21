# Runs AgentV Shield's performance checks in isolation (nothing else should be
# running). Fails if a threshold in bench/README.md is exceeded.
# Native tools write warnings to stderr; Windows PowerShell 5.1 turns those
# into errors under "Stop". Each step is gated on its exit code instead.
$ErrorActionPreference = "Continue"
$env:AGENTV_LATENCY_TEST = "1"
$env:AGENTV_BENCH_OUT = Join-Path $PSScriptRoot "..\bench\last-hook-latency.txt"
go test ./daemon/server/ -run TestHookRoundTripLatency -count=1 -p 1 -v
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
go test ./proxy/gateway/ -run TestTTFBOverhead -count=1 -p 1 -v
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$env:TTFB_SMALL = "1"; go test ./proxy/gateway/ -run TestTTFBOverhead -count=1 -p 1 -v; Remove-Item Env:TTFB_SMALL
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
go test ./rules/secrets/ ./rules/ruletest/ -run XXX -bench . -benchmem -count=1
exit $LASTEXITCODE

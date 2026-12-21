# AgentV Shield — Milestone 2 demo (Windows PowerShell): the local HTTPS gateway.
# Prereqs: Go 1.27+, Python 3 with certifi, Claude Code signed in. Run from the repo root.
# Nothing is added to the OS trust store; only the throwaway repo's Claude Code
# settings and this PowerShell session's environment are changed.
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$bin  = Join-Path $root "bin"
$demo = Join-Path $env:TEMP "agentv-demo-m2"
$as   = "$bin\agentv.exe"

Write-Host "== 1. Build + tests ==" -ForegroundColor Cyan
go build -o "$bin\agentvd.exe" ./cmd/agentvd
go build -o $as ./cmd/agentv
go test ./... -count=1
& $as rules test

Write-Host "== 2. Start the daemon (minimised window) ==" -ForegroundColor Cyan
Start-Process -FilePath "$bin\agentvd.exe" -WindowStyle Minimized
Start-Sleep 3
& $as ca status
& $as setup          # detection only; changes nothing

Write-Host "== 3. Throwaway repo; Claude Code hooks + gateway for that repo only ==" -ForegroundColor Cyan
if (Test-Path $demo) { Remove-Item -Recurse -Force $demo }
New-Item -ItemType Directory -Force $demo | Out-Null
Set-Content -Encoding ascii "$demo\README.md" "AgentV Shield M2 demo repo"
git -C $demo init -q -b main; git -C $demo add -A; git -C $demo -c user.email=demo@example.invalid -c user.name=demo commit -qm init
& $as setup claude-code --project $demo --gateway
Push-Location $demo; & $as doctor; Pop-Location

Write-Host "== 4. A real Claude Code session through the gateway ==" -ForegroundColor Cyan
$claude = (Get-Command claude -ErrorAction SilentlyContinue).Source
if (-not $claude) { $claude = (Get-ChildItem "$env:APPDATA\Claude\claude-code" -Recurse -Filter claude.exe | Sort-Object LastWriteTime | Select-Object -Last 1).FullName }
# Variables set by the Claude desktop app would override the repo's settings.
Get-ChildItem Env: | Where-Object { $_.Name -like "CLAUDE*" -or $_.Name -like "ANTHROPIC*" } | ForEach-Object { Remove-Item "Env:$($_.Name)" -ErrorAction SilentlyContinue }
Push-Location $demo
& $claude -p "Read README.md and run 'git log --oneline -1'. Answer in one sentence." --allowedTools "Read" "Bash(git log:*)"
Pop-Location
Start-Sleep 2
& $as status                                      # "LLM today: ... calls, tokens, $"
& $as events --since 10m --limit 15

Write-Host "== 5. Secret egress from a raw script (fake token, invalid API key -> 401) ==" -ForegroundColor Cyan
& $as setup env --agent raw-python | ForEach-Object { Invoke-Expression $_ }
$py = Join-Path $env:TEMP "agentv-raw.py"
@'
import json, os, sys, urllib.request, urllib.error
key = os.environ.get("DEMO_ANTHROPIC_KEY", "not-a-real-key")
body = json.dumps({"model": "claude-haiku-5-5", "max_tokens": 32,
    "messages": [{"role": "user", "content": "Say hi. " + (sys.argv[1] if len(sys.argv) > 1 else "")}]}).encode()
req = urllib.request.Request("https://api.anthropic.com/v1/messages", data=body, method="POST",
    headers={"content-type": "application/json", "anthropic-version": "2023-06-01", "x-api-key": key})
try:
    print(urllib.request.urlopen(req, timeout=30).read()[:200])
except urllib.error.HTTPError as e:
    print("HTTP", e.code)
'@ | Set-Content -Encoding utf8 $py
python -I $py ("ghp_" + "Zq7Lm2Xv9Rt4Kp8Wn3Yb6Hc1Jd5Fg0Se2Ua7")
Start-Sleep 2
& $as events --agent raw-python --since 5m       # expect: warn secrets.egress_llm

Write-Host "== 6. (Optional, needs YOUR key) costed raw API call ==" -ForegroundColor Cyan
Write-Host "Set `$env:DEMO_ANTHROPIC_KEY in this window yourself, then run:"
Write-Host "  python -I $py ; $as events --agent raw-python --since 5m --json"
Write-Host "The event shows model, tokens_in/out and cost_usd."

Write-Host "== 7. (Optional) Copilot / Cursor ==" -ForegroundColor Cyan
Write-Host "Not installed on the dev machine. To try: install one, then"
Write-Host "  $as ca install            # adds the name-constrained CA to YOUR user trust store (Windows asks first)"
Write-Host "  VS Code / Cursor settings: `"http.proxy`": `"http://copilot:x@127.0.0.1:47822`""
Write-Host "  use the agent, then: $as events --agent copilot"
Write-Host "  undo: $as ca uninstall, remove http.proxy"

Write-Host "== 8. Integrity + clean-up ==" -ForegroundColor Cyan
& $as verify
& $as unsetup claude-code --project $demo --gateway
& $as unsetup claude-code --project $demo
Write-Host "Stop the daemon by closing its window (or Stop-Process -Name agentvd)."

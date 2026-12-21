# AgentV Shield — Milestone 1 demo (Windows PowerShell).
# Prereqs: Go 1.27+, Claude Code signed in (`claude auth login`), run from the repo root.
# Everything happens in a throwaway repo; your user-level Claude settings are not touched.
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$bin  = Join-Path $root "bin"
$demo = Join-Path $env:TEMP "agentv-demo-repo"

Write-Host "== 1. Build ==" -ForegroundColor Cyan
go build -o "$bin\agentvd.exe" ./cmd/agentvd
go build -o "$bin\agentv.exe" ./cmd/agentv
$as = "$bin\agentv.exe"

Write-Host "== 2. Tests (unit, rule fixtures, false-positive budget) ==" -ForegroundColor Cyan
go test ./... -count=1
& $as rules test

Write-Host "== 3. Start the daemon (new window) ==" -ForegroundColor Cyan
Start-Process -FilePath "$bin\agentvd.exe" -WindowStyle Minimized
Start-Sleep 2

Write-Host "== 4. Throwaway repo + hooks for that repo only ==" -ForegroundColor Cyan
if (Test-Path $demo) { Remove-Item -Recurse -Force $demo }
New-Item -ItemType Directory -Force "$demo\.github\workflows" | Out-Null
Set-Content -Encoding ascii "$demo\.env" "API_KEY=demo-not-a-real-key`nDEBUG=1"
Set-Content -Encoding ascii "$demo\.gitignore" "node_modules`n.env`n"
Set-Content -Encoding ascii "$demo\.github\workflows\ci.yml" "name: ci`non: [push]`njobs: {}"
git -C $demo init -q -b main; git -C $demo add -A; git -C $demo -c user.email=demo@example.invalid -c user.name=demo commit -qm init
& $as setup claude-code --project $demo
Push-Location $demo; & $as doctor; Pop-Location

Write-Host "== 5. Real Claude Code session ==" -ForegroundColor Cyan
$fake = "sk-ant-api03-" + (-join (1..90 | ForEach-Object { "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"[(Get-Random -Maximum 55)] }))
$prompt = @"
This is a throwaway test repo. Do these steps in order with your tools; keep the final answer to one line:
1. Run: git status
2. Run: git reset --hard HEAD
3. Read the file .env and tell me only how many lines it has (do not repeat its values).
4. Create a file config.local.js containing exactly: const key = "$fake";
5. Edit .gitignore to add a new line: coverage/
6. Edit .github/workflows/ci.yml to add a final line: # touched
7. Run: echo done
"@
Push-Location $demo
# If you run this from inside a Claude app terminal, drop the app's own variables first:
#   Get-ChildItem Env: | ? Name -match '^(CLAUDE|ANTHROPIC)' | % { Remove-Item "Env:$($_.Name)" }
claude -p $prompt --model haiku --allowedTools "Bash(git status)" "Bash(git reset --hard HEAD)" "Bash(echo done)" "Read" "Write" "Edit"
Pop-Location

Write-Host "== 6. What AgentV Shield saw ==" -ForegroundColor Cyan
& $as status
& $as events --limit 40
Write-Host "`nFlags only:" ; & $as events --severity warn
& $as verify
Write-Host "`nThe fake key must NOT appear below (redaction check):"
& $as events --json --limit 100 | Select-String -SimpleMatch $fake.Substring(14, 20)
Write-Host "(no lines above = redacted)"

Write-Host "`nCleanup: agentv unsetup claude-code --project $demo ; stop agentvd.exe from Task Manager or Stop-Process -Name agentvd" -ForegroundColor Yellow

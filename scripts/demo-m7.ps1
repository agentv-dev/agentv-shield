# AgentV Shield — Milestone 7 demo (Windows PowerShell): signed releases,
# third-party notices, custom rules and a clean uninstall.
# Run from anywhere. Prereqs: Go (version in go.mod).
# Changes: nothing outside $env:TEMP\agentv-demo-m7. The demo uses its own
# data folder (AGENTV_HOME) and a throwaway release key; it never touches
# your installed AgentV Shield, your PATH, your Claude settings or the trust store.
# Stop your own agentvd first (the admin pipe is one per user).
$ErrorActionPreference = "Continue"
$root = Split-Path $PSScriptRoot -Parent
$demo = Join-Path $env:TEMP "agentv-demo-m7"

if (Get-Process agentvd -ErrorAction SilentlyContinue) {
  Write-Host "A agentvd is already running. Stop it first (tray: Quit, or Stop-Process -Name agentvd)." -ForegroundColor Yellow
  return
}
if (Test-Path $demo) { Remove-Item -Recurse -Force $demo }
New-Item -ItemType Directory -Force $demo | Out-Null
Push-Location $root

Write-Host "== 1. Tests for the M7 parts ==" -ForegroundColor Cyan
go test -count=1 ./adapters/... ./sensor/... ./internal/... ./daemon/... ./tools/...

Write-Host "== 2. A throwaway release key ==" -ForegroundColor Cyan
$kg = go run ./tools/release keygen
$seed = (($kg | Select-String "private seed:").Line -split ":\s*", 2)[1].Trim()
Write-Host (($kg | Select-String "key id:").Line)
$env:AGENTV_RELEASE_KEY = $seed   # this process only; the key is discarded at the end

Write-Host "== 3. Signed release build (Windows x64 only, to save time) ==" -ForegroundColor Cyan
go run ./tools/release build -version 0.9.0 -channel beta -only windows/amd64 -out "$demo\dist"
Remove-Item Env:\AGENTV_RELEASE_KEY
Get-ChildItem "$demo\dist" -File | Format-Table Name, Length -AutoSize
Write-Host "SHA256SUMS:"; Get-Content "$demo\dist\SHA256SUMS"
Write-Host "Signature line:"; Get-Content "$demo\dist\SHA256SUMS.sig"

Write-Host "== 4. What is inside the archive ==" -ForegroundColor Cyan
Expand-Archive "$demo\dist\agentv_0.9.0_windows_amd64.zip" "$demo\bin"
Get-ChildItem "$demo\bin" | Format-Table Name, Length -AutoSize
Write-Host "Third-party notices (first lines):"
Get-Content "$demo\bin\THIRD_PARTY_NOTICES.txt" -TotalCount 12
& "$demo\bin\agentv.exe" version

Write-Host "== 5. A custom rule, tested with its fixtures ==" -ForegroundColor Cyan
$env:AGENTV_HOME = "$demo\home"
New-Item -ItemType Directory -Force "$demo\home\rules" | Out-Null
@'
id: custom.terraform_apply
description: An agent ran terraform apply.
severity: warn
mode: watch
actions: [exec]
when: 'cmds.exists(c, c.name == "terraform" && "apply" in c.args)'
explain: "terraform apply in {workspace}"
tests:
  tp:
    - {tool: Bash, input: {command: "terraform apply -auto-approve"}}
  fp:
    - {tool: Bash, input: {command: "terraform plan"}}
'@ | Set-Content -Encoding utf8 "$demo\home\rules\terraform.yaml"
& "$demo\bin\agentv.exe" rules test --dir "$demo\home\rules"

Write-Host "== 6. Start the daemon from the release, check it ==" -ForegroundColor Cyan
$d = Start-Process -FilePath "$demo\bin\agentvd.exe" -PassThru -WindowStyle Hidden
Start-Sleep 3
& "$demo\bin\agentv.exe" status
& "$demo\bin\agentv.exe" doctor
& "$demo\bin\agentv.exe" rules list | Select-String "custom."

Write-Host "== 7. Uninstall: first a dry run, then the real thing (demo folder only) ==" -ForegroundColor Cyan
# A non-default data folder leaves user-wide agent settings alone (no --global),
# and running from the demo folder keeps project settings out of it too.
Push-Location $demo
& "$demo\bin\agentv.exe" uninstall --dry-run
& "$demo\bin\agentv.exe" uninstall --purge
Start-Sleep 2
if (Get-Process -Id $d.Id -ErrorAction SilentlyContinue) { Write-Host "daemon still running; stopping it"; Stop-Process -Id $d.Id }
Write-Host ("demo data folder left behind: " + (Test-Path "$demo\home"))
Pop-Location

Remove-Item Env:\AGENTV_HOME
Pop-Location
Write-Host ""
Write-Host "Done. Not covered here (see docs/PLAN.md, M7):" -ForegroundColor Green
Write-Host "  - the kernel sensor needs admin: scripts\test-sensor-elevated.ps1 from an elevated PowerShell"
Write-Host "  - update/rollback over a local server, the MSI, macOS and Linux"
Write-Host "Clean up with: Remove-Item -Recurse -Force `"$demo`""

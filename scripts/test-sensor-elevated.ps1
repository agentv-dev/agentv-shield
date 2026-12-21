# Checks the Windows kernel sensor (agentv-sensor). Run it yourself from an
# ELEVATED PowerShell ("Run as administrator") as the same Windows user that
# runs agentvd, from the repository folder:
#
#   powershell -ExecutionPolicy Bypass -File scripts\test-sensor-elevated.ps1
#
# It changes nothing on the machine except temporary files under %TEMP%,
# a throwaway AgentV Shield data folder, and an ETW session that it stops.
$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
Set-Location $repo
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Run this from an elevated PowerShell (Run as administrator)."
}
$env:Path += ";C:\Program Files\Go\bin"

Write-Host "1/3  Building..." -ForegroundColor Cyan
go build -o bin\agentvd.exe .\cmd\agentvd
go build -o bin\agentv.exe .\cmd\agentv
go build -o bin\agentv-sensor.exe .\cmd\agentv-sensor
go test -c -o bin\etw-test.exe .\sensor\etw

Write-Host "2/3  Raw ETW session test (process start events)..." -ForegroundColor Cyan
& .\bin\etw-test.exe -test.v -test.run TestStartSession
if ($LASTEXITCODE -ne 0) { throw "ETW session test failed" }

Write-Host "3/3  End to end: a fake agent reads a .env file..." -ForegroundColor Cyan
if (Get-Process agentvd -ErrorAction SilentlyContinue) {
  throw "Stop your running agentvd first (only one can run per Windows user); start it again afterwards."
}
$t = Join-Path $env:TEMP ("as-sensor-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory "$t\home", "$t\proj", "$t\agent" | Out-Null
$env:AGENTV_HOME = "$t\home"
"API_KEY=not-a-real-key" | Set-Content "$t\proj\.env"
Copy-Item C:\Windows\System32\cmd.exe "$t\agent\codex.exe"   # looks like an agent to the sensor
$d = Start-Process .\bin\agentvd.exe -PassThru -WindowStyle Hidden
Start-Sleep 4
$s = Start-Process .\bin\agentv-sensor.exe -ArgumentList "-data-dir", "$t\home" -PassThru -WindowStyle Hidden
Start-Sleep 4
& "$t\agent\codex.exe" /c "type $t\proj\.env >nul"
Start-Sleep 4
$events = & .\bin\agentv.exe events --limit 30 --json 2>$null | Out-String
Stop-Process -Id $s.Id -ErrorAction SilentlyContinue
Start-Sleep 1
Stop-Process -Id $d.Id -ErrorAction SilentlyContinue
if ($events -match "etw-sensor" -and $events -match [regex]::Escape(".env")) {
  Write-Host "PASS: the sensor recorded the fake agent opening $t\proj\.env" -ForegroundColor Green
} else {
  Write-Host "FAIL: no etw-sensor event for the .env read. Recent events:" -ForegroundColor Red
  & .\bin\agentv.exe events --limit 15
}
Write-Host "Throwaway data left in $t (delete it when done)."

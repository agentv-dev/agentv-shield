# Installs, upgrades and removes the MSI for real, and checks each step.
# It changes the whole machine: only for throwaway machines (CI).
param([Parameter(Mandatory)][string]$Old, [Parameter(Mandatory)][string]$New)
$ErrorActionPreference = 'Stop'
if (-not $env:CI) { throw 'This installs and removes AgentV Shield machine-wide. Run it only in CI.' }

$dir = Join-Path $env:ProgramFiles 'AgentV Shield'
$run = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'
$menu = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\AgentV Shield.lnk'
$env:AGENTV_HOME = Join-Path $env:RUNNER_TEMP 'msi-home'

function Assert($ok, $what) { if (-not $ok) { throw "FAILED: $what" }; Write-Host "ok: $what" }
function Invoke-Msi($verb, $msi) {
    $log = Join-Path $env:RUNNER_TEMP 'msi.log'
    $p = Start-Process msiexec -ArgumentList $verb, "`"$msi`"", '/qn', '/norestart', '/l*v', "`"$log`"" -Wait -PassThru
    if ($p.ExitCode -ne 0) { Get-Content $log -Tail 60; throw "msiexec $verb exited $($p.ExitCode)" }
}
function Test-Installed($version) {
    foreach ($f in 'agentv.exe', 'agentvd.exe', 'agentv-tray.exe') { Assert (Test-Path "$dir\$f") "$f is installed" }
    $r = Get-ItemProperty $run
    Assert ($r.AgentVShield -eq "`"$dir\agentvd.exe`"") 'the service starts at login'
    Assert ($r.AgentVShieldTray -eq "`"$dir\agentv-tray.exe`"") 'the window starts at login'
    Assert (Test-Path $menu) 'Start menu entry'
    $path = [Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';' | ForEach-Object { $_.TrimEnd('\') }
    Assert (@($path | Where-Object { $_ -eq $dir }).Count -eq 1) 'on PATH once'
    $v = & "$dir\agentv.exe" version | Out-String
    Assert ($v -match [regex]::Escape($version)) "agentv is version $version"
}
function Start-Shield {
    Start-Process "$dir\agentvd.exe" -WindowStyle Hidden
    foreach ($i in 1..40) {
        & "$dir\agentv.exe" status *> $null
        if ($LASTEXITCODE -eq 0) { return }
        Start-Sleep -Milliseconds 250
    }
    throw 'FAILED: the installed service did not answer'
}

Invoke-Msi '/i' $Old
Test-Installed '0.0.1'
Start-Shield
Assert $true 'the installed service answers'

# An administrator upgrades while people have it running.
Invoke-Msi '/i' $New
Test-Installed '0.0.2'
Get-Process agentvd -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Shield
$s = & "$dir\agentv.exe" status | Out-String
Assert ($s -match '0\.0\.2') 'the new service runs after the upgrade'

Invoke-Msi '/x' $New
Assert (-not (Test-Path "$dir\agentv.exe")) 'programs removed'
Assert (-not (Test-Path $dir)) 'folder removed'
$r = Get-ItemProperty $run
Assert (-not $r.AgentVShield -and -not $r.AgentVShieldTray) 'login entries removed'
Assert (-not (Test-Path $menu)) 'Start menu entry removed'
Assert ([Environment]::GetEnvironmentVariable('Path', 'Machine') -notlike "*$dir*") 'PATH entry removed'
Assert (Test-Path "$env:AGENTV_HOME\config.yaml") 'the history and settings of the user are kept'
Get-Process agentvd -ErrorAction SilentlyContinue | Stop-Process -Force

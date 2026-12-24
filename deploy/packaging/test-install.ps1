# Builds a release, installs it with the public install script, uses it as a
# new user would, and uninstalls it. Runs on Windows, Linux and macOS.
# It changes the current user's setup: only for throwaway machines (CI).
$ErrorActionPreference = 'Stop'
if (-not $env:CI) { throw 'This installs and removes AgentV Shield for this user. Run it only in CI.' }
Set-Location (Join-Path $PSScriptRoot '../..')
Remove-Item Env:AGENTV_HOME -ErrorAction SilentlyContinue

function Assert($ok, $what) { if (-not $ok) { throw "FAILED: $what" }; Write-Host "ok: $what" }

$os = if ($IsWindows) { 'windows' } elseif ($IsMacOS) { 'darwin' } else { 'linux' }
$arch = (go env GOARCH)
$ext = if ($IsWindows) { '.exe' } else { '' }
$tmp = $env:RUNNER_TEMP
$url = 'http://127.0.0.1:47990'

# A stand-in for the window, which has its own job: it just exits.
New-Item -ItemType Directory -Force "$tmp/standin" | Out-Null
Set-Content "$tmp/standin/main.go" "package main`nfunc main() {}"
go build -o "$tmp/standin/tray$ext" "$tmp/standin/main.go"
go run ./tools/release build -version 9.9.9-ci -channel beta -only "$os/$arch" -tray "$os-$arch=$tmp/standin/tray$ext" -base-url $url -out "$tmp/dist"
if ($LASTEXITCODE) { throw 'the release build failed' }

$python = if (Get-Command python3 -ErrorAction SilentlyContinue) { 'python3' } else { 'python' }
$web = Start-Process $python -ArgumentList '-m', 'http.server', '47990', '--bind', '127.0.0.1', '--directory', "`"$tmp/dist`"" -PassThru -RedirectStandardError "$tmp/web.log"
try {
    foreach ($i in 1..40) { try { Invoke-WebRequest "$url/SHA256SUMS" | Out-Null; break } catch { Start-Sleep -Milliseconds 250 } }
    if ($IsWindows) { powershell -NoProfile -ExecutionPolicy Bypass -File "$tmp/dist/install.ps1" } else { sh "$tmp/dist/install.sh" }
    Assert ($LASTEXITCODE -eq 0) 'the installer finished'

    $bin = if ($IsWindows) { "$env:LOCALAPPDATA/Programs/AgentVShield" } else { "$HOME/.local/bin" }
    $agentv = "$bin/agentv$ext"
    Assert (Test-Path $agentv) 'agentv is installed'
    if ($IsMacOS) {
        $app = "$HOME/Applications/AgentV Shield.app"
        codesign --verify --deep --strict $app
        Assert ($LASTEXITCODE -eq 0) 'the app bundle has a valid local signature'
    }
    Assert ("$(& $agentv version)" -match '9\.9\.9-ci') 'it is the version that was built'
    & $agentv status
    Assert ($LASTEXITCODE -eq 0) 'the service is running after the install'
    & $agentv doctor

    & $agentv setup claude-code
    Assert ($LASTEXITCODE -eq 0) 'Claude Code is connected'
    $settings = "$HOME/.claude/settings.json"
    Assert ((Get-Content -Raw $settings) -match '(?i)agentv') 'the hooks are in the Claude Code settings'

    $work = Join-Path $tmp 'project'
    New-Item -ItemType Directory -Force $work | Out-Null
    @{ hook_event_name = 'PreToolUse'; session_id = 'ci-session'; cwd = $work; tool_name = 'Read'; tool_input = @{ file_path = (Join-Path $work '.env') } } |
        ConvertTo-Json -Compress | & $agentv hook claude-code
    Start-Sleep 1
    $events = & $agentv events --severity warn | Out-String
    Write-Host $events
    Assert ($events -match 'secrets\.file_read') 'reading .env gives a warning'

    & $agentv stop
    Assert ($LASTEXITCODE -eq 0) 'it stops'
    & $agentv start
    Assert ($LASTEXITCODE -eq 0) 'it starts again'
    Assert ("$(& $agentv events --severity warn | Out-String)" -match 'secrets\.file_read') 'the history is still there'

    & $agentv uninstall --purge
    Assert ($LASTEXITCODE -eq 0) 'the uninstall finished without problems'
    Assert (-not (Test-Path $agentv)) 'the programs are gone'
    if ($IsMacOS) { Assert (-not (Test-Path $app)) 'the app is gone' }
    Assert (-not ((Get-Content -Raw $settings) -match '(?i)agentv')) 'the hooks are gone'
    Start-Sleep 1
    Assert (-not (Get-Process agentvd -ErrorAction SilentlyContinue)) 'the service is not running'
    if ($IsWindows) {
        Assert ([Environment]::GetEnvironmentVariable('Path', 'User') -notmatch 'AgentVShield') 'it is no longer on PATH'
        Assert (-not (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -ErrorAction SilentlyContinue).AgentVShield) 'it no longer starts at login'
    }
    if ($IsMacOS) { Assert (-not (Get-ChildItem "$HOME/Library/LaunchAgents" -Filter 'dev.agentv*' -ErrorAction SilentlyContinue)) 'no login item is left' }
    if ($IsLinux) { Assert (-not (Test-Path "$HOME/.config/systemd/user/agentv.service")) 'no systemd unit is left' }
}
finally {
    # Only folders that exist: with a missing one, -Recurse searches the disk.
    $data = "$HOME/.local/share/agentv", "$HOME/Library/Application Support/AgentVShield", "$env:LOCALAPPDATA/AgentVShield" | Where-Object { Test-Path $_ }
    $log = $data | ForEach-Object { Get-ChildItem -Recurse -Filter '*.log' $_ } | Select-Object -First 1
    if ($log) { Write-Host '--- service log'; Get-Content $log -Tail 30 }
    Stop-Process -Id $web.Id -ErrorAction SilentlyContinue
}

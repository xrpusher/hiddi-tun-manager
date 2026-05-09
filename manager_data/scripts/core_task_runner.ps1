param(
    [Parameter(Mandatory = $true)]
    [string]$RequestPath
)

$ErrorActionPreference = 'Stop'

function ConvertFrom-JsonFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { throw "Request file not found: $Path" }
    return Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
}

$Request = ConvertFrom-JsonFile -Path $RequestPath
$Action = [string]$Request.action
$LogsDir = [string]$Request.logs_dir
$RuntimeDir = [string]$Request.runtime_dir
$PidFile = [string]$Request.pid_file
$StateFile = [string]$Request.state_file
$StartId = [string]$Request.start_id

if (-not $LogsDir) { throw 'logs_dir is missing in request' }
if (-not $RuntimeDir) { throw 'runtime_dir is missing in request' }
if (-not $PidFile) { $PidFile = Join-Path $LogsDir 'hiddifycli.pid' }
if (-not $StateFile) { $StateFile = Join-Path $LogsDir 'core_state.json' }

New-Item -ItemType Directory -Force -Path $LogsDir | Out-Null
$Stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$RunnerLog = Join-Path $LogsDir "core_task_runner_$Stamp.log"

function Write-CoreLog {
    param([string]$Message)
    $line = '[{0}] {1}' -f (Get-Date -Format 'HH:mm:ss'), $Message
    Add-Content -LiteralPath $RunnerLog -Value $line -Encoding UTF8
}

function Write-CoreState {
    param([string]$State, [string]$Message = '')
    $obj = [ordered]@{
        state = $State
        message = $Message
        start_id = $StartId
        updated_at = (Get-Date).ToString('o')
    }
    $obj | ConvertTo-Json -Compress | Set-Content -LiteralPath $StateFile -Encoding UTF8
}

function Get-OwnCoreProcesses {
    $runtime = [System.IO.Path]::GetFullPath($RuntimeDir).ToLowerInvariant()
    $items = @()

    foreach ($p in Get-CimInstance Win32_Process -ErrorAction SilentlyContinue) {
        $name = [string]$p.Name
        if ($name -notin @('HiddifyCli.exe','sing-box.exe','xray.exe','v2ray.exe')) { continue }

        $exe = ([string]$p.ExecutablePath).ToLowerInvariant()
        $cmd = ([string]$p.CommandLine).ToLowerInvariant()

        if ($exe.StartsWith($runtime) -or $cmd.Contains($runtime)) {
            $items += $p
        }
    }

    return $items
}

function Stop-OwnCoreGracefullyThenForce {
    Write-CoreLog 'Stopping own HiddifyCli/sing-box/xray processes'

    $pidFromFile = $null
    if (Test-Path -LiteralPath $PidFile) {
        try { $pidFromFile = [int](Get-Content -LiteralPath $PidFile -Raw).Trim() } catch {}
    }

    if ($pidFromFile) {
        try {
            $proc = Get-Process -Id $pidFromFile -ErrorAction SilentlyContinue
            if ($proc) {
                Write-CoreLog "Stopping PID from pid file: $pidFromFile"
                if ($proc.MainWindowHandle -ne 0) {
                    [void]$proc.CloseMainWindow()
                    Start-Sleep -Milliseconds 1200
                }
                if (-not $proc.HasExited) {
                    Stop-Process -Id $pidFromFile -Force -ErrorAction SilentlyContinue
                }
            }
        } catch {
            Write-CoreLog "PID stop failed: $($_.Exception.Message)"
        }
    }

    foreach ($p in Get-OwnCoreProcesses) {
        try {
            Write-CoreLog "Stopping own core process: $($p.Name) PID=$($p.ProcessId)"
            Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
        } catch {
            Write-CoreLog "Process stop failed: $($_.Exception.Message)"
        }
    }

    for ($i = 0; $i -lt 50; $i++) {
        $alive = @(Get-OwnCoreProcesses)
        if ($alive.Count -eq 0) {
            Write-CoreLog 'Own core processes are gone'
            break
        }
        Start-Sleep -Milliseconds 250
    }
}

function Get-HiddifyTunAdapters {
    return @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue |
        Where-Object {
            (
                $_.Name -match '^(tun0|sing-tun|sing|hiddify)' -or
                $_.InterfaceDescription -match '(sing|hiddify|wintun)'
            ) -and
            $_.Name -notmatch '(Tailscale|OpenVPN|TAP|Cisco|AnyConnect|Bluetooth)' -and
            $_.InterfaceDescription -notmatch '(Tailscale|OpenVPN|TAP|Cisco|AnyConnect|Bluetooth)'
        })
}

function Wait-TunReleaseAndCleanRoutes {
    Write-CoreLog 'Waiting for TUN adapter release'

    for ($i = 0; $i -lt 20; $i++) {
        $adapters = @(Get-HiddifyTunAdapters)
        if ($adapters.Count -eq 0) {
            Write-CoreLog 'TUN adapter is gone'
            return
        }
        Start-Sleep -Milliseconds 500
    }

    $adapters = @(Get-HiddifyTunAdapters)
    foreach ($adapter in $adapters) {
        try {
            $idx = [int]$adapter.ifIndex
            Write-CoreLog "TUN adapter still present: $($adapter.Name), ifIndex=$idx. Removing stale default/split routes."
            Get-NetRoute -AddressFamily IPv4 -InterfaceIndex $idx -ErrorAction SilentlyContinue |
                Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1') } |
                Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
        } catch {
            Write-CoreLog "Route cleanup failed: $($_.Exception.Message)"
        }
    }
}

function Reset-Proxies {
    Write-CoreLog 'Resetting HKCU System Proxy and WinHTTP proxy'
    $InternetSettings = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    try { Set-ItemProperty -Path $InternetSettings -Name ProxyEnable -Type DWord -Value 0 -ErrorAction SilentlyContinue } catch {}
    try { Remove-ItemProperty -Path $InternetSettings -Name ProxyServer -ErrorAction SilentlyContinue } catch {}
    try { Remove-ItemProperty -Path $InternetSettings -Name AutoConfigURL -ErrorAction SilentlyContinue } catch {}
    try { & netsh winhttp reset proxy | Out-Null } catch {}
}

function Stop-Core {
    Write-CoreState 'Disconnecting' 'Stopping core'
    Stop-OwnCoreGracefullyThenForce
    Wait-TunReleaseAndCleanRoutes
    Reset-Proxies
    try { Remove-Item -LiteralPath $PidFile -Force -ErrorAction SilentlyContinue } catch {}
    Write-CoreState 'Idle' 'VPN stopped'
}

function Start-Core {
    $Cli = [string]$Request.cli_path
    $Profile = [string]$Request.profile_path
    if (-not $Cli) { throw 'cli_path is missing in request' }
    if (-not $Profile) { throw 'profile_path is missing in request' }
    if (-not (Test-Path -LiteralPath $Cli)) { throw "HiddifyCli not found: $Cli" }
    if (-not (Test-Path -LiteralPath $Profile)) { throw "Profile not found: $Profile" }

    Write-CoreState 'Connecting' "Starting profile: $Profile"
    Stop-Core
    Write-CoreState 'Connecting' "Starting profile: $Profile"

    $CliItem = Get-Item -LiteralPath $Cli
    $CliDir = $CliItem.DirectoryName
    New-Item -ItemType Directory -Force -Path (Join-Path $CliDir 'data') | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $CliDir 'tmp') | Out-Null

    $StdoutLog = Join-Path $LogsDir "hiddifycli_stdout_$Stamp.log"
    $StderrLog = Join-Path $LogsDir "hiddifycli_stderr_$Stamp.log"
    $ArgString = '--disable-color srun -c "' + $Profile + '"'

    Write-CoreLog "StartId: $StartId"
    Write-CoreLog "CLI: $Cli"
    Write-CoreLog "WorkingDirectory: $CliDir"
    Write-CoreLog "Profile: $Profile"
    Write-CoreLog "Args: $ArgString"

    $p = Start-Process `
        -FilePath $Cli `
        -WorkingDirectory $CliDir `
        -ArgumentList $ArgString `
        -WindowStyle Hidden `
        -RedirectStandardOutput $StdoutLog `
        -RedirectStandardError $StderrLog `
        -PassThru

    Set-Content -LiteralPath $PidFile -Value $p.Id -Encoding ASCII
    Write-CoreState 'Started' "Started PID=$($p.Id)"
    Write-CoreLog "STARTED PID=$($p.Id)"
}

try {
    Write-CoreLog "Action=$Action RequestPath=$RequestPath"

    switch ($Action.ToLowerInvariant()) {
        'start' { Start-Core }
        'stop' { Stop-Core }
        'disconnect' { Stop-Core }
        default { throw "Unknown action: $Action" }
    }
} catch {
    Write-CoreLog "FATAL: $($_.Exception.Message)"
    Write-CoreState 'Error' $_.Exception.Message
    exit 1
}

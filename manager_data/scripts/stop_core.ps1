param(
    [Parameter(Mandatory = $true)] [string]$RuntimeDir,
    [Parameter(Mandatory = $true)] [string]$LogsDir,
    [string]$PidFile = ''
)

$ErrorActionPreference = 'SilentlyContinue'
New-Item -ItemType Directory -Force -Path $LogsDir | Out-Null
$Stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$Log = Join-Path $LogsDir "stop_core_$Stamp.log"

function Write-StopLog([string]$Message) {
    Add-Content -LiteralPath $Log -Value ('[{0}] {1}' -f (Get-Date -Format 'HH:mm:ss'), $Message) -Encoding UTF8
}

if (-not $PidFile) { $PidFile = Join-Path $LogsDir 'hiddifycli.pid' }
$runtime = [System.IO.Path]::GetFullPath($RuntimeDir).ToLowerInvariant()

function Get-OwnCoreProcesses {
    $items = @()
    foreach ($p in Get-CimInstance Win32_Process -ErrorAction SilentlyContinue) {
        if ([string]$p.Name -notin @('HiddifyCli.exe','sing-box.exe','xray.exe','v2ray.exe')) { continue }
        $exe = ([string]$p.ExecutablePath).ToLowerInvariant()
        $cmd = ([string]$p.CommandLine).ToLowerInvariant()
        if ($exe.StartsWith($runtime) -or $cmd.Contains($runtime)) { $items += $p }
    }
    return $items
}

Write-StopLog 'Stop requested'

if (Test-Path -LiteralPath $PidFile) {
    try {
        $pidValue = [int](Get-Content -LiteralPath $PidFile -Raw).Trim()
        Write-StopLog "Stopping PID file process: $pidValue"
        Stop-Process -Id $pidValue -Force -ErrorAction SilentlyContinue
    } catch {}
}

foreach ($p in Get-OwnCoreProcesses) {
    Write-StopLog "Stopping own process $($p.Name) PID=$($p.ProcessId)"
    Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
}

for ($i = 0; $i -lt 50; $i++) {
    if (@(Get-OwnCoreProcesses).Count -eq 0) { break }
    Start-Sleep -Milliseconds 250
}

$adapters = @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object {
    ($_.Name -match '^(tun0|sing-tun|sing|hiddify)' -or $_.InterfaceDescription -match '(sing|hiddify|wintun)') -and
    $_.Name -notmatch '(Tailscale|OpenVPN|TAP|Cisco|AnyConnect)' -and
    $_.InterfaceDescription -notmatch '(Tailscale|OpenVPN|TAP|Cisco|AnyConnect)'
})

foreach ($adapter in $adapters) {
    try {
        $idx = [int]$adapter.ifIndex
        Write-StopLog "Removing stale routes on $($adapter.Name) ifIndex=$idx"
        Get-NetRoute -AddressFamily IPv4 -InterfaceIndex $idx -ErrorAction SilentlyContinue |
            Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1') } |
            Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
    } catch {}
}

$InternetSettings = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
Set-ItemProperty -Path $InternetSettings -Name ProxyEnable -Type DWord -Value 0 -ErrorAction SilentlyContinue
Remove-ItemProperty -Path $InternetSettings -Name ProxyServer -ErrorAction SilentlyContinue
Remove-ItemProperty -Path $InternetSettings -Name AutoConfigURL -ErrorAction SilentlyContinue
& netsh winhttp reset proxy | Out-Null
Remove-Item -LiteralPath $PidFile -Force -ErrorAction SilentlyContinue
Write-StopLog 'Stop finished'

<#
.SYNOPSIS
    ThreatShield Windows Host-Level Integration Manager.
    Configures native Windows OS hooks (no Administrator privileges required):
      - Auto-Start Background Scheduled Task (on Windows logon)
      - Windows Explorer Right-Click Context Menu ("Scan with ThreatShield")
      - System-Wide Windows HTTP/HTTPS Inspection Proxy (127.0.0.1:8888)
      - Host Integration Health & Status Report
#>

param(
    [switch]$InstallService,
    [switch]$UninstallService,
    [switch]$InstallContextMenu,
    [switch]$UninstallContextMenu,
    [switch]$EnableProxy,
    [switch]$DisableProxy,
    [switch]$InstallAll,
    [switch]$UninstallAll,
    [switch]$Status
)

$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$RunSystemPath = Join-Path $ProjectRoot "run_system.py"
$ContextScanPath = Join-Path $ProjectRoot "endpoint_agent\context_scan.py"
$TaskName = "ThreatShield_HostDefense"
$ProxyAddr = "127.0.0.1:8888"

function Resolve-PythonExecutables {
    $pyCmd = (Get-Command python -ErrorAction SilentlyContinue)
    if ($pyCmd -and $pyCmd.Source -notlike "*WindowsApps*") {
        $pythonExe = $pyCmd.Source
    } else {
        $candidate = Join-Path $env:LOCALAPPDATA "Programs\Python\Python312\python.exe"
        if (Test-Path $candidate) {
            $pythonExe = $candidate
        } else {
            throw "Could not locate a valid Python 3 executable."
        }
    }

    $pyDir = Split-Path -Parent $pythonExe
    $pythonwExe = Join-Path $pyDir "pythonw.exe"
    if (-not (Test-Path $pythonwExe)) {
        $pythonwExe = $pythonExe
    }

    return @{
        Python = $pythonExe
        PythonW = $pythonwExe
    }
}

function Refresh-WinInetProxy {
    $sig = @'
[DllImport("wininet.dll", SetLastError = true)]
public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
'@
    $wininet = Add-Type -MemberDefinition $sig -Name "WinInetHelper" -Namespace "ThreatShield" -PassThru
    $wininet::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0) | Out-Null # INTERNET_OPTION_SETTINGS_CHANGED
    $wininet::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0) | Out-Null # INTERNET_OPTION_REFRESH
}

function Install-HostService {
    $bins = Resolve-PythonExecutables
    $action = New-ScheduledTaskAction -Execute $bins.PythonW -Argument "`"$RunSystemPath`" --headless" -WorkingDirectory $ProjectRoot
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Description "ThreatShield Integrated Endpoint & Web Defense Background Service" -Force | Out-Null
    Write-Host "[+] Registered Windows Logon Scheduled Task: '$TaskName' (silent pythonw.exe mode)" -ForegroundColor Green
}

function Uninstall-HostService {
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "[+] Removed Windows Scheduled Task: '$TaskName'" -ForegroundColor Yellow
    } else {
        Write-Host "[*] Scheduled Task '$TaskName' is not installed."
    }
}

function Install-ExplorerContextMenu {
    $bins = Resolve-PythonExecutables
    $py = $bins.Python
    $cmdFiles = "`"$py`" `"$ContextScanPath`" `"%1`" --pause"
    $cmdDirBg = "`"$py`" `"$ContextScanPath`" `"%V`" --pause"

    $targets = @(
        @{ SubKey = "Software\Classes\*\shell\ThreatShieldScan"; Cmd = $cmdFiles },
        @{ SubKey = "Software\Classes\Directory\shell\ThreatShieldScan"; Cmd = $cmdFiles },
        @{ SubKey = "Software\Classes\Directory\Background\shell\ThreatShieldScan"; Cmd = $cmdDirBg }
    )

    $hkcu = [Microsoft.Win32.Registry]::CurrentUser
    foreach ($t in $targets) {
        $key = $hkcu.CreateSubKey($t.SubKey)
        try {
            $key.SetValue("", "Scan with ThreatShield")
            $key.SetValue("Icon", "shell32.dll,48")
            $cmdKey = $key.CreateSubKey("command")
            try {
                $cmdKey.SetValue("", $t.Cmd)
            } finally {
                $cmdKey.Close()
            }
        } finally {
            $key.Close()
        }
    }

    Write-Host "[+] Registered Windows Explorer right-click menu: 'Scan with ThreatShield' (HKCU)" -ForegroundColor Green
}

function Uninstall-ExplorerContextMenu {
    $subKeys = @(
        "Software\Classes\*\shell\ThreatShieldScan",
        "Software\Classes\Directory\shell\ThreatShieldScan",
        "Software\Classes\Directory\Background\shell\ThreatShieldScan"
    )
    $hkcu = [Microsoft.Win32.Registry]::CurrentUser
    foreach ($sk in $subKeys) {
        $existing = $hkcu.OpenSubKey($sk)
        if ($null -ne $existing) {
            $existing.Close()
            $hkcu.DeleteSubKeyTree($sk, $false)
        }
    }
    Write-Host "[+] Removed Windows Explorer 'Scan with ThreatShield' context-menu entries." -ForegroundColor Yellow
}

function Set-SystemProxy {
    param([bool]$Enable)
    $regPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    if ($Enable) {
        Set-ItemProperty -Path $regPath -Name "ProxyEnable" -Value 1
        Set-ItemProperty -Path $regPath -Name "ProxyServer" -Value $ProxyAddr
        Set-ItemProperty -Path $regPath -Name "ProxyOverride" -Value "localhost;127.0.0.1;[::1];<local>"
        Refresh-WinInetProxy
        Write-Host "[+] Enabled Windows system-wide inspection proxy -> $ProxyAddr (bypass: localhost;127.0.0.1)" -ForegroundColor Green
    } else {
        Set-ItemProperty -Path $regPath -Name "ProxyEnable" -Value 0
        Refresh-WinInetProxy
        Write-Host "[+] Disabled Windows system-wide inspection proxy." -ForegroundColor Yellow
    }
}

function Test-LocalPort {
    param([int]$Port)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect("127.0.0.1", $Port, $null, $null)
        $wait = $iar.AsyncWaitHandle.WaitOne(300, $false)
        if ($wait -and $client.Connected) {
            $client.EndConnect($iar)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

function Show-HostStatus {
    Write-Host "`n================================================================="
    Write-Host "  THREATSHIELD WINDOWS HOST INTEGRATION STATUS"
    Write-Host "================================================================="

    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        Write-Host ("  [Auto-Start Service]  Installed (Task: {0}, State: {1})" -f $TaskName, $task.State) -ForegroundColor Green
    } else {
        Write-Host "  [Auto-Start Service]  Not installed" -ForegroundColor Gray
    }

    $ctxKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Software\Classes\*\shell\ThreatShieldScan")
    $ctxInstalled = ($null -ne $ctxKey)
    if ($ctxInstalled) {
        $ctxKey.Close()
        Write-Host "  [Explorer Menu]       Installed ('Scan with ThreatShield' in HKCU)" -ForegroundColor Green
    } else {
        Write-Host "  [Explorer Menu]       Not installed" -ForegroundColor Gray
    }

    $inet = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    if ($inet.ProxyEnable -eq 1 -and $inet.ProxyServer -eq $ProxyAddr) {
        Write-Host ("  [System-Wide Proxy]   ENABLED -> {0}" -f $inet.ProxyServer) -ForegroundColor Green
    } elseif ($inet.ProxyEnable -eq 1) {
        Write-Host ("  [System-Wide Proxy]   Custom Proxy Active ({0})" -f $inet.ProxyServer) -ForegroundColor Yellow
    } else {
        Write-Host "  [System-Wide Proxy]   Disabled" -ForegroundColor Gray
    }

    $apiListening = Test-LocalPort -Port 8000
    $proxyListening = Test-LocalPort -Port 8888
    Write-Host ("  [API Server :8000]    {0}" -f ($(if ($apiListening) { "LISTENING" } else { "OFFLINE" })))
    Write-Host ("  [Proxy Port :8888]    {0}" -f ($(if ($proxyListening) { "LISTENING" } else { "OFFLINE" })))
    Write-Host "=================================================================`n"
}

if ($InstallAll) {
    Install-HostService
    Install-ExplorerContextMenu
    Set-SystemProxy -Enable $true
    Show-HostStatus
    exit 0
}

if ($UninstallAll) {
    Set-SystemProxy -Enable $false
    Uninstall-ExplorerContextMenu
    Uninstall-HostService
    Show-HostStatus
    exit 0
}

if ($InstallService) { Install-HostService }
if ($UninstallService) { Uninstall-HostService }
if ($InstallContextMenu) { Install-ExplorerContextMenu }
if ($UninstallContextMenu) { Uninstall-ExplorerContextMenu }
if ($EnableProxy) { Set-SystemProxy -Enable $true }
if ($DisableProxy) { Set-SystemProxy -Enable $false }

if ($Status -or (-not ($InstallService -or $UninstallService -or $InstallContextMenu -or $UninstallContextMenu -or $EnableProxy -or $DisableProxy))) {
    Show-HostStatus
}

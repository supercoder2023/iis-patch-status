<#
.SYNOPSIS
Reports local patch evidence and IIS inventory for three December 2026 CVEs.
.DESCRIPTION
Read-only. No network requests, service changes, installs, or restarts.
Use Windows PowerShell 5.1 as administrator for the full feature inventory.
Windows 11 26H2 Auto recognizes only documented release builds. On other
revisions, use -ServicingChannel only if IT has confirmed the active channel.
#>
[CmdletBinding()]
param(
    [ValidateSet('Auto','Standard','Hotpatch')]
    [string]$ServicingChannel = 'Auto'
)

$os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
$build = [int]$os.BuildNumber
$revision = $cv.UBR
$isServer = $os.ProductType -ne 1
$iis = 'Not verified'
$asp = 'Not verified'

try {
    if ($isServer) {
        Import-Module ServerManager -ErrorAction Stop
        $iis = [string](Get-WindowsFeature -Name Web-Server -ErrorAction Stop).InstallState
        $asp = [string](Get-WindowsFeature -Name Web-Asp-Net45 -ErrorAction Stop).InstallState
    } else {
        $iis = [string](Get-WindowsOptionalFeature -Online -FeatureName IIS-WebServerRole -ErrorAction Stop).State
        $asp = [string](Get-WindowsOptionalFeature -Online -FeatureName IIS-ASPNET45 -ErrorAction Stop).State
    }
} catch {
    Write-Warning 'At least one feature state could not be read. Try running as administrator.'
}

$svc = Get-Service W3SVC -ErrorAction SilentlyContinue
$svcState = if ($svc) { [string]$svc.Status } else { 'Not found' }
$net = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
$release = $net.Release
$ids = @()
try {
    $ids = @(Get-CimInstance Win32_QuickFixEngineering -ErrorAction Stop |
        Select-Object -ExpandProperty HotFixID)
} catch {
    Write-Warning 'Could not read registered KB IDs.'
}

$channel = 'Not verified'
$winKb = $null
$netKb = $null
$bleedMin = $null
$iisMin = $null

if ($isServer -and $build -eq 17763) {
    $channel = 'Server 2019 standard'
    $bleedMin = 9623
    $iisMin = 9625
    $winKb = 'KB5143582'
    if ($release -ge 528040 -and $release -lt 533320) { $netKb = 'KB5137289' }
    elseif ($release -ge 461808 -and $release -lt 528040) { $netKb = 'KB5137290' }
} elseif (-not $isServer -and $build -eq 26300) {
    $netKb = 'KB5137299'
    $activeChannel = $ServicingChannel
    if ($activeChannel -eq 'Auto') {
        if ($revision -in 10248,10251,10253) { $activeChannel = 'Standard' }
        elseif ($revision -in 10185,10187,10188) { $activeChannel = 'Hotpatch' }
    }
    if ($activeChannel -eq 'Standard') {
        $channel = 'Windows 11 26H2 standard'
        $bleedMin = 10248
        $iisMin = 10251
        $winKb = 'KB5143579'
    } elseif ($activeChannel -eq 'Hotpatch') {
        $channel = 'Windows 11 26H2 Hotpatch'
        $bleedMin = 10185
        $iisMin = 10187
        $winKb = 'KB5143587'
    }
}

function Get-BuildStatus($Current, $Minimum) {
    if ($null -eq $Current -or $null -eq $Minimum) { return 'Not verified' }
    if ($Current -lt $Minimum) { return 'Fix missing from reported build' }
    return 'Fixed build found'
}

$bleed = Get-BuildStatus $revision $bleedMin
$emergency = Get-BuildStatus $revision $iisMin
$nemes = if (-not $netKb) { 'Not verified: identify applicable .NET update in patch console' }
elseif ($ids -contains $netKb) { "Fix KB recorded ($netKb); confirm deployment" }
else { "Not verified: check $netKb or a superseding .NET update in patch console" }

$pendingPaths = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
)
$pending = @($pendingPaths | Where-Object { Test-Path -LiteralPath $_ }).Count -gt 0

Write-Host 'PATCH STATUS'
Write-Host ("Windows: {0} | Build: {1}.{2}" -f $os.Caption,$build,$revision)
Write-Host "Servicing channel: $channel"
Write-Host "CVE-2026-145705 (IIS2Bleed): $bleed"
Write-Host "CVE-2026-105519 (emergency IIS fix): $emergency"
Write-Host "CVE-2026-142748 (NemesIIS): $nemes"
Write-Host ("Last restart: {0} | Restart flag detected: {1}" -f $os.LastBootUpTime,$pending)
Write-Host ''
Write-Host 'IIS INVENTORY'
Write-Host "IIS feature: $iis | IIS web service: $svcState | ASP.NET 4.x: $asp"
Write-Host ".NET Framework release: $release"
Write-Host 'Internet reachability, exploitability, and compromise were not tested.'

if ($bleed -like 'Fix missing*' -or $emergency -like 'Fix missing*') {
    Write-Host ''
    Write-Host 'WHAT TO DO NEXT'
    Write-Host "Have IT verify prerequisites and deploy $winKb or a superseding approved update."
    if ($pending) { Write-Host 'A restart flag is set. Ask IT what is staged before restarting.' }
    Write-Host 'Verify the separate .NET update. Follow the update instructions for any required restart and recheck.'
}

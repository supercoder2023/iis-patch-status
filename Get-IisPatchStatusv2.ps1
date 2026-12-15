
<#
.SYNOPSIS
    Universal Windows IIS, HTTP.sys and ASP.NET security patch checker.

.DESCRIPTION
    Checks local security patch evidence for:
      CVE-2026-145705 (IIS2Bleed)
      CVE-2026-105519 (Emergency IIS fix)
      CVE-2026-142748 (NemesIIS)

    Supports Windows client and Windows Server inventory.
    Uses KB matching, OS build baselines and Windows Update metadata.

    Default mode is offline.
    Use -Online to refresh Windows Update metadata.

    Does not install updates, modify services or restart Windows.

.NOTES
    Recommended: Windows PowerShell 5.1 as Administrator.
    Baseline date: 15 December 2026.
    Unverified platforms are reported as NOT VERIFIED.

.EXAMPLE
    .\Check-IISSecurityPatch.ps1

.EXAMPLE
    .\Check-IISSecurityPatch.ps1 -Online

.EXAMPLE
    .\Check-IISSecurityPatch.ps1 -ServicingChannel Standard

.EXAMPLE
    .\Check-IISSecurityPatch.ps1 -NoPause
#>

[CmdletBinding()]
param(
    [switch]$Online,

    [ValidateSet('Auto','Standard','Hotpatch')]
    [string]$ServicingChannel = 'Auto',

    [switch]$NoPause
)

$ErrorActionPreference = 'Continue'

# ============================================================
# DISPLAY FUNCTIONS
# ============================================================

function Write-Section {
    param([string]$Title)

    Write-Host ''
    Write-Host $Title -ForegroundColor Cyan
    Write-Host ('-' * 60) -ForegroundColor DarkGray
}

function Write-Field {
    param(
        [string]$Name,
        $Value
    )

    Write-Host ("{0,-24}: {1}" -f $Name, $Value)
}

function Write-Banner {
    param([string]$Title)

    Write-Host ''
    Write-Host ('=' * 60) -ForegroundColor Cyan
    Write-Host $Title -ForegroundColor Cyan
    Write-Host ('=' * 60) -ForegroundColor Cyan
}

function New-PatchResult {
    param(
        [string]$CVE,
        [string]$Name,
        [string]$Component,
        [string]$Status,
        [string]$Evidence
    )

    [PSCustomObject]@{
        CVE       = $CVE
        Name      = $Name
        Component = $Component
        Status    = $Status
        Evidence  = $Evidence
    }
}

function Show-PatchResult {
    param($Result)

    $color = switch ($Result.Status) {
        'PATCHED'          { 'Green' }
        'KB DETECTED'      { 'Green' }
        'UPDATE OFFERED'   { 'Red' }
        'BELOW BASELINE'   { 'Red' }
        'RESTART REQUIRED' { 'Yellow' }
        default            { 'Yellow' }
    }

    Write-Host ''
    Write-Host (
        "{0} ({1})" -f $Result.CVE, $Result.Name
    ) -ForegroundColor White

    Write-Host (
        "Status       : {0}" -f $Result.Status
    ) -ForegroundColor $color

    Write-Field 'Component' $Result.Component
    Write-Field 'Evidence' $Result.Evidence
}

# ============================================================
# SYSTEM INFORMATION
# ============================================================

try {
    $os = Get-CimInstance Win32_OperatingSystem `
        -ErrorAction Stop
}
catch {
    Write-Host 'Unable to read operating system information.' `
        -ForegroundColor Red
    return
}

$cv = Get-ItemProperty `
    'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' `
    -ErrorAction SilentlyContinue

$build = [int]$os.BuildNumber

$revision = $null

if ($null -ne $cv.UBR) {
    $revision = [int]$cv.UBR
}

$fullBuild = if ($null -ne $revision) {
    "$build.$revision"
}
else {
    "$build"
}

$isServer = $os.ProductType -ne 1

$osType = if ($isServer) {
    'Windows Server'
}
else {
    'Windows Client'
}

$displayVersion = $cv.DisplayVersion

if (-not $displayVersion) {
    $displayVersion = $cv.ReleaseId
}

if (-not $displayVersion) {
    $displayVersion = 'Not available'
}

$architecture = $os.OSArchitecture

$isAdmin = (
    New-Object Security.Principal.WindowsPrincipal(
        [Security.Principal.WindowsIdentity]::GetCurrent()
    )
).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

# ============================================================
# OPERATING SYSTEM IDENTIFICATION
# ============================================================

$platform = switch ($build) {

    9200 {
        if ($isServer) { 'Windows Server 2012' }
        else { 'Windows 8' }
    }

    9600 {
        if ($isServer) { 'Windows Server 2012 R2' }
        else { 'Windows 8.1' }
    }

    10240 { 'Windows 10 Enterprise 2015 LTSB' }

    14393 {
        if ($isServer) { 'Windows Server 2016' }
        else { 'Windows 10 1607 LTSB' }
    }

    17763 {
        if ($isServer) { 'Windows Server 2019' }
        else { 'Windows 10 1809 LTSC' }
    }

    19044 { 'Windows 10 21H2 / LTSC' }
    19045 { 'Windows 10 22H2' }

    20348 { 'Windows Server 2022' }

    22000 { 'Windows 11 21H2' }
    22621 { 'Windows 11 22H2' }
    22631 { 'Windows 11 23H2' }

    25398 {
        if ($isServer) {
            'Windows Server 23H2'
        }
        else {
            'Windows build 25398'
        }
    }

    26100 {
        if ($isServer) {
            'Windows Server 2025'
        }
        else {
            'Windows 11 24H2 / LTSC'
        }
    }

    26200 { 'Windows 11 25H2' }
    26300 { 'Windows 11 build 26300' }
    28000 { 'Windows 11 26H1' }

    default {
        "$($os.Caption) - Build $build"
    }
}

# ============================================================
# INSTALLED KB INVENTORY
# ============================================================

$hotfixes = @()
$installedKBs = @()

try {
    $hotfixes = @(
        Get-CimInstance Win32_QuickFixEngineering `
            -ErrorAction Stop
    )

    $installedKBs += @(
        $hotfixes |
        Select-Object -ExpandProperty HotFixID
    )
}
catch {
    Write-Warning 'Unable to read Quick Fix Engineering inventory.'
}

# ============================================================
# DISM PACKAGE INVENTORY
# ============================================================

$packages = @()
$packageScanOK = $false

if ($isAdmin) {
    try {
        $packages = @(
            Get-WindowsPackage -Online -ErrorAction Stop
        )

        $packageScanOK = $true

        foreach ($package in $packages) {

            if ([string]$package.PackageState -ne 'Installed') {
                continue
            }

            $matchesFound = [regex]::Matches(
                [string]$package.PackageName,
                '(?i)KB\d{6,8}'
            )

            foreach ($item in $matchesFound) {
                $installedKBs += $item.Value.ToUpper()
            }
        }
    }
    catch {
        Write-Warning 'DISM package inventory unavailable.'
    }
}

$installedKBs = @(
    $installedKBs |
    Where-Object { $_ } |
    ForEach-Object {
        $_.ToString().Trim().ToUpper()
    } |
    Sort-Object -Unique
)

# ============================================================
# WINDOWS UPDATE METADATA
# ============================================================

$installedUpdates = @()
$offeredUpdates = @()
$updateScanOK = $false

$scanMode = if ($Online) {
    'Online - configured Windows Update service'
}
else {
    'Offline - local Windows Update metadata'
}

function Convert-UpdateMetadata {
    param($Updates)

    for ($i = 0; $i -lt $Updates.Count; $i++) {

        $update = $Updates.Item($i)

        $kbIDs = @(
            foreach ($id in $update.KBArticleIDs) {
                "KB$id"
            }
        )

        $cveIDs = @(
            foreach ($id in $update.CveIDs) {
                [string]$id
            }
        )

        [PSCustomObject]@{
            Title       = $update.Title
            KBs         = $kbIDs
            CVEs        = $cveIDs
            IsInstalled = $update.IsInstalled
        }
    }
}

Write-Host ''
Write-Host 'Scanning Windows security update metadata...' `
    -ForegroundColor Cyan

Write-Host "Scan mode: $scanMode"

try {
    $session = New-Object -ComObject Microsoft.Update.Session

    $searcher = $session.CreateUpdateSearcher()

    $searcher.Online = [bool]$Online

    $installedResult = $searcher.Search(
        "IsInstalled=1 and Type='Software'"
    )

    $installedUpdates = @(
        Convert-UpdateMetadata $installedResult.Updates
    )

    $offeredResult = $searcher.Search(
        "IsInstalled=0 and Type='Software' and IsHidden=0"
    )

    $offeredUpdates = @(
        Convert-UpdateMetadata $offeredResult.Updates
    )

    foreach ($update in $installedUpdates) {
        $installedKBs += @($update.KBs)
    }

    $updateScanOK = $true
}
catch {
    Write-Warning (
        "Windows Update metadata scan failed: " +
        $_.Exception.Message
    )
}

$installedKBs = @(
    $installedKBs |
    Where-Object { $_ } |
    Sort-Object -Unique
)

# ============================================================
# IIS / ASP.NET INVENTORY
# ============================================================

function Get-FeatureStatus {
    param(
        [string]$ServerFeature,
        [string]$ClientFeature
    )

    try {
        if ($isServer) {

            Import-Module ServerManager -ErrorAction Stop

            $feature = Get-WindowsFeature `
                -Name $ServerFeature `
                -ErrorAction Stop

            if (-not $feature) {
                return 'Not available'
            }

            return [string]$feature.InstallState
        }

        $feature = Get-WindowsOptionalFeature `
            -Online `
            -FeatureName $ClientFeature `
            -ErrorAction Stop

        return [string]$feature.State
    }
    catch {
        return 'Not verified'
    }
}

$iis = Get-FeatureStatus `
    -ServerFeature 'Web-Server' `
    -ClientFeature 'IIS-WebServerRole'

$asp = Get-FeatureStatus `
    -ServerFeature 'Web-Asp-Net45' `
    -ClientFeature 'IIS-ASPNET45'

function Get-ServiceStatus {
    param([string]$Name)

    $service = Get-Service `
        -Name $Name `
        -ErrorAction SilentlyContinue

    if ($service) {
        return [string]$service.Status
    }

    return 'Not found or inaccessible'
}

$w3svc = Get-ServiceStatus 'W3SVC'
$was = Get-ServiceStatus 'WAS'
$iisAdmin = Get-ServiceStatus 'IISADMIN'

$iisVersion = 'Not detected'

$iisRegistry = Get-ItemProperty `
    'HKLM:\SOFTWARE\Microsoft\InetStp' `
    -ErrorAction SilentlyContinue

if ($iisRegistry) {
    $iisVersion = $iisRegistry.VersionString
}

# ============================================================
# HTTP.SYS INVENTORY
# ============================================================

$httpDriver = Get-CimInstance Win32_SystemDriver `
    -Filter "Name='HTTP'" `
    -ErrorAction SilentlyContinue

$httpState = if ($httpDriver) {
    $httpDriver.State
}
else {
    'Not detected'
}

$httpPath = Join-Path `
    $env:SystemRoot `
    'System32\drivers\http.sys'

$httpVersion = 'Not detected'

if (Test-Path -LiteralPath $httpPath) {
    try {
        $httpVersion = (
            Get-Item -LiteralPath $httpPath
        ).VersionInfo.FileVersion
    }
    catch {
        $httpVersion = 'Not verified'
    }
}

# ============================================================
# .NET FRAMEWORK INVENTORY
# ============================================================

$net = Get-ItemProperty `
    'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' `
    -ErrorAction SilentlyContinue

$release = $net.Release

$netVersion = if (-not $release) {
    'Not detected'
}
elseif ($release -ge 533320) {
    '4.8.1 or later'
}
elseif ($release -ge 528040) {
    '4.8'
}
elseif ($release -ge 461808) {
    '4.7.2'
}
elseif ($release -ge 461308) {
    '4.7.1'
}
elseif ($release -ge 460798) {
    '4.7'
}
elseif ($release -ge 394802) {
    '4.6.2'
}
elseif ($release -ge 394254) {
    '4.6.1'
}
elseif ($release -ge 393295) {
    '4.6'
}
elseif ($release -ge 379893) {
    '4.5.2'
}
elseif ($release -ge 378675) {
    '4.5.1'
}
elseif ($release -ge 378389) {
    '4.5'
}
else {
    'Older or unknown version'
}

$net35 = Get-FeatureStatus `
    -ServerFeature 'NET-Framework-Core' `
    -ClientFeature 'NetFx3'

# ============================================================
# PENDING RESTART
# ============================================================

$pendingReasons = @()

$pendingPaths = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
)

foreach ($path in $pendingPaths) {
    if (Test-Path -LiteralPath $path) {
        $pendingReasons += $path
    }
}

$sessionManager = Get-ItemProperty `
    'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' `
    -ErrorAction SilentlyContinue

if ($sessionManager.PendingFileRenameOperations) {
    $pendingReasons += 'PendingFileRenameOperations'
}

try {
    $wuSystemInfo = New-Object -ComObject Microsoft.Update.SystemInfo

    if ($wuSystemInfo.RebootRequired) {
        $pendingReasons += 'Windows Update reboot required'
    }
}
catch {
    # COM restart evidence unavailable.
}

$pendingPackages = @(
    $packages | Where-Object {
        [string]$_.PackageState -in @(
            'InstallPending',
            'UninstallPending'
        )
    }
)

if ($pendingPackages.Count -gt 0) {
    $pendingReasons += 'Pending DISM package operation'
}

$pending = $pendingReasons.Count -gt 0

# ============================================================
# SECURITY PATCH BASELINE DATABASE
#
# IMPORTANT:
# Baselines must be specific to OS product and servicing channel.
# Do not copy Windows Server thresholds to Windows client.
# Do not compare Standard builds with Hotpatch builds.
# ============================================================

$baseline = $null
$channel = 'Not verified'

# Windows Server 2025
if ($isServer -and $build -eq 26100) {

    $activeChannel = $ServicingChannel

    if ($activeChannel -eq 'Auto') {

        if (
            $installedKBs -contains 'KB5143580' -or
            $installedKBs -contains 'KB5134635'
        ) {
            $activeChannel = 'Standard'
        }
    }

    if ($activeChannel -eq 'Standard') {

        $channel = 'Windows Server 2025 Standard servicing'

        $baseline = @{
            BleedMin = 34029
            IISMin   = 34034
            BleedKBs = @('KB5134635', 'KB5143580')
            IISKbs   = @('KB5143580')
            NetKBs   = @('KB5137282')
        }
    }
    else {
        $channel = "Windows Server 2025 / $activeChannel - baseline not verified"
    }
}

# Windows Server 2019
elseif ($isServer -and $build -eq 17763) {

    if ($ServicingChannel -ne 'Hotpatch') {

        $channel = 'Windows Server 2019 LTSC'

        $netKBs = @()

        if (
            $release -ge 528040 -and
            $release -lt 533320
        ) {
            $netKBs = @('KB5137289')
        }
        elseif (
            $release -ge 461808 -and
            $release -lt 528040
        ) {
            $netKBs = @('KB5137290')
        }

        $baseline = @{
            BleedMin = 9623
            IISMin   = 9625
            BleedKBs = @('KB5143582')
            IISKbs   = @('KB5143582')
            NetKBs   = $netKBs
        }
    }
}

# Windows 11 build 26300
elseif (-not $isServer -and $build -eq 26300) {

    $activeChannel = $ServicingChannel

    if ($activeChannel -eq 'Auto') {

        if ($revision -in @(10248,10251,10253)) {
            $activeChannel = 'Standard'
        }
        elseif ($revision -in @(10185,10187,10188)) {
            $activeChannel = 'Hotpatch'
        }
        elseif ($installedKBs -contains 'KB5143579') {
            $activeChannel = 'Standard'
        }
        elseif ($installedKBs -contains 'KB5143587') {
            $activeChannel = 'Hotpatch'
        }
    }

    if ($activeChannel -eq 'Standard') {

        $channel = 'Windows 11 build 26300 Standard'

        $baseline = @{
            BleedMin = 10248
            IISMin   = 10251
            BleedKBs = @('KB5143579')
            IISKbs   = @('KB5143579')
            NetKBs   = @('KB5137299')
        }
    }
    elseif ($activeChannel -eq 'Hotpatch') {

        $channel = 'Windows 11 build 26300 Hotpatch'

        $baseline = @{
            BleedMin = 10185
            IISMin   = 10187
            BleedKBs = @('KB5143587')
            IISKbs   = @('KB5143587')
            NetKBs   = @('KB5137299')
        }
    }
}

# Windows 11 24H2 / 25H2
elseif (
    -not $isServer -and
    $build -in @(26100,26200)
) {

    $channel = "$platform / OS security baseline not verified"

    $baseline = @{
        BleedMin = $null
        IISMin   = $null
        BleedKBs = @()
        IISKbs   = @()
        NetKBs   = @('KB5137282')
    }
}

# All other Windows releases
else {
    $channel = "$platform / metadata verification"
}

# ============================================================
# PATCH VERIFICATION ENGINE
# ============================================================

function Test-SecurityPatch {

    param(
        [string]$CVE,
        [string]$Name,
        [string]$Component,
        [string[]]$ExpectedKBs = @(),
        $MinimumRevision = $null,
        [switch]$IsDotNet
    )

    # 1. Check installed Windows Update CVE metadata.

    $matchedMetadata = @(
        $installedUpdates |
        Where-Object {
            $_.CVEs -contains $CVE
        }
    )

    # 2. Check exact installed KB evidence.

    $matchedKBs = @(
        $ExpectedKBs |
        Where-Object {
            $_ -and $installedKBs -contains $_
        }
    )

    # 3. Check whether an applicable target update is offered.

    $matchedOffered = @(
        $offeredUpdates |
        Where-Object {

            $update = $_

            $kbMatch = @(
                $update.KBs |
                Where-Object {
                    $ExpectedKBs -contains $_
                }
            ).Count -gt 0

            ($update.CVEs -contains $CVE) -or $kbMatch
        }
    )

    $status = 'NOT VERIFIED'
    $evidence = 'No confirmed KB, build or CVE metadata match.'

    # A known OS baseline is stronger than KB registration alone.

    if (
        -not $IsDotNet -and
        $null -ne $MinimumRevision -and
        $null -ne $revision
    ) {

        if ($revision -ge $MinimumRevision) {

            $status = 'PATCHED'

            $evidence = (
                "Current build $fullBuild meets " +
                "minimum build $build.$MinimumRevision."
            )

            if ($matchedKBs.Count -gt 0) {
                $evidence += (
                    ' Installed KB: ' +
                    ($matchedKBs -join ', ')
                )
            }
        }
        else {

            $status = 'BELOW BASELINE'

            $evidence = (
                "Current build $fullBuild is below " +
                "$build.$MinimumRevision."
            )

            if ($matchedKBs.Count -gt 0) {
                $evidence += ' Matching KB recorded; reconcile servicing state.'
            }
        }
    }
    elseif ($matchedMetadata.Count -gt 0) {

        $status = 'PATCHED'

        $evidence = (
            'Installed Windows Update CVE metadata: ' +
            (($matchedMetadata |
                Select-Object -ExpandProperty Title) -join '; ')
        )
    }
    elseif ($matchedKBs.Count -gt 0) {

        $status = 'KB DETECTED'

        $evidence = (
            'Matching KB registered: ' +
            ($matchedKBs -join ', ') +
            '. Confirm applicability and deployment.'
        )
    }
    elseif ($matchedOffered.Count -gt 0) {

        $status = 'UPDATE OFFERED'

        $evidence = (
            ($matchedOffered |
                Select-Object -ExpandProperty Title) -join '; '
        )
    }
    elseif ($ExpectedKBs.Count -gt 0) {

        $evidence = (
            'Expected KB: ' +
            ($ExpectedKBs -join ', ') +
            '. Check for applicable superseding updates.'
        )
    }

    # Do not silently ignore conflicting offered-update evidence.

    if (
        $matchedOffered.Count -gt 0 -and
        $status -in @('PATCHED','KB DETECTED')
    ) {
        $status = 'NOT VERIFIED'

        $evidence += (
            ' A matching update is also offered. ' +
            'Reconcile installed and offered metadata.'
        )
    }

    # Pending reboot means active protection is not fully confirmed.

    if (
        $pending -and
        $status -in @('PATCHED','KB DETECTED')
    ) {
        $status = 'RESTART REQUIRED'

        $evidence += ' A system restart flag is present.'
    }

    return New-PatchResult `
        -CVE $CVE `
        -Name $Name `
        -Component $Component `
        -Status $status `
        -Evidence $evidence
}

# ============================================================
# EXECUTE CVE CHECKS
# ============================================================

$bleedKBs = @()
$iisKBs = @()
$netKBs = @()

$bleedMin = $null
$iisMin = $null

if ($baseline) {
    $bleedKBs = @($baseline.BleedKBs)
    $iisKBs = @($baseline.IISKbs)
    $netKBs = @($baseline.NetKBs)

    $bleedMin = $baseline.BleedMin
    $iisMin = $baseline.IISMin
}

$results = @()

$results += Test-SecurityPatch `
    -CVE 'CVE-2026-145705' `
    -Name 'IIS2Bleed' `
    -Component 'Windows HTTP.sys' `
    -ExpectedKBs $bleedKBs `
    -MinimumRevision $bleedMin

$results += Test-SecurityPatch `
    -CVE 'CVE-2026-105519' `
    -Name 'Emergency IIS fix' `
    -Component 'Microsoft IIS' `
    -ExpectedKBs $iisKBs `
    -MinimumRevision $iisMin

$results += Test-SecurityPatch `
    -CVE 'CVE-2026-142748' `
    -Name 'NemesIIS' `
    -Component '.NET Framework / ASP.NET' `
    -ExpectedKBs $netKBs `
    -IsDotNet

# ============================================================
# SYSTEM REPORT
# ============================================================

Write-Banner '       UNIVERSAL WINDOWS SECURITY PATCH CHECKER'

Write-Host '             IIS / HTTP.sys / ASP.NET' `
    -ForegroundColor Cyan

Write-Section 'SYSTEM INFORMATION'

Write-Field 'Computer name' $env:COMPUTERNAME
Write-Field 'Operating system' $os.Caption
Write-Field 'Detected platform' $platform
Write-Field 'OS type' $osType
Write-Field 'OS version' $os.Version
Write-Field 'OS build' $fullBuild
Write-Field 'Display version' $displayVersion
Write-Field 'Edition' $cv.EditionID
Write-Field 'Installation type' $cv.InstallationType
Write-Field 'Architecture' $architecture
Write-Field 'PowerShell version' $PSVersionTable.PSVersion
Write-Field 'Administrator' $isAdmin
Write-Field 'Last restart' $os.LastBootUpTime
Write-Field 'Scan date' (Get-Date)
Write-Field 'Servicing channel' $channel

if (-not $isAdmin) {
    Write-Warning 'Run as Administrator for full inventory.'
}

# ============================================================
# WINDOWS UPDATE REPORT
# ============================================================

Write-Section 'WINDOWS UPDATE SCAN'

Write-Field 'Scan mode' $scanMode
Write-Field 'Scan completed' $updateScanOK
Write-Field 'Installed metadata' $installedUpdates.Count
Write-Field 'Offered updates' $offeredUpdates.Count
Write-Field 'Registered KBs' $installedKBs.Count
Write-Field 'DISM scan completed' $packageScanOK
Write-Field 'DISM packages' $packages.Count

if (-not $Online) {
    Write-Host ''
    Write-Host 'Offline metadata may be incomplete or outdated.' `
        -ForegroundColor Yellow
}

# ============================================================
# PATCH RESULTS
# ============================================================

Write-Section 'PATCH STATUS'

foreach ($result in $results) {
    Show-PatchResult $result
}

# ============================================================
# IIS REPORT
# ============================================================

Write-Section 'IIS INVENTORY'

Write-Field 'IIS feature' $iis
Write-Field 'IIS version' $iisVersion
Write-Field 'IIS web service' $w3svc
Write-Field 'WAS service' $was
Write-Field 'IIS Admin service' $iisAdmin
Write-Field 'ASP.NET feature' $asp

if ($iis -in @('Available','Disabled','Removed')) {

    Write-Host ''
    Write-Host 'IIS feature is not currently enabled.' `
        -ForegroundColor Yellow

    Write-Host 'This does not establish HTTP.sys patch status.'
}

# ============================================================
# HTTP.SYS REPORT
# ============================================================

Write-Section 'HTTP.SYS INVENTORY'

Write-Field 'HTTP driver state' $httpState
Write-Field 'HTTP driver version' $httpVersion

Write-Host ''
Write-Host 'HTTP.sys can be used by services other than IIS.'
Write-Host 'Driver file version is inventory evidence only.'

# ============================================================
# .NET REPORT
# ============================================================

Write-Section '.NET FRAMEWORK INVENTORY'

Write-Field '.NET Framework 4.x' $netVersion
Write-Field '.NET release number' $release
Write-Field '.NET Framework 3.5' $net35

Write-Host ''
Write-Host 'Framework release number does not confirm security patch level.'

# ============================================================
# RESTART REPORT
# ============================================================

Write-Section 'RESTART STATUS'

if ($pending) {

    Write-Host 'Pending restart flag detected: YES' `
        -ForegroundColor Yellow

    foreach ($reason in $pendingReasons) {
        Write-Host " - $reason"
    }
}
else {
    Write-Host 'Pending restart flag detected: NO' `
        -ForegroundColor Green
}

# ============================================================
# INSTALLED KB REPORT
# ============================================================

Write-Section 'RECENT INSTALLED KB UPDATES'

if ($hotfixes.Count -gt 0) {

    $hotfixes |
        Sort-Object InstalledOn -Descending |
        Select-Object -First 20 `
            HotFixID, Description, InstalledOn |
        Format-Table -AutoSize |
        Out-Host
}
else {
    Write-Host 'No QFE hotfix records returned.'
}

Write-Section 'ALL REGISTERED KB EVIDENCE'

if ($installedKBs.Count -gt 0) {
    Write-Host ($installedKBs -join ', ')
}
else {
    Write-Host 'No KB evidence returned.'
}

# ============================================================
# DISM PACKAGE REPORT
# ============================================================

Write-Section 'RECENT SERVICING PACKAGES'

$recentPackages = @(
    $packages |
    Where-Object {
        $_.PackageName -match 'RollupFix|DotNet|ServicingStack'
    } |
    Sort-Object InstallTime -Descending |
    Select-Object -First 15
)

if ($recentPackages.Count -gt 0) {

    $recentPackages |
        Select-Object PackageName, PackageState, InstallTime |
        Format-Table -Wrap |
        Out-Host
}
else {
    Write-Host 'No matching servicing package records.'
}

# ============================================================
# AVAILABLE UPDATE REPORT
# ============================================================

Write-Section 'AVAILABLE SECURITY UPDATE EVIDENCE'

$securityUpdates = @(
    $offeredUpdates |
    Where-Object {
        $_.CVEs.Count -gt 0 -or
        $_.Title -match 'Security|Cumulative|Servicing Stack'
    }
)

if ($securityUpdates.Count -gt 0) {

    foreach ($update in $securityUpdates) {

        Write-Host ''
        Write-Host $update.Title -ForegroundColor Yellow

        Write-Field 'KB' ($update.KBs -join ', ')
        Write-Field 'CVE' ($update.CVEs -join ', ')
    }
}
else {
    Write-Host 'No matching security update metadata returned.'
    Write-Host 'This does not prove that Windows is fully patched.'
}

# ============================================================
# SECURITY SUMMARY
# ============================================================

$patchedCount = @(
    $results |
    Where-Object { $_.Status -eq 'PATCHED' }
).Count

$kbCount = @(
    $results |
    Where-Object { $_.Status -eq 'KB DETECTED' }
).Count

$missingCount = @(
    $results |
    Where-Object {
        $_.Status -in @(
            'BELOW BASELINE',
            'UPDATE OFFERED'
        )
    }
).Count

$restartCount = @(
    $results |
    Where-Object {
        $_.Status -eq 'RESTART REQUIRED'
    }
).Count

$unknownCount = @(
    $results |
    Where-Object {
        $_.Status -eq 'NOT VERIFIED'
    }
).Count

Write-Section 'SECURITY SUMMARY'

Write-Field 'Target CVEs' $results.Count
Write-Field 'Patched' $patchedCount
Write-Field 'KB detected' $kbCount
Write-Field 'Update required' $missingCount
Write-Field 'Restart verification' $restartCount
Write-Field 'Not verified' $unknownCount

Write-Host ''

if ($missingCount -gt 0) {

    Write-Host 'ACTION REQUIRED: Update or reconcile patch state.' `
        -ForegroundColor Red
}
elseif ($pending) {

    Write-Host 'RESTART VERIFICATION REQUIRED.' `
        -ForegroundColor Yellow
}
elseif ($patchedCount -eq $results.Count) {

    Write-Host 'ALL TARGET PATCHES DETECTED.' `
        -ForegroundColor Green
}
elseif (($patchedCount + $kbCount) -eq $results.Count) {

    Write-Host 'PATCH EVIDENCE FOUND FOR ALL TARGET CVEs.' `
        -ForegroundColor Green

    Write-Host 'Confirm KB applicability before closing the security ticket.' `
        -ForegroundColor Yellow
}
else {

    Write-Host 'VERIFICATION REQUIRED: Patch evidence is incomplete.' `
        -ForegroundColor Yellow
}

# ============================================================
# RECOMMENDED ACTION
# ============================================================

Write-Section 'RECOMMENDED ACTION'

if (-not $Online) {

    Write-Host '1. Refresh Windows Update metadata if permitted:'

    Write-Host '   .\Check-IISSecurityPatch.ps1 -Online' `
        -ForegroundColor Cyan
}
else {
    Write-Host '1. Review the configured Windows Update source.'
}

Write-Host '2. Verify applicable updates in Microsoft Security Update Guide.'
Write-Host '3. Check the correct OS edition and servicing channel.'
Write-Host '4. Install approved missing or superseding security updates.'
Write-Host '5. Follow update-specific restart requirements.'
Write-Host '6. Run this checker again after deployment.'
Write-Host '7. Patch Windows before enabling IIS.'

# ============================================================
# OFFICIAL REFERENCES
# ============================================================

Write-Section 'OFFICIAL SECURITY REFERENCES'

Write-Host 'IIS2Bleed:'
Write-Host 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705'

Write-Host ''
Write-Host 'Emergency IIS fix:'
Write-Host 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519'

Write-Host ''
Write-Host 'NemesIIS:'
Write-Host 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'

Write-Host ''
Write-Host 'Windows Update Catalog:'
Write-Host 'https://www.catalog.update.microsoft.com/'

Write-Host ''
Write-Host 'Windows Server Release Information:'
Write-Host 'https://learn.microsoft.com/windows/release-health/windows-server-release-info'

Write-Host ''
Write-Host 'Windows Client Release Information:'
Write-Host 'https://learn.microsoft.com/windows/release-health/'

# ============================================================
# LIMITATIONS
# ============================================================

Write-Section 'IMPORTANT LIMITATIONS'

Write-Host 'This is a read-only inventory and patch evidence checker.'
Write-Host 'It is not an exploitation or compromise scanner.'
Write-Host 'No services, updates or restart settings are modified.'
Write-Host 'Offline metadata may be incomplete.'
Write-Host 'WSUS may not offer every published security update.'
Write-Host 'QFE does not expose every installed package.'
Write-Host 'Superseding updates may omit earlier CVE and KB identifiers.'
Write-Host 'A newer .NET release number does not prove patch installation.'
Write-Host 'OS build comparison requires the correct servicing channel.'
Write-Host 'ESU eligibility and Windows lifecycle must be checked separately.'
Write-Host 'An unknown baseline does not mean a vulnerability is absent.'
Write-Host 'No restart flag does not guarantee a restart is unnecessary.'
Write-Host 'Internet exposure and active exploitation were not tested.'

Write-Banner '                    SCAN COMPLETED'

if (-not $NoPause) {
    Read-Host 'Press Enter to continue' | Out-Null
}

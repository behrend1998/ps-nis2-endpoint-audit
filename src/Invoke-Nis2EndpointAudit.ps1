<#
.SYNOPSIS
    Führt ein technisches NIS-2 Endpoint-Compliance-Audit (Art. 21 Abs. 2) auf Windows 10/11 durch.
.DESCRIPTION
    Prüft 12 Sicherheitskontrollen aus den Bereichen Kryptografie, Zugriffskontrolle,
    Patch-Management, Cyberhygiene und Logging, berechnet einen prozentualen Compliance-Score
    und erstellt HTML-, CSV- sowie optional JSON-Berichte (direkt kompatibel mit ai-log-analyzer).
.PARAMETER OutputDirectory
    Zielordner für die Audit-Berichte (Standard: .\reports).
.PARAMETER ExportJson
    Exportiert den Audit-Bericht zusätzlich als JSON (ideal für lokale Offline-KI-Auswertung mit ai-log-analyzer).
.PARAMETER Anonymize
    Maskiert den Hostnamen im Bericht (z. B. CLIENT-NIS2-AUDIT).
.PARAMETER OpenReport
    Öffnet den HTML-Bericht nach Abschluss direkt im Standardbrowser.
.EXAMPLE
    .\src\Invoke-Nis2EndpointAudit.ps1 -Anonymize -ExportJson -OpenReport
#>

[CmdletBinding()]
param (
    [Parameter()]
    [string]$OutputDirectory,

    [Parameter()]
    [switch]$ExportJson,

    [Parameter()]
    [switch]$Anonymize,

    [Parameter()]
    [switch]$OpenReport
)

$ErrorActionPreference = 'Stop'

$scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $OutputDirectory) {
    $OutputDirectory = [System.IO.Path]::GetFullPath((Join-Path -Path $scriptRoot -ChildPath '..\reports'))
}

# Module laden
. (Join-Path -Path $scriptRoot -ChildPath 'Modules\Test-Nis2Controls.ps1')
. (Join-Path -Path $scriptRoot -ChildPath 'Modules\Export-Nis2HtmlReport.ps1')

Write-Host ''
Write-Host '============================================================' -ForegroundColor Cyan
Write-Host '  ps-nis2-endpoint-audit – Technischer NIS-2 Quick-Check    ' -ForegroundColor Cyan
Write-Host '============================================================' -ForegroundColor Cyan

$controls = Test-Nis2Controls

$passCount = @($controls | Where-Object { $_.Status -eq 'PASS' }).Count
$warnCount = @($controls | Where-Object { $_.Status -eq 'WARN' }).Count
$failCount = @($controls | Where-Object { $_.Status -eq 'FAIL' }).Count
$infoCount = @($controls | Where-Object { $_.Status -eq 'INFO' }).Count
$evaluated = $passCount + $warnCount + $failCount

# Scoring: PASS = 1.0, WARN = 0.5, FAIL = 0.0 (INFO neutral, z. B. wenn ohne Adminrechte gestartet)
$scorePercent = if ($evaluated -gt 0) {
    [math]::Round((($passCount + ($warnCount * 0.5)) / $evaluated) * 100, 1)
}
else {
    0
}

$now = Get-Date
$hostName = if ($Anonymize) { 'CLIENT-NIS2-AUDIT' } else { $env:COMPUTERNAME }

$auditResult = [PSCustomObject]@{
    Standard     = 'NIS-2 (EU 2022/2555) Art. 21 Abs. 2'
    Timestamp    = $now.ToString('dd.MM.yyyy HH:mm:ss')
    ComputerName = $hostName
    Anonymized   = $Anonymize.IsPresent
    ScorePercent = $scorePercent
    Summary      = [PSCustomObject]@{
        Total = $controls.Count
        Pass  = $passCount
        Warn  = $warnCount
        Fail  = $failCount
        Info  = $infoCount
    }
    Controls     = $controls
}

if (-not (Test-Path -Path $OutputDirectory)) {
    New-Item -Path $OutputDirectory -ItemType Directory -Force | Out-Null
}

$stamp = $now.ToString('yyyyMMdd_HHmmss')
$safeHost = $hostName -replace '[^a-zA-Z0-9_-]', '_'
$htmlPath = Join-Path -Path $OutputDirectory -ChildPath "NIS2_Audit_${safeHost}_${stamp}.html"
$csvPath = Join-Path -Path $OutputDirectory -ChildPath "NIS2_Audit_${safeHost}_${stamp}.csv"

Export-Nis2HtmlReport -AuditResult $auditResult -OutputPath $htmlPath | Out-Null

$csvParams = @{
    Path              = $csvPath
    NoTypeInformation = $true
    Delimiter         = ';'
    Encoding          = 'UTF8'
}
$controls | Export-Csv @csvParams

$jsonPath = $null
if ($ExportJson) {
    $jsonPath = Join-Path -Path $OutputDirectory -ChildPath "NIS2_Audit_${safeHost}_${stamp}.json"
    $utf8Bom = New-Object System.Text.UTF8Encoding($true)
    [System.IO.File]::WriteAllText($jsonPath, ($auditResult | ConvertTo-Json -Depth 6), $utf8Bom)
}

# Konsolen-Ausgabe
foreach ($c in $controls) {
    $color = switch ($c.Status) {
        'PASS' { 'Green' }
        'WARN' { 'Yellow' }
        'FAIL' { 'Red' }
        default { 'Gray' }
    }
    Write-Host ("  [{0,-4}] {1,-12} {2}" -f $c.Status, $c.ControlId, $c.Title) -ForegroundColor $color
}

Write-Host '------------------------------------------------------------' -ForegroundColor DarkGray
Write-Host ("  NIS-2 Compliance-Score : {0}%  (PASS: {1} | WARN: {2} | FAIL: {3} | INFO: {4})" -f $scorePercent, $passCount, $warnCount, $failCount, $infoCount) -ForegroundColor Cyan
Write-Host ''
Write-Host "HTML-Bericht : $htmlPath" -ForegroundColor Green
Write-Host "CSV-Nachweis : $csvPath" -ForegroundColor Green
if ($jsonPath) {
    Write-Host "JSON-Export  : $jsonPath" -ForegroundColor Green
}
Write-Host ''

if ($OpenReport) {
    Start-Process -FilePath $htmlPath
}

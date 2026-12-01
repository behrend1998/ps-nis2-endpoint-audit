<#
.SYNOPSIS
    Erzeugt einen Audit-fähigen, offline nutzbaren HTML5-Compliance-Bericht für NIS-2.
#>

function Export-Nis2HtmlReport {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [PSCustomObject]$AuditResult,

        [Parameter(Mandatory)]
        [string]$OutputPath
    )

    $ErrorActionPreference = 'Stop'

    function ConvertTo-SafeHtml {
        param ([AllowNull()][object]$Value)
        if ($null -eq $Value) { return '-' }
        return [System.Net.WebUtility]::HtmlEncode([string]$Value)
    }

    function Get-Badge {
        param ([string]$Status)
        switch ($Status) {
            'PASS' { return '<span class="badge pass">PASS</span>' }
            'WARN' { return '<span class="badge warn">WARN</span>' }
            'FAIL' { return '<span class="badge fail">FAIL</span>' }
            default { return '<span class="badge info">INFO</span>' }
        }
    }

    $scoreColor = if ($AuditResult.ScorePercent -ge 80) { '#4ade80' } elseif ($AuditResult.ScorePercent -ge 60) { '#fbbf24' } else { '#f87171' }

    $rows = foreach ($c in $AuditResult.Controls) {
        "<tr>
            <td><code>$(ConvertTo-SafeHtml $c.ControlId)</code></td>
            <td><strong>$(ConvertTo-SafeHtml $c.Nis2Reference)</strong></td>
            <td>$(ConvertTo-SafeHtml $c.Category)</td>
            <td><strong>$(ConvertTo-SafeHtml $c.Title)</strong></td>
            <td>$(Get-Badge -Status $c.Status)</td>
            <td>$(ConvertTo-SafeHtml $c.Finding)</td>
            <td>$(ConvertTo-SafeHtml $c.Recommendation)</td>
        </tr>"
    }

    $html = @"
<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>NIS-2 Endpoint Compliance Audit – $(ConvertTo-SafeHtml $AuditResult.ComputerName)</title>
<style>
  :root { --bg: #0f172a; --card: #1e293b; --border: #334155; --text: #f1f5f9; --muted: #94a3b8; }
  * { box-sizing: border-box; }
  body { margin: 0; padding: 24px; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: var(--bg); color: var(--text); }
  .wrap { max-width: 1280px; margin: 0 auto; }
  header { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 20px 24px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px; margin-bottom: 18px; }
  header h1 { margin: 0; font-size: 1.4rem; }
  header p { margin: 4px 0 0; color: var(--muted); font-size: 0.9rem; }
  .score { font-size: 2rem; font-weight: 800; color: $scoreColor; text-align: right; }
  .score small { display: block; font-size: 0.78rem; color: var(--muted); font-weight: 500; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; margin-bottom: 18px; }
  .kpi { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 18px; }
  .kpi small { color: var(--muted); }
  .kpi h2 { margin: 6px 0 0; font-size: 1.4rem; }
  .table-box { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px 20px; overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
  th, td { text-align: left; padding: 10px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th:nth-child(1), td:nth-child(1), th:nth-child(2), td:nth-child(2) { white-space: nowrap; }
  th { color: var(--muted); background: rgba(15,23,42,.45); }
  code { background: rgba(15,23,42,.7); color: #7dd3fc; padding: 2px 6px; border-radius: 4px; font-family: Consolas, monospace; font-size: 0.85em; }
  .badge { padding: 3px 9px; border-radius: 999px; font-size: 0.74rem; font-weight: 700; display: inline-block; }
  .pass { background: rgba(34,197,94,.2); color: #4ade80; border: 1px solid rgba(34,197,94,.4); }
  .warn { background: rgba(245,158,11,.2); color: #fbbf24; border: 1px solid rgba(245,158,11,.4); }
  .fail { background: rgba(239,68,68,.2); color: #f87171; border: 1px solid rgba(239,68,68,.4); }
  .info { background: rgba(100,116,139,.25); color: #cbd5e1; border: 1px solid rgba(100,116,139,.4); }
  footer { text-align: center; color: var(--muted); font-size: 0.8rem; margin-top: 20px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>NIS-2 Endpoint Compliance Audit (Art. 21 Abs. 2)</h1>
      <p>Host: <strong>$(ConvertTo-SafeHtml $AuditResult.ComputerName)</strong> &middot; Erstellt: $(ConvertTo-SafeHtml $AuditResult.Timestamp) &middot; Modus: $(if ($AuditResult.Anonymized) { 'Anonymisiert' } else { 'Standard' })</p>
    </div>
    <div class="score">$($AuditResult.ScorePercent)%<small>Compliance-Score (bewertete Kontrollen)</small></div>
  </header>

  <div class="kpis">
    <div class="kpi"><small>Kontrollen gesamt</small><h2>$($AuditResult.Summary.Total)</h2></div>
    <div class="kpi"><small>Bestanden (PASS)</small><h2 style="color:#4ade80;">$($AuditResult.Summary.Pass)</h2></div>
    <div class="kpi"><small>Warnung (WARN)</small><h2 style="color:#fbbf24;">$($AuditResult.Summary.Warn)</h2></div>
    <div class="kpi"><small>Handlungsbedarf (FAIL)</small><h2 style="color:#f87171;">$($AuditResult.Summary.Fail)</h2></div>
    <div class="kpi"><small>Hinweis / Adminrechte (INFO)</small><h2 style="color:#cbd5e1;">$($AuditResult.Summary.Info)</h2></div>
  </div>

  <div class="table-box">
    <table>
      <thead><tr><th>ID</th><th>NIS-2 Ref.</th><th>Bereich</th><th>Kontrolle</th><th>Status</th><th>Befund</th><th>Empfehlung</th></tr></thead>
      <tbody>$($rows -join "`n")</tbody>
    </table>
  </div>

  <footer>
    Erstellt mit <strong>ps-nis2-endpoint-audit</strong> &middot; Technischer Quick-Check (ersetzt keine vollständige juristische NIS-2-Zertifizierung).
  </footer>
</div>
</body>
</html>
"@

    $dir = Split-Path -Path $OutputPath -Parent
    if ($dir -and -not (Test-Path -Path $dir)) {
        New-Item -Path $dir -ItemType Directory -Force | Out-Null
    }
    $utf8Bom = New-Object System.Text.UTF8Encoding($true)
    [System.IO.File]::WriteAllText($OutputPath, $html, $utf8Bom)
    return $OutputPath
}

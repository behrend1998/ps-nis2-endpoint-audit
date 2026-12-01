<#
.SYNOPSIS
    Führt technische Sicherheits- und Compliance-Prüfungen gemäß NIS-2 (Art. 21 Abs. 2) durch.
.DESCRIPTION
    Prüft 12 praxisnahe Endpoint-Kontrollpunkte auf Windows 10/11 Clients und ordnet
    jedes Ergebnis einer konkreten Maßnahme aus Artikel 21 Abs. 2 der NIS-2-Richtlinie zu.
    Läuft auch ohne Administratorrechte stabil (fehlende Rechte werden sauber als INFO markiert).
#>

function Test-Nis2Controls {
    [CmdletBinding()]
    param ()

    $ErrorActionPreference = 'Stop'
    $controls = @()

    function New-ControlResult {
        param (
            [string]$Id,
            [string]$Nis2Ref,
            [string]$Category,
            [string]$Title,
            [ValidateSet('PASS', 'WARN', 'FAIL', 'INFO')]
            [string]$Status,
            [string]$Finding,
            [string]$Recommendation
        )
        return [PSCustomObject]@{
            ControlId      = $Id
            Nis2Reference  = $Nis2Ref
            Category       = $Category
            Title          = $Title
            Status         = $Status
            Finding        = $Finding
            Recommendation = $Recommendation
        }
    }

    # --- 1. Kryptografie & Datenschutz (Art. 21 Abs. 2 lit. h) ---

    # 1.1 BitLocker auf Systemlaufwerk
    try {
        $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
        if ($bl.ProtectionStatus -eq 'On' -and $bl.VolumeStatus -eq 'FullyEncrypted') {
            $controls += New-ControlResult -Id 'NIS2-CRY-01' -Nis2Ref 'Art. 21(2)(h)' -Category 'Kryptografie' `
                -Title 'BitLocker-Laufwerksverschlüsselung' -Status 'PASS' `
                -Finding "Aktiv auf $($env:SystemDrive) ($($bl.EncryptionMethod))" `
                -Recommendation 'Keine Maßnahme erforderlich.'
        }
        else {
            $controls += New-ControlResult -Id 'NIS2-CRY-01' -Nis2Ref 'Art. 21(2)(h)' -Category 'Kryptografie' `
                -Title 'BitLocker-Laufwerksverschlüsselung' -Status 'FAIL' `
                -Finding "ProtectionStatus=$($bl.ProtectionStatus), VolumeStatus=$($bl.VolumeStatus)" `
                -Recommendation 'BitLocker über Intune Disk-Encryption-Policy oder Gruppenrichtlinie aktivieren und Recovery-Key in Entra ID sichern.'
        }
    }
    catch {
        $controls += New-ControlResult -Id 'NIS2-CRY-01' -Nis2Ref 'Art. 21(2)(h)' -Category 'Kryptografie' `
            -Title 'BitLocker-Laufwerksverschlüsselung' -Status 'INFO' `
            -Finding 'Nicht auslesbar (Administratorrechte erforderlich)' `
            -Recommendation 'Skript als Administrator ausführen, um den BitLocker-Status zu verifizieren.'
    }

    # 1.2 Veraltetes SMBv1 deaktiviert
    try {
        $smb = Get-SmbServerConfiguration -ErrorAction Stop
        if (-not $smb.EnableSMB1Protocol) {
            $controls += New-ControlResult -Id 'NIS2-CRY-02' -Nis2Ref 'Art. 21(2)(h)' -Category 'Kryptografie' `
                -Title 'SMBv1-Protokoll deaktiviert' -Status 'PASS' `
                -Finding 'SMBv1 ist deaktiviert (SMBv2/v3 aktiv)' `
                -Recommendation 'Keine Maßnahme erforderlich.'
        }
        else {
            $controls += New-ControlResult -Id 'NIS2-CRY-02' -Nis2Ref 'Art. 21(2)(h)' -Category 'Kryptografie' `
                -Title 'SMBv1-Protokoll deaktiviert' -Status 'FAIL' `
                -Finding 'Unsicheres SMBv1-Protokoll ist aktiviert' `
                -Recommendation 'SMBv1 deaktivieren (Set-SmbServerConfiguration -EnableSMB1Protocol $false).'
        }
    }
    catch {
        $controls += New-ControlResult -Id 'NIS2-CRY-02' -Nis2Ref 'Art. 21(2)(h)' -Category 'Kryptografie' `
            -Title 'SMBv1-Protokoll deaktiviert' -Status 'INFO' `
            -Finding 'SMB-Konfiguration konnte nicht abgefragt werden' `
            -Recommendation 'Als Administrator erneut prüfen.'
    }

    # --- 2. Zugriffskontrolle & Least Privilege (Art. 21 Abs. 2 lit. i) ---

    # 2.1 Benutzerkontensteuerung (UAC) aktiv
    try {
        $uac = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'EnableLUA' -ErrorAction Stop
        if ($uac.EnableLUA -eq 1) {
            $controls += New-ControlResult -Id 'NIS2-IAM-01' -Nis2Ref 'Art. 21(2)(i)' -Category 'Zugriffskontrolle' `
                -Title 'Benutzerkontensteuerung (UAC)' -Status 'PASS' `
                -Finding 'UAC ist aktiviert (EnableLUA = 1)' `
                -Recommendation 'Keine Maßnahme erforderlich.'
        }
        else {
            $controls += New-ControlResult -Id 'NIS2-IAM-01' -Nis2Ref 'Art. 21(2)(i)' -Category 'Zugriffskontrolle' `
                -Title 'Benutzerkontensteuerung (UAC)' -Status 'FAIL' `
                -Finding 'UAC ist deaktiviert (EnableLUA = 0)' `
                -Recommendation 'UAC aktivieren, um unbemerkte Privilegienerweiterungen zu verhindern.'
        }
    }
    catch {
        $controls += New-ControlResult -Id 'NIS2-IAM-01' -Nis2Ref 'Art. 21(2)(i)' -Category 'Zugriffskontrolle' `
            -Title 'Benutzerkontensteuerung (UAC)' -Status 'INFO' `
            -Finding 'Registry-Wert konnte nicht gelesen werden' `
            -Recommendation 'UAC-Einstellungen manuell prüfen.'
    }

    # 2.2 Lokales Gastkonto deaktiviert (Well-Known RID 501)
    try {
        $guest = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1
        if ($guest -and -not $guest.Enabled) {
            $controls += New-ControlResult -Id 'NIS2-IAM-02' -Nis2Ref 'Art. 21(2)(i)' -Category 'Zugriffskontrolle' `
                -Title 'Lokales Gastkonto deaktiviert' -Status 'PASS' `
                -Finding "Konto '$($guest.Name)' ist deaktiviert" `
                -Recommendation 'Keine Maßnahme erforderlich.'
        }
        else {
            $controls += New-ControlResult -Id 'NIS2-IAM-02' -Nis2Ref 'Art. 21(2)(i)' -Category 'Zugriffskontrolle' `
                -Title 'Lokales Gastkonto deaktiviert' -Status 'FAIL' `
                -Finding 'Lokales Gastkonto ist aktiviert' `
                -Recommendation 'Gastkonto sofort deaktivieren (Disable-LocalUser).'
        }
    }
    catch {
        $controls += New-ControlResult -Id 'NIS2-IAM-02' -Nis2Ref 'Art. 21(2)(i)' -Category 'Zugriffskontrolle' `
            -Title 'Lokales Gastkonto deaktiviert' -Status 'INFO' `
            -Finding 'Lokale Benutzer konnten nicht abgefragt werden' `
            -Recommendation 'Lokale Konten als Administrator prüfen.'
    }

    # 2.3 Anzahl lokaler Administratoren (Well-Known SID S-1-5-32-544)
    try {
        $adminGroup = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop
        $members = @(Get-LocalGroupMember -Group $adminGroup.Name -ErrorAction Stop)
        if ($members.Count -le 2) {
            $controls += New-ControlResult -Id 'NIS2-IAM-03' -Nis2Ref 'Art. 21(2)(i)' -Category 'Zugriffskontrolle' `
                -Title 'Begrenzte lokale Administratoren' -Status 'PASS' `
                -Finding "$($members.Count) Mitglied(er) in der lokalen Admin-Gruppe" `
                -Recommendation 'Regelmäßige Überprüfung beibehalten (Least Privilege).'
        }
        else {
            $controls += New-ControlResult -Id 'NIS2-IAM-03' -Nis2Ref 'Art. 21(2)(i)' -Category 'Zugriffskontrolle' `
                -Title 'Begrenzte lokale Administratoren' -Status 'WARN' `
                -Finding "$($members.Count) Mitglieder in der lokalen Admin-Gruppe gefunden" `
                -Recommendation 'Nicht benötigte lokale Admin-Rechte entziehen (z. B. via Windows LAPS / Intune Account Protection).'
        }
    }
    catch {
        $controls += New-ControlResult -Id 'NIS2-IAM-03' -Nis2Ref 'Art. 21(2)(i)' -Category 'Zugriffskontrolle' `
            -Title 'Begrenzte lokale Administratoren' -Status 'INFO' `
            -Finding 'Mitglieder der lokalen Admin-Gruppe nicht abrufbar' `
            -Recommendation 'Mit lokalen Adminrechten prüfen.'
    }

    # 2.4 RDP-Absicherung (entweder RDP aus oder NLA aktiv)
    try {
        $rdpKey = Get-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -ErrorAction Stop
        if ($rdpKey.fDenyTSConnections -eq 1) {
            $controls += New-ControlResult -Id 'NIS2-IAM-04' -Nis2Ref 'Art. 21(2)(i)' -Category 'Zugriffskontrolle' `
                -Title 'Remote Desktop (RDP) Absicherung' -Status 'PASS' `
                -Finding 'RDP ist deaktiviert (geringere Angriffsfläche)' `
                -Recommendation 'Keine Maßnahme erforderlich.'
        }
        else {
            $nla = Get-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'UserAuthentication' -ErrorAction SilentlyContinue
            if ($nla -and $nla.UserAuthentication -eq 1) {
                $controls += New-ControlResult -Id 'NIS2-IAM-04' -Nis2Ref 'Art. 21(2)(i)' -Category 'Zugriffskontrolle' `
                    -Title 'Remote Desktop (RDP) Absicherung' -Status 'PASS' `
                    -Finding 'RDP aktiv, Network Level Authentication (NLA) ist eingeschaltet' `
                    -Recommendation 'Zusätzlich Firewall-Regeln auf Admin-Subnetze einschränken.'
            }
            else {
                $controls += New-ControlResult -Id 'NIS2-IAM-04' -Nis2Ref 'Art. 21(2)(i)' -Category 'Zugriffskontrolle' `
                    -Title 'Remote Desktop (RDP) Absicherung' -Status 'FAIL' `
                    -Finding 'RDP ist aktiv, aber Network Level Authentication (NLA) ist deaktiviert' `
                    -Recommendation 'RDP deaktivieren oder zwingend NLA aktivieren.'
            }
        }
    }
    catch {
        $controls += New-ControlResult -Id 'NIS2-IAM-04' -Nis2Ref 'Art. 21(2)(i)' -Category 'Zugriffskontrolle' `
            -Title 'Remote Desktop (RDP) Absicherung' -Status 'INFO' `
            -Finding 'RDP-Status konnte nicht gelesen werden' `
            -Recommendation 'RDP-Konfiguration manuell prüfen.'
    }

    # --- 3. Patch- & Schwachstellenmanagement (Art. 21 Abs. 2 lit. e) ---

    # 3.1 Windows Update Dienst nicht deaktiviert
    try {
        $wu = Get-Service -Name 'wuauserv' -ErrorAction Stop
        if ($wu.StartType -ne 'Disabled') {
            $controls += New-ControlResult -Id 'NIS2-PAT-01' -Nis2Ref 'Art. 21(2)(e)' -Category 'Patch-Management' `
                -Title 'Windows Update Dienst verfügbar' -Status 'PASS' `
                -Finding "Dienststatus: $($wu.Status) (Starttyp: $($wu.StartType))" `
                -Recommendation 'Sicherheitsupdates über WUfB / Intune Update Rings automatisiert ausrollen.'
        }
        else {
            $controls += New-ControlResult -Id 'NIS2-PAT-01' -Nis2Ref 'Art. 21(2)(e)' -Category 'Patch-Management' `
                -Title 'Windows Update Dienst verfügbar' -Status 'FAIL' `
                -Finding 'Windows Update Dienst (wuauserv) ist deaktiviert' `
                -Recommendation 'Dienst wieder auf Manuell/Automatisch setzen, um Sicherheitslücken zeitnah zu schließen.'
        }
    }
    catch {
        $controls += New-ControlResult -Id 'NIS2-PAT-01' -Nis2Ref 'Art. 21(2)(e)' -Category 'Patch-Management' `
            -Title 'Windows Update Dienst verfügbar' -Status 'INFO' `
            -Finding 'Dienststatus konnte nicht ermittelt werden' `
            -Recommendation 'Windows Update Status manuell prüfen.'
    }

    # 3.2 Alter des letzten installierten Hotfixes
    try {
        $latestFix = Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
        if ($latestFix) {
            $ageDays = [math]::Round(((Get-Date) - $latestFix.InstalledOn).TotalDays, 0)
            if ($ageDays -le 45) {
                $controls += New-ControlResult -Id 'NIS2-PAT-02' -Nis2Ref 'Art. 21(2)(e)' -Category 'Patch-Management' `
                    -Title 'Aktualität der Sicherheitsupdates' -Status 'PASS' `
                    -Finding "Letztes Update: $($latestFix.HotFixID) vor $ageDays Tagen ($($latestFix.InstalledOn.ToString('dd.MM.yyyy')))" `
                    -Recommendation 'Patch-Zyklus (monatlicher Patch Tuesday) beibehalten.'
            }
            else {
                $controls += New-ControlResult -Id 'NIS2-PAT-02' -Nis2Ref 'Art. 21(2)(e)' -Category 'Patch-Management' `
                    -Title 'Aktualität der Sicherheitsupdates' -Status 'WARN' `
                    -Finding "Letztes Update ($($latestFix.HotFixID)) ist $ageDays Tage alt" `
                    -Recommendation 'Ausstehende Windows-Sicherheitsupdates zeitnah installieren.'
            }
        }
        else {
            $controls += New-ControlResult -Id 'NIS2-PAT-02' -Nis2Ref 'Art. 21(2)(e)' -Category 'Patch-Management' `
                -Title 'Aktualität der Sicherheitsupdates' -Status 'INFO' `
                -Finding 'Keine Hotfix-Historie mit Datum gefunden' `
                -Recommendation 'Windows Update Verlauf in den Einstellungen prüfen.'
        }
    }
    catch {
        $controls += New-ControlResult -Id 'NIS2-PAT-02' -Nis2Ref 'Art. 21(2)(e)' -Category 'Patch-Management' `
            -Title 'Aktualität der Sicherheitsupdates' -Status 'INFO' `
            -Finding 'Hotfix-Liste nicht abrufbar' `
            -Recommendation 'Als Administrator erneut ausführen.'
    }

    # --- 4. Cyberhygiene & Netzwerkschutz (Art. 21 Abs. 2 lit. g) ---

    # 4.1 Microsoft Defender Echtzeitschutz & Signaturalter
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        if ($mp.AntivirusEnabled -and $mp.RealTimeProtectionEnabled -and $mp.AntivirusSignatureAge -le 7) {
            $controls += New-ControlResult -Id 'NIS2-HYG-01' -Nis2Ref 'Art. 21(2)(g)' -Category 'Cyberhygiene' `
                -Title 'Malware-Schutz (Microsoft Defender)' -Status 'PASS' `
                -Finding "Echtzeitschutz aktiv, Signaturalter: $($mp.AntivirusSignatureAge) Tage" `
                -Recommendation 'Keine Maßnahme erforderlich.'
        }
        else {
            $controls += New-ControlResult -Id 'NIS2-HYG-01' -Nis2Ref 'Art. 21(2)(g)' -Category 'Cyberhygiene' `
                -Title 'Malware-Schutz (Microsoft Defender)' -Status 'FAIL' `
                -Finding "RealTime=$($mp.RealTimeProtectionEnabled), Signaturalter=$($mp.AntivirusSignatureAge) Tage" `
                -Recommendation 'Defender Echtzeitschutz aktivieren und Signaturen aktualisieren (Update-MpSignature).'
        }
    }
    catch {
        $controls += New-ControlResult -Id 'NIS2-HYG-01' -Nis2Ref 'Art. 21(2)(g)' -Category 'Cyberhygiene' `
            -Title 'Malware-Schutz (Microsoft Defender)' -Status 'INFO' `
            -Finding 'Defender-Status nicht abrufbar (ggf. Drittanbieter-EDR aktiv)' `
            -Recommendation 'Sicherstellen, dass eine zentrale EDR-/AV-Lösung aktiv ist.'
    }

    # 4.2 Windows Firewall (alle 3 Profile aktiv)
    try {
        $fwProfiles = @(Get-NetFirewallProfile -ErrorAction Stop)
        $disabledFw = @($fwProfiles | Where-Object { -not $_.Enabled })
        if ($disabledFw.Count -eq 0 -and $fwProfiles.Count -gt 0) {
            $controls += New-ControlResult -Id 'NIS2-HYG-02' -Nis2Ref 'Art. 21(2)(g)' -Category 'Cyberhygiene' `
                -Title 'Host-Firewall (Domain/Private/Public)' -Status 'PASS' `
                -Finding 'Alle Windows-Firewall-Profile sind aktiv' `
                -Recommendation 'Keine Maßnahme erforderlich.'
        }
        else {
            $names = ($disabledFw.Name) -join ', '
            $controls += New-ControlResult -Id 'NIS2-HYG-02' -Nis2Ref 'Art. 21(2)(g)' -Category 'Cyberhygiene' `
                -Title 'Host-Firewall (Domain/Private/Public)' -Status 'FAIL' `
                -Finding "Deaktivierte Profile: $names" `
                -Recommendation 'Alle Firewall-Profile aktivieren (Set-NetFirewallProfile -All -Enabled True).'
        }
    }
    catch {
        $controls += New-ControlResult -Id 'NIS2-HYG-02' -Nis2Ref 'Art. 21(2)(g)' -Category 'Cyberhygiene' `
            -Title 'Host-Firewall (Domain/Private/Public)' -Status 'INFO' `
            -Finding 'Firewall-Profile nicht abrufbar' `
            -Recommendation 'Firewall-Status als Administrator prüfen.'
    }

    # --- 5. Logging & Vorfallerkennung (Art. 21 Abs. 2 lit. b) ---

    # 5.1 Windows Event-Log Dienst aktiv
    try {
        $evSvc = Get-Service -Name 'EventLog' -ErrorAction Stop
        if ($evSvc.Status -eq 'Running') {
            $controls += New-ControlResult -Id 'NIS2-LOG-01' -Nis2Ref 'Art. 21(2)(b)' -Category 'Logging & Detection' `
                -Title 'Windows Ereignisprotokollierung (EventLog)' -Status 'PASS' `
                -Finding 'EventLog-Dienst läuft ordnungsgemäß' `
                -Recommendation 'Logs idealerweise zentral an ein SIEM weiterleiten.'
        }
        else {
            $controls += New-ControlResult -Id 'NIS2-LOG-01' -Nis2Ref 'Art. 21(2)(b)' -Category 'Logging & Detection' `
                -Title 'Windows Ereignisprotokollierung (EventLog)' -Status 'FAIL' `
                -Finding "EventLog-Dienst ist im Zustand '$($evSvc.Status)'" `
                -Recommendation 'EventLog-Dienst sofort starten und Integrität prüfen.'
        }
    }
    catch {
        $controls += New-ControlResult -Id 'NIS2-LOG-01' -Nis2Ref 'Art. 21(2)(b)' -Category 'Logging & Detection' `
            -Title 'Windows Ereignisprotokollierung (EventLog)' -Status 'INFO' `
            -Finding 'EventLog-Dienst konnte nicht geprüft werden' `
            -Recommendation 'Dienststatus manuell prüfen.'
    }

    # 5.2 PowerShell ScriptBlock-Logging (Forensik / Incident Response)
    try {
        $sbPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
        $sbVal = Get-ItemProperty -Path $sbPath -Name 'EnableScriptBlockLogging' -ErrorAction SilentlyContinue
        if ($sbVal -and $sbVal.EnableScriptBlockLogging -eq 1) {
            $controls += New-ControlResult -Id 'NIS2-LOG-02' -Nis2Ref 'Art. 21(2)(b)' -Category 'Logging & Detection' `
                -Title 'PowerShell ScriptBlock-Logging' -Status 'PASS' `
                -Finding 'ScriptBlock-Logging ist per Policy aktiviert' `
                -Recommendation 'Keine Maßnahme erforderlich.'
        }
        else {
            $controls += New-ControlResult -Id 'NIS2-LOG-02' -Nis2Ref 'Art. 21(2)(b)' -Category 'Logging & Detection' `
                -Title 'PowerShell ScriptBlock-Logging' -Status 'WARN' `
                -Finding 'Erweitertes PowerShell ScriptBlock-Logging ist nicht aktiviert' `
                -Recommendation 'Für bessere Incident-Response-Analyse per GPO/Intune aktivieren (Event-ID 4104).'
        }
    }
    catch {
        $controls += New-ControlResult -Id 'NIS2-LOG-02' -Nis2Ref 'Art. 21(2)(b)' -Category 'Logging & Detection' `
            -Title 'PowerShell ScriptBlock-Logging' -Status 'INFO' `
            -Finding 'Registry-Policy nicht abrufbar' `
            -Recommendation 'ScriptBlock-Logging per GPO prüfen.'
    }

    return @($controls)
}

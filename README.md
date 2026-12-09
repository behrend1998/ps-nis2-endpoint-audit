# ps-nis2-endpoint-audit

![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-5391FE?logo=powershell&logoColor=white)
![NIS-2](https://img.shields.io/badge/Compliance-NIS--2%20Art.%2021-0ea5e9)
![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011-0078D6?logo=windows&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-22c55e)

Ein technischer **PowerShell-Basischeck für Systemhärtung, Zugriffskontrolle, Patch-Stand & Protokollierung** auf Windows-10/11-Clients – orientiert an **NIS-2 (Artikel 21 Abs. 2)** und den Grundwerten des **BSI IT-Grundschutzes** (*Vertraulichkeit, Integrität, Verfügbarkeit*).  
Aus meiner Umschulung heraus wollte ich prüfen können, wie sich Sicherheitsanforderungen konkret technisch messen lassen: Das Tool prüft 12 Kontrollpunkte, berechnet einen Prozent-Score und erzeugt **HTML-, CSV- und JSON-Nachweise**, die sich direkt **100 % offline** über [ai-log-analyzer](https://github.com/behrend1998/ai-log-analyzer) (Ollama) auswerten lassen.

---

## Abgedeckte NIS-2-Kontrollbereiche (Art. 21 Abs. 2)

| NIS-2 Referenz | Bereich | Geprüfte Kontrollen |
| :--- | :--- | :--- |
| **Art. 21(2)(h)** | Kryptografie | BitLocker-Laufwerksverschlüsselung (`C:`), veraltetes SMBv1 deaktiviert |
| **Art. 21(2)(i)** | Zugriffskontrolle | UAC aktiv, lokales Gastkonto deaktiviert (RID `-501`), Anzahl lokaler Admins (`S-1-5-32-544`), RDP-Absicherung / NLA |
| **Art. 21(2)(e)** | Patch-Management | Windows-Update-Dienst (`wuauserv`) aktiv, Alter des letzten Sicherheitsupdates (`Get-HotFix`) |
| **Art. 21(2)(g)** | Cyberhygiene | Microsoft Defender Echtzeitschutz & Signaturalter, alle 3 Windows-Firewall-Profile aktiv |
| **Art. 21(2)(b)** | Logging & Detection | Windows EventLog-Dienst aktiv, PowerShell ScriptBlock-Logging (`Event-ID 4104`) |

---

## NIS-2-konforme End-to-End-Pipeline (mit lokaler KI)

```mermaid
flowchart LR
    A["Windows 10/11 Endpoint"] --> B["ps-nis2-endpoint-audit<br/>(12 Art. 21 Kontrollen)"]
    B --> C["HTML-Audit-Dashboard<br/>& CSV-Nachweis"]
    B --> D["Anonymisierter JSON-Export<br/>(-Anonymize -ExportJson)"]
    D --> E["ai-log-analyzer + Ollama<br/>(100 % lokal / offline)"]
    E --> F["Priorisierter Maßnahmenplan<br/>(kein Cloud-Datenabfluss)"]
```

---

## Vorschau (HTML5 Compliance-Dashboard)

![NIS-2 Endpoint Compliance Dashboard](docs/dashboard-preview.jpg)

---

## Projektstruktur

```text
ps-nis2-endpoint-audit/
├── docs/
│   └── NIS2_CHEATSHEET.md              # Kompakte NIS-2-Übersicht (BSI-Fristen, Art. 21, lokale KI)
├── src/
│   ├── Invoke-Nis2EndpointAudit.ps1    # Hauptskript (Scoring, Konsole, HTML/CSV/JSON-Export)
│   └── Modules/
│       ├── Test-Nis2Controls.ps1       # 12 technische NIS-2-Prüfungen
│       └── Export-Nis2HtmlReport.ps1   # Offline HTML5-Compliance-Dashboard
├── .gitignore
├── LICENSE
└── README.md
```

---

## Schnellstart

```powershell
# 1. Standard-Audit (HTML-Dashboard + CSV-Nachweis unter .\reports)
.\src\Invoke-Nis2EndpointAudit.ps1 -OpenReport

# 2. Anonymisierter Audit inkl. JSON-Export für die lokale KI-Auswertung
.\src\Invoke-Nis2EndpointAudit.ps1 -Anonymize -ExportJson -OpenReport

# 3. Optional: Generierten JSON-Audit-Bericht 100 % offline mit ai-log-analyzer (Ollama) auswerten
python ..\ai-log-analyzer\src\main.py --input .\reports\NIS2_Audit_*.json --provider ollama
```

> **Hinweis:** Für eine vollständige Prüfung von BitLocker und lokalen Konten sollte PowerShell **als Administrator** gestartet werden. Ohne Adminrechte läuft das Skript dennoch stabil und kennzeichnet nicht abrufbare Prüfungen transparent als `INFO`.  
> Dieses Tool dient als technischer Quick-Check für Endpoints und ersetzt keine vollständige rechtliche oder organisatorische NIS-2-Zertifizierung.

---

## Autor

**Jan Behrend** – Angehender Fachinformatiker für Systemintegration (FISI)  
Fokus: Endpoint-Security, NIS-2-Cyberhygiene, Microsoft Intune / Entra ID, PowerShell & datenschutzkonforme lokale KI.

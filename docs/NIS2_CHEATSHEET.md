# NIS-2 Cheatsheet für Fachinformatiker (FISI)

## 1. Was ist NIS-2?
**NIS-2** (*Network and Information Security Directive 2*, EU-Richtlinie 2022/2555, in Deutschland über das BSIG umgesetzt) verpflichtet tausende Unternehmen in kritischen und wichtigen Sektoren (z. B. Energie, Logistik/Transport, Gesundheit, Finanzen, IT-Dienstleister, Fertigung) zu einem verbindlichen Mindestniveau an Cybersicherheit.

**Wichtig für die Praxis:** Auch kleinere IT-Dienstleister oder Zulieferer sind oft indirekt betroffen, weil betroffene Konzerne NIS-2-Nachweise über ihre **Lieferkette** einfordern.

---

## 2. Meldepflichten bei Sicherheitsvorfällen (BSI)
Tritt ein erheblicher Sicherheitsvorfall auf, gelten strikte Fristen:
1. **Innerhalb von 24 Stunden:** Frühwarnung an das BSI (Ersteinschätzung, Verdacht auf rechtswidrige Handlung / grenzüberschreitende Auswirkung).
2. **Innerhalb von 72 Stunden:** Detaillierte Vorfallmeldung (Schweregrad, Auswirkungen, erste Kompromittierungsindikatoren / IoCs).
3. **Innerhalb von 1 Monat:** Abschlussbericht (Ursachenanalyse, ergriffene Gegenmaßnahmen, langfristige Verbesserungen).

---

## 3. Die 10 Kernmaßnahmen nach Artikel 21 Abs. 2 NIS-2
1. Risikoanalyse & Konzepte für die Sicherheit von Informationssystemen *(lit. a)*
2. Bewältigung von Sicherheitsvorfällen / Incident Response & Logging *(lit. b)*
3. Aufrechterhaltung des Betriebs (Backup, Disaster Recovery, Krisenmanagement) *(lit. c)*
4. Sicherheit der Lieferkette *(lit. d)*
5. Sicherheit bei Erwerb, Entwicklung und Wartung inkl. **Schwachstellen- & Patch-Management** *(lit. e)*
6. Konzepte zur Bewertung der Wirksamkeit von Risikomanagementmaßnahmen *(lit. f)*
7. **Grundlegende Cyberhygiene** & Schulungen *(lit. g)*
8. **Kryptografie & Verschlüsselung** *(lit. h)*
9. Personalsicherheit, **Zugriffskontrolle (Least Privilege)** & Asset-Management *(lit. i)*
10. Multi-Faktor-Authentifizierung (MFA) & gesicherte Kommunikation *(lit. j)*

---

## 4. NIS-2 & Lokale KI (Warum Ollama + Privacy-Filter?)
Sicherheits- und Audit-Berichte zeigen Schwachstellen der eigenen IT-Infrastruktur. Solche Daten gehören **niemals** in öffentliche Cloud-KIs:
- Risiko von Datenabfluss und Verstoß gegen Vertraulichkeit / DSGVO / Lieferkettensicherheit.
- Durch den Einsatz von **lokalen Sprachmodellen (Ollama)** in Kombination mit einem **automatischen Privacy-Filter** (`ai-log-analyzer`) verlassen keine Audit- oder Log-Daten das Unternehmensnetzwerk – die KI-gestützte Auswertung bleibt vollständig unter eigener Kontrolle.

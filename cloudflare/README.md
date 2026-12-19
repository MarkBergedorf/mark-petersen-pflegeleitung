# Bewerbungsunterlagen: geschützter Dienst

Die öffentliche Website bleibt bei GitHub Pages. Der frei herunterladbare Lebenslauf liegt dort als PDF. Fünf weitere Nachweise werden dort ausschließlich als AES-256-GCM-verschlüsselte `.bin`-Dateien abgelegt. Der Cloudflare Worker prüft die Bewerbungskennwörter serverseitig und entschlüsselt nur die für die gewählte Position freigegebenen PDFs.

## Einrichtung

1. Cloudflare Workers Free-Konto anlegen und die E-Mail-Adresse bestätigen.
2. Worker aus `cloudflare/wrangler.jsonc` bereitstellen. Die Durable-Object-Migration `v1` legt den persistenten Speicher an. Die verwendete Worker-Adresse notieren.
3. Die Werte `APPLICATION_ADMIN_SECRET` und `APPLICATION_DOCUMENT_KEY` **als Cloudflare Worker Secrets** setzen. Der Dokumentenschlüssel muss genau zum bereits verschlüsselten Dateisatz passen; bei einem neuen Schlüssel müssen alle fünf Dateien neu verschlüsselt werden. Keine Schlüssel in Git, Konfigurationsdateien oder Chat-Protokolle aufnehmen.
4. Die HTTPS-Adresse des Workers in `api-config.js` eintragen. Erst nach Abnahme der API und der Datenschutzhinweise die Änderungen veröffentlichen.

Die drei Rollen sind Wohnbereichsleitung/Teamleitung (Examen und Basis), Pflegedienstleitung (zusätzlich Aufbau und Arbeitszeugnis) und Einrichtungsleitung (zusätzlich Vertiefung). Jeder zufällig erzeugte Zugang gilt ab seiner Erstellung exakt 14 Tage. Mehrere Zugänge bestehen parallel. Die öffentliche Verwaltungsseite verlangt zusätzlich den privaten Verwaltungsschlüssel.

## Prüfung

`npm test` prüft Rollen, unabhängige Zugänge, Ablauf und eine verschlüsselte PDF-Übertragung lokal. `npx wrangler deploy --dry-run --config cloudflare/wrangler.jsonc` prüft das Paket. Vor Freigabe müssen die tatsächlichen Cloudflare-Free-Grenzen, ein Download des größten PDFs, Widerruf, Ablauf und die Datenschutzhinweise an der bereitgestellten Adresse geprüft werden.

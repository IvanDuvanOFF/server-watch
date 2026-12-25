# Server Watch

[English](README.md) · [Русский](README.ru.md) · **Deutsch**

Server Watch ist eine schreibgeschützte Terminalansicht für einen einzelnen Ubuntu-Server. Über SSH sehen Sie erfolgreiche Anmeldungen, fehlgeschlagene Versuche, angefragte Benutzernamen und die Zielports protokollierter UFW-Blockierungen. Ein systemd-Timer startet die Erfassung jede Minute, auch nach dem Ende der SSH-Sitzung.

## Installation unter Ubuntu 24.04 LTS

Vorausgesetzt werden systemd, journald, Python ab Version 3.12 und ein Konto mit `sudo`-Rechten. Die Installation benötigt Zugriff auf Python-Paketquellen. Fehlt `python3.12-venv`, müssen auch die Ubuntu-Paketquellen erreichbar sein.

1. Kopieren Sie das Projekt aus einer vertrauenswürdigen Quelle auf den Server. Wechseln Sie in das Verzeichnis mit [install.sh](install.sh), [pyproject.toml](pyproject.toml), `src/` und `systemd/`. Prüfen Sie das Skript, bevor Sie es mit Root-Rechten ausführen.
2. Führen Sie den folgenden Befehl mit dem Konto aus, das Sie später für die Anzeige verwenden.

```bash
sudo bash install.sh
```

3. Öffnen Sie eine neue SSH-Sitzung, damit die Mitgliedschaft in der Gruppe `server-watch-read` wirksam wird. Starten Sie die Anwendung als normaler Benutzer.

```bash
server-watch
```

Das Skript erstellt eine isolierte Python-Umgebung unter `/opt/server-watch/venv`, richtet den Startbefehl in `/usr/local/bin` ein, aktiviert den Timer und startet die erste Erfassung. Das Dienstkonto `server-watch` erhält Zugriff auf das Systemjournal. Die Anzeige liest die Datenbank über eine separate Gruppe mit Leserechten. Die SSH- und Firewall-Einstellungen bleiben unverändert. Server Watch öffnet keinen Webport und sperrt keine IP-Adressen.

> **Stand der Überprüfung.** Die Installation unter Ubuntu 24.04 und der vollständige Export langer Meldungen mit dem tatsächlichen Aufruf von `journalctl --all` müssen noch auf einem Server geprüft werden. Die Befehlsargumente wurden getestet. Die Verarbeitung langer Meldungen und der gesamte Speicherbedarf des Dienstes auf dem Zielsystem sind noch offen.

## Bedienung

Die englischsprachige Oberfläche öffnet **Overview** mit den letzten 24 Stunden. Zeitangaben verwenden die Ortszeit des Servers mit UTC-Versatz. Öffnen Sie **SSH**, wählen Sie eine Adresse und drücken Sie **Enter**, um die Details zu sehen. Mit **W** wechseln Sie den Zeitraum.

| Tasten | Funktion |
| --- | --- |
| `1` / `2` / `3` | Übersicht / SSH / Firewall |
| `W` | Zwischen 1 Stunde, 24 Stunden, 3 und 7 Tagen wechseln |
| `J` / `K` oder ↓ / ↑ | Nächste oder vorherige IP auswählen |
| `Enter` / `B` | IP-Details öffnen / zurück |
| `N` / `P` oder → / ← | Nächste oder vorherige Ereignisseite |
| `Space` / `U` | Nächster oder vorheriger Bildschirmabschnitt |
| `R` / `Q` | Aktualisieren / beenden |

Die Zähler erfassen Journaleinträge. Ein Anmeldeversuch kann mehrere Einträge erzeugen. Eine IP-Adresse bezeichnet die erfasste Quelle. Die Netzwerkinformationen sind Näherungswerte. **Firewall** zeigt nur protokollierte Blockierungen. Der Status `unknown` kann auf fehlende Rechte zur UFW-Statusabfrage zurückgehen. Gespeicherte Einträge bleiben auch bei deaktivierter UFW sichtbar.

## Erfassung prüfen

```bash
id -nG
systemctl list-timers --all server-watch.timer
systemctl show server-watch.service -p Result -p ExecMainStatus
sudo journalctl -u server-watch.service -n 30 --no-pager
```

Prüfen Sie, ob `server-watch-read` in der Gruppenliste steht und der nächste Start des Timers angezeigt wird. Nach einem erfolgreichen Lauf sollten `Result=success` und `ExecMainStatus=0` erscheinen. Zwischen den Läufen darf der Dienst vom Typ oneshot inaktiv sein.

- **Database unavailable** — prüfen Sie die Gruppenmitgliedschaft, melden Sie sich erneut an und lesen Sie das Dienstprotokoll. Die Anzeige erfordert ein interaktives Terminal.
- **catching up** — beim ersten Start verarbeitet der Dienst die verfügbaren Einträge schrittweise. Prüfen Sie **last progress** und aktualisieren Sie die Anzeige mit **R**.
- **STALE** — für diese Quelle gab es noch keinen erfolgreichen Lauf oder der letzte liegt mehr als drei Minuten zurück. Prüfen Sie Timer und Dienstprotokoll.
- **Journal gap detected** — prüfen Sie Ursache und Zeitpunkt der Lücke für diese Quelle. Ein verlorener Cursor oder eine übersprungene JSON-Zeile mit mehr als 65 536 Byte kann zu Lücken führen. Die letzte Warnung bleibt auch nach erfolgreicher Fortsetzung sichtbar.

## Aufbewahrung und Aktualisierung

Die SQLite-Datenbank unter `/var/lib/server-watch/events.sqlite3` speichert Ereignisse für höchstens 168 Stunden. Die Größenbegrenzung von 50 MiB einschließlich Indizes und Lesepositionen kann diesen Zeitraum verkürzen. Temporäre SQLite-Dateien, Systemjournale, Abhängigkeiten und optionale Datenbanken benötigen zusätzlichen Speicherplatz.

Erstellen Sie vor einem Update mit einem SQLite-kompatiblen Werkzeug eine Sicherung der Datenbank. Wiederholen Sie den Installationsbefehl im geprüften Projektverzeichnis der neuen Version. Das Skript verwendet die vorhandene Datenbank weiter und unterbricht die Erfassung während des Updates kurzzeitig. Aufbewahrungsfristen und Lücken im Systemjournal begrenzen die Wiederherstellung. Prüfen Sie anschließend Timer und Dienstergebnis.

## Optionale Länder- und ASN-Daten

Beziehen Sie die Datenbanken gemäß den [GeoLite2-Bedingungen von MaxMind](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/). Legen Sie die entpackten Dateien an den folgenden Orten ab und gewähren Sie dem Benutzer der Anzeige Leserechte.

- `/usr/local/share/server-watch/GeoLite2-Country.mmdb`
- `/usr/local/share/server-watch/GeoLite2-ASN.mmdb`

Ersetzen Sie die Dateien bei einem Update und öffnen Sie die Anwendung erneut. Beide Datenbanken funktionieren unabhängig voneinander. Fehlt eine Datei, bleiben IP-Adressen sichtbar. Abfragen erfolgen lokal. Die Datenbanken werden separat zu den Bedingungen von MaxMind bereitgestellt.

Bei Verwendung dieser Dateien gilt folgender Herkunftshinweis.

This product includes GeoLite2 data created by MaxMind, available from [www.maxmind.com](https://www.maxmind.com/).

## Lizenz

[MIT-Lizenz](LICENSE) · Copyright (c) 2026 IvanDuvanOFF

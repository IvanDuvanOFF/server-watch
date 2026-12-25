# Server Watch

**English** · [Русский](README.ru.md) · [Deutsch](README.de.md)

Server Watch is a read-only terminal dashboard for a single Ubuntu server. Use it over SSH to see successful logins, failed attempts, requested usernames and destination ports in logged UFW blocks. A systemd timer collects journal records every minute, even after you disconnect.

## Install on Ubuntu 24.04 LTS

Use a server with systemd, journald, Python 3.12 or later and a user account with `sudo`. Installation needs access to Python package sources and, if `python3.12-venv` is missing, Ubuntu package repositories.

1. Copy the project from a trusted source to the server. Open the directory containing [install.sh](install.sh), [pyproject.toml](pyproject.toml), `src/` and `systemd/`. Review the script before granting root privileges.
2. Run the installer from the account you will use for the dashboard.

```bash
sudo bash install.sh
```

3. Start a new SSH session so that your membership in `server-watch-read` takes effect. Launch the dashboard as your regular user.

```bash
server-watch
```

The installer creates an isolated Python environment under `/opt/server-watch/venv`, installs the launcher in `/usr/local/bin`, enables the timer and starts the first collection. The `server-watch` service account has access to the system journal. The dashboard reads the database through the separate reader group. The installer leaves SSH and firewall settings unchanged. Server Watch has no web listener and does not block addresses.

> **Validation status.** Installation on Ubuntu 24.04 and full-length message export through the real `journalctl --all` still need verification on a server. The command arguments have been tested. Large-message handling and combined service memory use on the target system remain unverified.

## Read the dashboard

The English interface opens on **Overview** with the last 24 hours selected. Times use the server's local time and UTC offset. To investigate a source, choose **SSH**, select an address, press **Enter**, then use **W** to compare time windows.

| Keys | Action |
| --- | --- |
| `1` / `2` / `3` | Overview / SSH / Firewall |
| `W` | Cycle through 1 hour, 24 hours, 3 days and 7 days |
| `J` / `K` or ↓ / ↑ | Select the next or previous IP |
| `Enter` / `B` | Open IP details / return |
| `N` / `P` or → / ← | Next or previous event page |
| `Space` / `U` | Next or previous screen section |
| `R` / `Q` | Refresh / quit |

Counts refer to journal records. One attempt can generate several entries. An IP identifies a recorded source, and network information is approximate. **Firewall** shows logged blocks only. `unknown` can mean the collector lacks permission to query UFW. Stored history remains visible when UFW is inactive.

## Check collection

```bash
id -nG
systemctl list-timers --all server-watch.timer
systemctl show server-watch.service -p Result -p ExecMainStatus
sudo journalctl -u server-watch.service -n 30 --no-pager
```

Look for `server-watch-read` in your groups and a next run for the timer. After a successful cycle, expect `Result=success` and `ExecMainStatus=0`. The oneshot service can be inactive between runs.

- **Database unavailable** — check group membership, reconnect and inspect the service log. The dashboard needs an interactive terminal.
- **catching up** — the initial scan reads available history in batches. Check **last progress** and refresh with **R**.
- **STALE** — the source has never completed a cycle or its last success was over three minutes ago. Check the timer and service log.
- **Journal gap detected** — check the reason and time for that source. A lost cursor or a skipped JSON line larger than 65,536 bytes can leave history incomplete. The latest warning persists after collection resumes.

## History and upgrades

The SQLite database at `/var/lib/server-watch/events.sqlite3` holds up to 168 hours and 50 MiB, including indexes and collection positions. The size limit can shorten history. Allow additional space for temporary SQLite files, system journals, dependencies and optional databases.

To upgrade, back up the database with a SQLite-compatible backup tool and rerun the installation command from the updated, trusted project directory. The script reuses the database and briefly stops collection during the update. Retention and gaps in the system journal limit what can be recovered. Check the timer and service result afterwards.

## Optional country and ASN data

Obtain the databases under [MaxMind's GeoLite2 terms](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/). Place the extracted files where the dashboard user can read them.

- `/usr/local/share/server-watch/GeoLite2-Country.mmdb`
- `/usr/local/share/server-watch/GeoLite2-ASN.mmdb`

Replace the files when updating and reopen the dashboard. Each database works independently. IP addresses remain visible if either file is missing. Lookups stay local. The databases are distributed separately under MaxMind's terms.

When used with these files, the following attribution applies.

This product includes GeoLite2 data created by MaxMind, available from [www.maxmind.com](https://www.maxmind.com/).

## License

[MIT License](LICENSE) · Copyright (c) 2026 IvanDuvanOFF

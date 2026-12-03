# CVEWatch
**Your stack. Always watched.**

A local-first, defensive vulnerability watchlist. Add exact versions, see relevant High/Critical advisory events, and receive optional email or phone push notifications. No AI, no scanner, no cloud account, no JavaScript build system. The workspace is an original dark/light design inspired by the supplied Antigravity-style specification.

## Start (Linux/macOS)

```bash
bash start.sh
```

Open **http://127.0.0.1:8000**. The first run installs Python dependencies; internet access is needed. Use Python 3.11 or newer. Keep the terminal open; closing the browser does not stop monitoring.

Manual setup:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Windows PowerShell: use `py -m venv .venv`, `.\.venv\Scripts\Activate.ps1`, `pip install -r requirements.txt`, `Copy-Item .env.example .env`, then the same Uvicorn command. Never overwrite an existing `.env`.

Optional Docker: copy `.env.example` to `.env`, configure it if desired, then `docker compose up --build -d`. The port is published only on loopback; the named volume persists the database. Stop with `docker compose down` (do not add `-v` unless deleting data intentionally).

## Quick demonstration

1. Add technology → Package → npm → lodash → version `4.17.20` (monitor only; don't install it).
2. Wait for the initial source check; missing severity can require additional NVD lookups.
3. Open Inbox, then a finding to view matching evidence, score and references. Pending assessment shows ambiguous or unscored records.
4. Add other exact versions, or edit lodash after upgrading. Historical events remain in the inbox.
5. Configure notifications and click Send test in Settings. The first scan with a configured channel sends one digest per technology; subsequent alerts occur on meaningful transitions, not every check.

There is no seeded or fake live data. The example's results depend on current database coverage.

## Notification setup

Copy `.env.example` to `.env` if not already created. On Linux, run `chmod 600 .env`. Restart CVEWatch after changing the file.

**Email:** set SMTP_HOST, SMTP_PORT, SMTP_SECURITY (`starttls` or `ssl`), SMTP_FROM, ALERT_EMAIL_TO, and optionally SMTP_USERNAME/SMTP_PASSWORD (provider-specific app password). TLS verification stays enabled. Send a test in Settings.

**Phone:** install the ntfy app, create an authenticated private topic with publish authorization, subscribe to it on your phone, and set NTFY_BASE_URL (HTTPS), NTFY_TOPIC and NTFY_TOKEN. Private hosted topics may require a subscription or a self-hosted ntfy server. The application cannot verify the server's topic ACLs; do not use a public topic for sensitive inventory. Test delivery in Settings. SMTP and push are optional. A provider's successful response does not prove that a person received or read an alert. Retry delivery is at-least-once, so rare duplicates after a crash are possible.

## Monitoring behavior

- Packages: OSV exact ecosystem/name/version, paginated queries; CVE alias enrichment from NVD for missing scores. Supported ecosystems: PyPI, npm, Maven, Go, crates.io, NuGet.
- Products: NVD CPE search or confirmed direct CPE. NVD's exact CPE filter supplies version matching; simple standalone applicability rules can be confirmed. Complex or multi-leaf conditions stay pending. This is deliberately conservative, not a complete CPE applicability engine.
- CVSS v3/v4 High ≥7 and Critical ≥9; v2 uses High ≥7 and no Critical label. Missing scores remain pending. The installed `cvss` package handles vectors; without it only the included v3 base-score fallback works.
- Only successful full scans reconcile missing advisories. Provider errors keep previous findings. Lower/unscored → High, High → Critical, and reappearing matches produce new inbox events. Marking read is independent of vulnerability status.
- Fixed versions from OSV are **candidate versions**, not guaranteed upgrade recommendations; verify the applicable branch in the linked advisory. NVD findings link to the original advisory instead of guessing a fix.
- Automatic scans run every 15, 30 or 60 minutes with a single worker and serialized NVD requests (at least 6.1 seconds apart). A large inventory may take longer; checks never overlap. Manual checks remain available when automatic monitoring is paused. The local service must stay on, awake, and connected. Overdue checks resume on restart.
- Keep actual installed versions updated. No advisory database is complete. CVEWatch does not discover transitive packages, OS backports, or automatically verify a deployment. A clean check is not proof of security.

## Data and security

SQLite lives in `data/cvewatch.db` (or set `CVEWATCH_DB`). To back up, stop the app cleanly, then copy the entire data directory, including any SQLite WAL/SHM files. Restore with the app stopped. Docker uses the `cvewatch-data` named volume. Do not expose the local port publicly; there is no user authentication. Host/origin checks and a per-process CSRF token protect local mutations, CSP blocks inline scripts, external text is escaped, and no arbitrary advisory URLs are fetched. Credentials are read only from the environment and never returned to the UI. Run one Uvicorn worker only.

## Test

```bash
pip install pytest
python -m pytest -q
```

Tests use temporary SQLite databases and deterministic mocked upstream responses. No real notifications are sent. `TEST_RESULTS.txt` records the checks performed before packaging. The original requested design and implementation brief is included as `BUILD_SPEC.txt` for comparison. Not every acceptance item in that document is fully verified.

Official provider docs: [OSV query](https://google.github.io/osv.dev/post-v1-query/), [NVD CVE API](https://nvd.nist.gov/developers/vulnerabilities), [NVD CPE API](https://nvd.nist.gov/developers/products), [ntfy publishing](https://docs.ntfy.sh/publish/), [CVSS](https://www.first.org/cvss/).

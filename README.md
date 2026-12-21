# 🛡️ Pentagent

[![tests](https://github.com/burak-bozkir/pentagent/actions/workflows/tests.yml/badge.svg)](https://github.com/burak-bozkir/pentagent/actions/workflows/tests.yml)

> An interactive penetration-testing dashboard and **Model Context Protocol (MCP)** server that wraps common Kali Linux security tools behind a clean web UI and an AI-agent-ready API.

<sub>Formerly **Kali MCP Server** (`kali-mcp-server`).</sub>

<p align="center">
  <img src="docs/screenshot-dashboard.png" alt="Pentagent overview: quick launch with command preview, stats, nmap findings and recent scans" width="900">
</p>

> 🚧 **Under active development.** Pentagent works end to end, but new tools and features land often and the API may still change. See the [Roadmap](#️-roadmap).

Pentagent turns a set of command-line security tools (nmap, sqlmap, gobuster, nikto, hydra, and more) into a single, modern application. You can drive scans from a real-time web dashboard **or** expose the same tools to an AI assistant through MCP — the raw tool output is parsed into structured, risk-rated findings and can be exported to a professional PDF report.

---

## ✨ Features

- **Unified single-server architecture** — the backend serves the REST API, the WebSocket stream, and the dashboard UI from one origin (port `5001`).
- **Real-time scan streaming that survives long scans** — scans start asynchronously and their output is buffered on the server. The dashboard pulls it by offset, with WebSocket pushes for low latency, so a 30-minute gobuster run keeps streaming even if the socket drops or you reload the page. Gobuster shows a real % progress bar. A working **cancel** button kills the whole process group (not just the shell).
- **Per-tool timeouts** — sensible defaults per tool (nmap 15 min, gobuster/nikto/sqlmap 30 min, hydra 1 h), overridable per scan from the UI/API/MCP or via `TIMEOUT_<TOOL>` env vars. A timeout keeps the partial output.
- **Chained recon workflow** — build your own flow: pick tools (rustscan, nmap, enum4linux, smbmap, subfinder, gobuster, dirb, ffuf, feroxbuster, nikto, nuclei, wpscan, sqlmap) in any order, each with its own parameters and wordlist. Host tools run once on the target; web tools run on every web port the last port scan (nmap or rustscan) found (http/https, 8080, 8443, ...). A rustscan step hands its open ports to the next nmap step, and subfinder is skipped when the target is an IP. Default flow: nmap → gobuster → nikto. One click in the dashboard (or one MCP call) runs it, with live per-step progress, combined risk-rated findings and one PDF report for the whole run.

  <p align="center"><img src="docs/screenshot-recon.png" alt="Recon flow builder: rustscan, nmap, smbmap, ffuf, feroxbuster and nuclei in a custom order, with the command preview" width="800"></p>
- **Structured findings** — raw output from nmap / rustscan / nikto / nuclei / gobuster / dirb / ffuf / feroxbuster / sqlmap / hydra / wpscan / enum4linux / smbmap / subfinder is parsed into open ports and risk-rated findings (high / medium / low / info), filterable by category in the dashboard.
- **Scan templates** — 8 built-in templates plus your own saved configurations, with one-click launch.

  <p align="center"><img src="docs/screenshot-templates.png" alt="Templates page: chained recon card and built-in scan templates" width="800"></p>
- **Scheduled scans with diffing** — save any scan or recon flow to run once later (e.g. in 3 hours, or at a set time) or to repeat every N minutes, daily or weekly (server time). Each run is compared with the previous one: new / closed ports, changed service versions, new / resolved findings. Runs reuse the normal endpoints, so they get the same validation, limits and history. Manage them on the *Zamanlanmış* page or with the MCP `schedule_*` tools.
- **PDF reports** — per-scan and summary reports with a branded layout, findings section, and full Unicode (Turkish) support.
- **Modern UI** — a sidebar app with eight pages (overview with quick launch and live console, new scan, recon flow builder, history with a detail panel, templates, scheduled scans, PDF reports, tools/server status), a light/dark theme and Turkish labels. Both the quick launch and the scan page show the exact command before it runs, and suggest common parameters per tool. A wordlist picker searches the lists that are really on the server (Kali's, seclists and your own in `/data`) with their line counts, and a path that doesn't exist is flagged before the scan starts. ffuf has a mode switch (directories, vhost, subdomain) with subdomain wordlists for the name modes.
- **MCP integration** — the same tools are exposed to AI agents (e.g. Claude Desktop) via the Model Context Protocol.
- **Per-tool scan history** — every scan is stored in SQLite, searchable and re-openable.
- **Safer defaults** — CORS is off (other websites can't call the API from your browser), the Flask `SECRET_KEY` is never a public default, tools only read input files from allowed folders (`/usr/share`, `/data`, `ALLOWED_FILE_DIRS`), and the arbitrary-command endpoint (`/api/command` / MCP `execute_command`) is disabled unless you turn it on.

## 🧰 Supported Tools

| Category | Tools |
|----------|-------|
| Reconnaissance | Nmap, RustScan, Enum4linux, SMBMap, Subfinder |
| Web | Gobuster, Dirb, ffuf, Feroxbuster, Nikto, Nuclei, SQLmap, WPScan |
| Credential attacks | Hydra, John the Ripper |

## 🚀 Quick Start

> Requires **Python 3.8+** running on **Kali Linux** (or any host with the tools installed). Use `python3` / `pip3` — not the legacy Python 2 `pip`.

```bash
# 0. get the code
git clone https://github.com/burak-bozkir/pentagent.git
cd pentagent

# 1. (recommended) create a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 2. install dependencies
pip install -r requirements.txt
# on newer Kali without a venv, use: pip install -r requirements.txt --break-system-packages

# 3. run the server (serves API + WebSocket + dashboard)
python3 src/backend/kali_server.py --port 5001 --ip 0.0.0.0
```

Then open the dashboard at **http://127.0.0.1:5001/**

Most tools ship with Kali. Install the newer ones (and the subdomain wordlists from seclists) with:

```bash
sudo apt install -y nuclei ffuf feroxbuster smbmap subfinder rustscan seclists
```

The **Araçlar** (tools) page shows which tools the server found.

## 🐳 Docker (one command)

No Kali host needed: the image is based on `kalilinux/kali-rolling` and ships the tools (nmap, rustscan, gobuster, dirb, ffuf, feroxbuster, nikto, nuclei + its templates, sqlmap, enum4linux, smbmap, subfinder, wpscan, hydra, john, wordlists, seclists), the Python deps and both servers.

```bash
docker compose up -d --build
```

Open **http://127.0.0.1:5001/**. Scan history is kept in the `kali-data` volume, so it survives `docker compose down` (`docker compose down -v` deletes it).

```bash
docker compose logs -f        # server logs
docker compose ps             # shows "healthy" once /health answers
docker compose down           # stop
```

**Options** (put them in `.env` next to `docker-compose.yml`, or in front of the command):

| Variable | Default | Description |
|----------|---------|-------------|
| `KALI_BIND` | `127.0.0.1` | Host address the port is published on. `0.0.0.0` makes the panel reachable from the LAN (needed when Claude Desktop runs on another machine) |
| `KALI_ENABLE_COMMAND`, `SECRET_KEY`, `CORS_ORIGINS`, timeouts… | as in [Configuration](#️-configuration) | Passed through to the server |

```bash
# example: LAN access
KALI_BIND=0.0.0.0 docker compose up -d --build
```

**MCP with Docker.** `mcp_server.py` is in the image as well. If Claude Desktop runs on the same machine as Docker, let it start the MCP server inside the container (no local Python needed):

```json
{
  "mcpServers": {
    "pentagent": {
      "command": "docker",
      "args": ["exec", "-i", "pentagent", "python3", "src/backend/mcp_server.py",
               "--server", "http://127.0.0.1:5001"]
    }
  }
}
```

If Docker runs in the Kali VM and Claude Desktop on Windows, start it with `KALI_BIND=0.0.0.0` and use the normal config from [MCP Integration](#-mcp-integration-claude-desktop) with `--server http://<vm-ip>:5001`.

**Wordlists.** The image has `rockyou.txt`, the dirb lists, seclists and the usual Kali paths such as `/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt` (linked to the same files in seclists). Your own lists go into the data volume (`docker cp list.txt pentagent:/data/`) and show up in the wordlist picker under "Benimkiler".

**Network notes.** The server runs as an unprivileged `pentagent` user, not root. nmap gets only the `NET_RAW` capability, so SYN and OS scans still work. Scans go out through Docker's NAT, which is fine for most targets. To scan from the host's own network interface (e.g. a lab subnet only the host sees), uncomment `network_mode: host` in `docker-compose.yml` and remove `ports:` (Linux only).

## ⚙️ Configuration

Set via environment variables (see [`.env.example`](.env.example)):

| Variable | Default | Description |
|----------|---------|-------------|
| `API_PORT` | `5001` | Server port |
| `API_IP` | `127.0.0.1` | Bind address (`0.0.0.0` for LAN access) |
| `DATABASE_PATH` | `scan_history.db` | SQLite scan-history database |
| `COMMAND_TIMEOUT` | `180` | Timeout for `/api/command` and tools without their own default |
| `TIMEOUT_<TOOL>` | per tool | e.g. `TIMEOUT_GOBUSTER=3600` (defaults: nmap 900, gobuster/dirb/nikto/sqlmap/nuclei/ffuf/feroxbuster 1800, wpscan 1200, enum4linux/smbmap/subfinder/rustscan 600, hydra/john 3600) |
| `MAX_COMMAND_TIMEOUT` | `14400` | Upper limit for any requested timeout |
| `MAX_CONCURRENT_WORKFLOWS` | `2` | Recon workflows allowed to run at the same time |
| `MAX_CONCURRENT_SCANS` | `5` | Single-tool scans allowed to run at the same time (more get `429`) |
| `ALLOWED_HOSTS` | *(empty)* | Extra host names accepted in the `Host` header. IPs and `localhost` always work; others get `403` (DNS-rebinding guard). `*` turns the check off |
| `SCHEDULER_ENABLED` | `1` | `0` stops scheduled scans from running on their own ("run now" still works) |
| `SCHEDULER_TICK` | `30` | Seconds between checks for due scheduled scans |
| `TZ` | *(system)* | Time zone of the schedule times, e.g. `Europe/Istanbul` (Docker containers default to UTC) |
| `ALLOWED_FILE_DIRS` | *(empty)* | Extra folders tools may read input files from (wordlists, hash and user lists). `/usr/share` and `/data` always work; other paths get `400`. `*` turns the check off |
| `TOOL_STATUS_CACHE_TTL` | `60` | Tool-availability cache lifetime (s) |
| `KALI_ENABLE_COMMAND` | `0` | `1` enables `/api/command` (any shell command). Off by default |
| `CORS_ORIGINS` | *(empty = off)* | Comma-separated origins allowed to call the API from a browser |
| `SECRET_KEY` | *(random per run)* | Flask secret. Public placeholder values are ignored |

## 🏗️ Architecture

```
┌──────────────────────────────────────────────┐
│         kali_server.py  (port 5001)           │
│  ┌────────────┐  ┌───────────┐  ┌──────────┐  │
│  │  REST API  │  │ WebSocket │  │  Static  │  │
│  │  /api/...  │  │ (Socket.IO)│ │   UI     │  │
│  └─────┬──────┘  └─────┬─────┘  └────┬─────┘  │
│        │  CommandExecutor (streams)  │        │
│        └───────────┬─────────────────┘        │
│         SQLite (per-tool scan history)        │
│         findings.py (output → findings)       │
│   recon.py + ReconRunner (custom tool flows)  │
└──────────────────────┬───────────────────────┘
                       │  runs
              Kali Linux tools (nmap, sqlmap, …)

   mcp_server.py  ── exposes the same tools to AI agents (MCP)
```

## 📁 Project Structure

```
pentagent/
├── src/
│   ├── backend/
│   │   ├── kali_server.py      # Main unified server (run this)
│   │   ├── mcp_server.py       # MCP integration for AI agents
│   │   ├── findings.py         # Parses raw output → structured findings
│   │   ├── recon.py            # Chained recon logic (web-port detection, commands)
│   │   └── static/             # Dashboard UI (HTML + local Socket.IO)
│   └── tests/                  # Plain-script tests (run by pytest too)
├── tests/                      # pytest suite (parsers, API routes)
├── .github/workflows/tests.yml # CI: pytest on Python 3.11–3.13
├── docs/                       # Documentation & screenshots
├── scripts/                    # Startup scripts
├── Dockerfile                  # All-in-one Kali image
├── docker-compose.yml          # `docker compose up` on port 5001
├── requirements.txt
├── .env.example
└── LICENSE
```

## 🤖 MCP Integration (Claude Desktop)

`src/backend/mcp_server.py` is a stdio MCP server that exposes each tool as an MCP tool (`nmap_scan`, `rustscan_scan`, `gobuster_scan`, `ffuf_fuzz`, `feroxbuster_scan`, `nuclei_scan`, `smbmap_scan`, `subfinder_enum`, `sqlmap_scan`, `hydra_attack`, …), plus the chained workflow tools `recon_workflow`, `recon_status` and `recon_cancel`, and the scheduled-scan tools `schedule_create`, `schedule_list`, `schedule_status` (runs with their diff), `schedule_run` and `schedule_delete`. `wordlist_list` shows an agent which wordlists exist on the server. Every scan tool takes an optional `timeout`. If a scan is still running after 100 seconds (`--max-wait` / `KALI_MCP_MAX_WAIT`; keep it below your MCP client's tool timeout, which is 140 s for Claude's device bridge), the tool returns `status: "running"` with a `scan_id` while the scan keeps going on Kali. The agent then calls `scan_status(scan_id, wait=…)` for the output and parsed findings, or `scan_cancel(scan_id)`. With `recon_workflow` an agent runs a full first-pass recon of a host in one call (optionally with its own ordered `steps`, e.g. `"rustscan,nmap,feroxbuster,nuclei"`). It gets back a compact result (open ports, web targets, per-step status, top findings) instead of raw tool output. It does **not** run the tools itself — it forwards them over HTTP to the REST API (`kali_server.py`). Two processes cooperate:

1. **On Kali** — run the API server, bound so the VM is reachable:
   ```bash
   python3 src/backend/kali_server.py --port 5001 --ip 0.0.0.0
   ```
2. **On your desktop** — your MCP client (Claude Desktop) launches `mcp_server.py` and points it at the Kali API with `--server`.

**How Windows ↔ Kali VM connect:** when Claude Desktop runs on Windows and the tools live in a Kali VM, the MCP server process starts **on Windows** (via the config below) and reaches Kali over plain **HTTP** at the VM's IP on port 5001 — no SSH required. Give the VM a reachable address (VirtualBox *Bridged* or *Host-only* adapter), start the API with `--ip 0.0.0.0`, find the VM's IP with `ip a` on Kali, and use that IP in `--server`. (If you run everything on one machine, use `http://localhost:5001`.)

Add this to `claude_desktop_config.json` (Windows: `%APPDATA%\Claude\claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "pentagent": {
      "command": "C:\\path\\to\\python.exe",
      "args": [
        "C:\\path\\to\\pentagent\\src\\backend\\mcp_server.py",
        "--server", "http://<kali-ip>:5001"
      ]
    }
  }
}
```

Replace the **Python path**, the **repo path**, and `<kali-ip>` with your Kali machine's IP. The `execute_command` tool (any shell command) is only exposed when you add `"--enable-command"` to `args` **and** start the server with `KALI_ENABLE_COMMAND=1`. The Python you point to must have the MCP deps installed (`pip install mcp requests`). Restart Claude Desktop and the `pentagent` tools appear.

## 🧪 Testing

Run everything with pytest (no Kali tools or running server needed; tool runs are faked):

```bash
python3 -m pip install -r requirements-dev.txt
python3 -m pytest
```

`tests/test_findings.py` and `tests/test_findings_new_tools.py` check the output parsers, `tests/test_api.py` the REST routes and recon flows, and `tests/test_scripts.py` runs the plain scripts below. GitHub Actions runs the same suite on every push to `main` and every pull request.

The plain scripts still work on their own:

```bash
python3 src/tests/test_db_schema.py   # database model tests
python3 src/tests/test_recon.py       # recon workflow logic (no server, no Kali tools)
python3 src/tests/test_shell_quoting.py  # URLs with ?/& reach the tools as one argument
python3 src/tests/test_findings_parsers.py  # hydra / wpscan / enum4linux findings parsers
python3 src/tests/test_security.py    # CORS off, /api/command off, SECRET_KEY not a public default
# then start the server and run the full suite (incl. live API checks):
python3 src/tests/test_system.py
```

Developed and tested on **Kali Linux (rolling)** with **Python 3.11+**.

## 🗺️ Roadmap

Pentagent is under active development. Planned next:

- **User management & RBAC** — authentication and role-based access to scans and reports.
- **Alerting** — notify on new high-risk findings (webhook / email / Discord).
- **More tools and integrations** — new scanners as flow steps and MCP tools.

Done so far:

- ~~**Scheduled scans**~~ — interval / daily / weekly scans with run-to-run diffing.
- ~~**Docker**~~ — `docker compose up` (see [Docker](#-docker-one-command)).
- ~~**Chained recon workflow**~~ — custom ordered flows with a visual builder.
- ~~**Dashboard redesign**~~ — sidebar app, command preview, parameter and wordlist suggestions.
- ~~**New tools**~~ — nuclei, ffuf (dir / vhost / subdomain), feroxbuster, smbmap, subfinder, rustscan.

## ⚠️ Legal & Ethical Notice

This project is intended for **authorized security testing and educational purposes only**. Scanning or attacking systems you do not own or have explicit written permission to test is illegal in most jurisdictions. The authors accept no liability for misuse. Always operate within a controlled lab or an engagement with a signed scope.

## 🛠️ Tech Stack

Python · Flask · Flask-SocketIO · SQLAlchemy (SQLite) · ReportLab · vanilla JS + Socket.IO

## 🙏 Credits

Pentagent is built on the code of [MCP-Kali-Server](https://github.com/Wh0am123/MCP-Kali-Server) by Yousof Nahya (MIT), which was itself inspired by [project_astro](https://github.com/whit3rabbit0/project_astro). Thanks to both projects for the foundation.

## 📄 License

Released under the terms in [LICENSE](LICENSE). The original copyright notice from MCP-Kali-Server is kept there, as the MIT license requires.

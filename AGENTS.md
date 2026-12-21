# AGENTS.md — Pentagent

Notes for contributors and AI coding agents working in this repo: how the code is laid out, the rules that keep it working, and how to test it.

## Conventions
- Commit messages follow Conventional Commits (`fix:`, `feat:`, `docs:`, `refactor:`, `test:`, `chore:`).
- Explain non-obvious changes in the PR description, and keep the docs listed below in sync.
- Keep personal or machine-specific data (local paths, IPs, hostnames, names, emails) out of the repo. Use placeholders such as `<kali-ip>` or `/path/to/pentagent`.

## What this is
A pentest dashboard plus an MCP server that wrap Kali tools (nmap, rustscan, gobuster, dirb, ffuf, feroxbuster, nikto, nuclei, sqlmap, enum4linux, smbmap, subfinder, wpscan, hydra, john) behind a web UI and an AI-agent API.

## Architecture (single server)
- `src/backend/kali_server.py` is **the** server (port 5001). It serves the REST API, the Socket.IO WebSocket and the dashboard UI from one origin. There is no separate frontend server. The old 5002 dashboard was removed on purpose; don't bring it back.
- `src/backend/static/dashboard.html` is the UI: vanilla JS, light/dark theme, Turkish labels. `socket.io.min.js` is vendored locally so the UI works offline (the Geist fonts come from Google Fonts and fall back to system fonts offline).
- Pages are `<section class="view" id="v-<page>">` switched by a hash router (`#/overview`, `#/scan`, `#/recon`, `#/history`, `#/templates`, `#/schedules`, `#/reports`, `#/tools`; `VIEWS` + `showView()`). `#/recon` is the overview with the Recon tab open. The tool cards on the scan page drive the hidden `select#tool`, which the rest of the script reads; the command preview (`cmdLines()` / `flowLines()`, also under the overview quick launch) mirrors the server's command builders and is display only. Metasploit was removed on purpose (too complex to drive from a form); don't add it back.
- `src/backend/findings.py` parses raw tool output into structured, risk-rated findings (`high/medium/low/info`). It covers nmap, rustscan (`-g`), nikto, nuclei (`-jsonl`), gobuster, dirb, ffuf (`-json`), feroxbuster, sqlmap, hydra, wpscan (text and `--format json`), enum4linux, smbmap and subfinder. The server adds the machine-readable flags (`-jsonl`, `-json`, `-g`) itself, so keep them when you touch those endpoints. To add a tool, write `parse_<tool>` and register it in `PARSERS`.
- `src/backend/recon.py` holds the chained recon logic (web-port detection, command builders, strict arg validation). A flow is an ordered `steps` list; the tools it may use are `FLOW_TOOLS` (scope `host` = once on the target, `web` = once per web port from the last port-discovery step, or `http://<host>` with none before it). `discovers: True` marks a port-discovery tool (nmap, rustscan); a rustscan step passes its open ports to the next nmap step as `-p`. `needs_domain: True` (subfinder) skips the step when the target is an IP. To add a flow tool: an entry in `FLOW_TOOLS` + a builder in `_BUILDERS` (+ a parser in `findings.py`); the dashboard reads the list from `/api/tools/available` (`flow_tools`). Requests without `steps` still build nmap → gobuster → nikto from the old fields. `ReconRunner` in `kali_server.py` runs it in a background thread. Workflows are stored in `recon_workflows` (steps as JSON). Endpoints: `/api/workflows/*`. MCP tools: `recon_workflow`, `recon_status`, `recon_cancel`.
- `src/backend/schedules.py` holds the scheduled-scan logic with no DB or I/O: spec validation (`once` = `at` or `in_minutes`, `interval` ≥ 10 min, `daily`, `weekly`; naive local server time; `next_run()` returns None when a `once` has run), `next_run()`, snapshots (ports `port/proto` → service, findings keyed by tool + title) and `diff()`. `kali_server.py` stores `ScanSchedule` / `ScheduleRun` (`scan_schedules`, `schedule_runs`), runs due ones from a background thread (`run_due_schedules`, `SCHEDULER_TICK`, off with `SCHEDULER_ENABLED=0`, not started in the reloader parent) and calls the normal endpoints in-process (`_call_endpoint`), so a run gets the same validation and history as a manual scan. A schedule is validated on save with `"dry_run": true` (supported by `run_tool()` and `start_recon_workflow`). Endpoints: `/api/schedules/*`. MCP tools: `schedule_create`, `schedule_list`, `schedule_status`, `schedule_run`, `schedule_delete`. Dashboard page `#/schedules`; "Zamanla…" on the scan page schedules the form's current request.
- `src/backend/wordlists.py` finds the wordlists on the machine (no Flask or DB): `scan()` walks `SYSTEM_DIRS` + the user's folders and lists each real file once, `classify()` gives the kind (`web/dns/pass/user/other`, `own` for the user's files), `FAVORITES` is the one list of popular wordlists (dashboard chips come from it too), `Catalog` caches the result and counts lines in a background thread, only for the lists that are shown (seclists is ~2 GB). Endpoints: `/api/wordlists`, `/api/wordlists/check` (says nothing about files outside `ALLOWED_FILE_DIRS`). MCP tool: `wordlist_list`. In the dashboard every wordlist input has a `data-wlpick="<input id>"` button (one shared `#wl-modal`) and a `data-wlstat="<input id>"` status text; `wlFieldKind()` maps a field to its list kind.
- `src/backend/mcp_server.py` is a stdio MCP server (FastMCP). It does **not** run tools; it forwards calls over HTTP to `kali_server.py` (`--server` / `KALI_API_SERVER`).
- Storage is SQLite with one table per tool (`<tool>_history`) plus `scan_templates`, `recon_workflows`, `scan_schedules` and `schedule_runs`. The 8 built-in templates are seeded on first run and protected from edit and delete.
- Long scans: each tool has its own default timeout (`TOOL_TIMEOUTS`, env `TIMEOUT_<TOOL>`); requests can pass `timeout`. Tool endpoints go through `run_tool()`. `"async": true` returns 202, and the output is buffered per scan (`scan_registry`) and read with `GET /api/scans/<id>?since=N`. The dashboard and the recon UI **pull** output by offset; WebSocket events only nudge a pull. Don't go back to WS-only streaming: missed events lost the output. MCP tools use `run_scan()` (async + bounded wait) and return a `scan_id` for `scan_status` when a scan outlasts `max_wait` (default 100 s, `--max-wait` / `KALI_MCP_MAX_WAIT`). Every MCP wait (`run_scan`, `scan_status`, `recon_workflow`) is capped by it, because MCP clients drop long calls (Claude's device bridge after 140 s).
- Socket.IO is forced to `async_mode="threading"` (real threads + blocking subprocess). The client uses default transports (polling first), because socket.io-client 4.7 has no fallback from websocket-only.
- Route helpers in `kali_server.py`: `@api_errors(label)` turns an exception into a logged 500 JSON error, `@tool_route(tool)` registers `POST /api/tools/<tool>` with it. Tool availability uses `shutil.which` (`TOOL_BINARIES` maps a tool to its binary when the names differ). History models are generated from one list in `TOOL_MODEL_MAPPING`.
- Because of `shell=True`, every single user value put into a tool command (url, target, wordlist, data, username, password...) goes through `shell_arg()` (`shlex.quote`). Otherwise a URL like `?id=1&cat=2` is cut at `&`. Free-form flag strings (`additional_args`, nmap `scan_type`) go through `_extra()` / `src/backend/argsafety.py`: split with `shlex.split`, each word quoted, so `; id` or `$(id)` stays text. `argsafety.check_flags()` also refuses per-tool flags that run code or write files (`nmap -oN`, `sqlmap --eval`, `nuclei -code`, `ffuf -input-cmd`...); recon steps use the same check. Never put a request value into a command without one of these. A new tool gets an entry in `argsafety._RULES`. Input files (wordlists, hash and user lists) go through `_need_file()` and must exist (400 otherwise); tests stub `file_exists`. Every file a tool reads must be inside `ALLOWED_FILE_DIRS` (`/usr/share`, `/data` + env; `path_allowed()` resolves symlinks and `../`): `_need_file()` checks the fields, and `_guard()` checks files named by flags, which `argsafety.file_values()` lists from the `files` / `maybe_files` / `positional_files` rules (recon steps too). John options are matched by prefix (`john_style`), as john itself does. A new tool flag that reads a file goes into its `files` rule.
- Scans run via `CommandExecutor` with `shell=True` in a **new process group**. Cancel and timeout kill the whole group with `os.killpg`. Keep it that way, or the tool keeps running after "cancel".
- Security defaults: CORS is off unless `CORS_ORIGINS` is set (Socket.IO too: `cors_allowed_origins=None` = same-origin). `SECRET_KEY` is random per run if unset, and known placeholder values are ignored. `/api/command` returns 403 unless `KALI_ENABLE_COMMAND=1`; `mcp_server.py` only registers `execute_command` with `--enable-command`. `HostGuard` (WSGI middleware in front of Flask and Socket.IO) refuses a `Host` that is not an IP, `localhost` or in `ALLOWED_HOSTS` (DNS rebinding). `--debug` on a non-loopback address keeps the Werkzeug debugger off. Single-tool scans are capped by `MAX_CONCURRENT_SCANS` (429). Client `scan_id`s must match `_SCAN_ID_RE`; the dashboard sends random UUIDs. PDF builders escape every dynamic value (`_cells()` does it for table cells). The Docker image runs as the `pentagent` user (entrypoint fixes `/data` ownership, then drops root; nmap has only `cap_net_raw`). There is no API auth yet: run the server on localhost or a trusted lab network (see *Roadmap*).
- PDFs come from ReportLab with a registered DejaVu font, so Turkish characters render. Without reportlab, the endpoints return 503.

## Run
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python3 src/backend/kali_server.py --port 5001 --ip 0.0.0.0
# open http://127.0.0.1:5001/
```
Docker: `docker compose up -d --build` (Kali base image with the tools, DB in the `kali-data` volume at `/data`, port published on `KALI_BIND`, default `127.0.0.1`). MCP inside the container: `docker exec -i pentagent python3 src/backend/mcp_server.py --server http://127.0.0.1:5001`.

## Test
Main entry point is pytest (`pytest.ini` limits it to `tests/`). No Kali tools or server needed: `tests/conftest.py` fakes `CommandExecutor.execute`.
```bash
python3 -m pip install -r requirements-dev.txt
python3 -m pytest
```
- `tests/test_schedules.py`: schedule specs, next-run math, diff, `/api/schedules`, runs through the fake executor.
- `tests/test_wordlists.py`: wordlist catalog and its API.
- `tests/test_findings.py`: parsers. `tests/test_api.py`: REST routes. `tests/test_hardening.py`: injection, dangerous flags, Host check, scan limit, PDF escaping. `tests/test_scripts.py`: runs the plain scripts in `src/tests/` as subprocesses.
- CI: `.github/workflows/tests.yml` (push to main, PRs; Python 3.11-3.13).
- The scripts in `src/tests/` run checks at import time, so pytest must not collect them directly.

The plain scripts also run on their own:
```bash
python3 src/tests/test_db_schema.py   # DB models
python3 src/tests/test_recon.py       # recon workflow logic, no server
python3 src/tests/test_shell_quoting.py  # user values (URLs with ?/&) quoted in tool commands
python3 src/tests/test_findings_parsers.py  # hydra/wpscan/enum4linux parsers on sample output
python3 src/tests/test_security.py    # CORS off, /api/command off, SECRET_KEY
python3 src/tests/test_system.py      # full suite; live checks need the server running
```
For end-to-end checks without Kali, put fake `nmap`/`nikto`/`gobuster`/`sqlmap` scripts on `PATH`. Start the server with `subprocess.Popen` inside the test process so it doesn't outlive the test.

## Environment gotchas
- `mcp` is pinned `<2`: mcp 2.x removed `mcp.server.fastmcp` (renamed to `MCPServer`).
- On some Kali installs, bare `pip` still points to **Python 2.7**. Always use `python3 -m pip` or a venv.
- A common setup is an MCP client on the host OS (e.g. Windows) and the tools in a Kali VM. The MCP link is HTTP to `<kali-ip>:5001`, not SSH. If you edit the code on the host, the VM only sees the change after a git push/pull or a copy.
- Never commit `*.db`, `instance/`, `.env` or `.venv/` (already in `.gitignore`).

## Docs to keep in sync
`README.md` (features, MCP config, roadmap), `docs/API.md` (every endpoint), `docs/DEVELOPMENT.md`, `docs/KALI_DEPLOYMENT.md`. When you add or change an endpoint, update `docs/API.md`.

## Roadmap
Next candidates (same list as the README):
1. Authentication (login) and RBAC.
2. Alerting on new high-risk findings (webhook / email / Discord); scheduled-scan diffs are the natural trigger.
3. More tools and integrations (new flow steps and MCP tools).

Done: scheduled scans with run-to-run diffing; chained recon workflow with a custom flow builder; more parsers (hydra, wpscan,
enum4linux); Docker / `docker compose up`; dashboard redesign; nuclei, ffuf (dir / vhost /
subdomain), feroxbuster, smbmap, subfinder, rustscan. A scope allowlist was considered and
dropped by the maintainer.

## Legal
Authorized testing only. Keep the legal notice in the README.

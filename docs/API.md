# API Documentation

All endpoints are served by the unified server (`kali_server.py`).

## Base URL

```
http://127.0.0.1:5001
```

Use `--ip 0.0.0.0` to expose it on the network (e.g. `http://<kali-ip>:5001`).

A successful **scan** response has this shape:

```json
{
  "success": true,
  "scan_id": "3f2b9c1e-8d4a-4b6f-9a1c-2e7d5f0b8c34",
  "command": "nmap -sV -T4 -Pn 10.0.0.5",
  "return_code": 0,
  "timed_out": false,
  "stdout": "...",
  "stderr": "",
  "partial_results": false
}
```

---

## Tool Execution

`POST /api/tools/<tool>` — every tool also accepts these optional fields:

| Field | Meaning |
|-------|---------|
| `scan_id` | ID for the live WebSocket room and `/api/scans/<id>` (a UUID is generated if omitted). Send a random UUID: anyone who knows the ID can read the live output. 8-80 letters, digits, `-`, `_`; an ID already in use is a `400` |
| `timeout` | Max run time in seconds (10 – `MAX_COMMAND_TIMEOUT`). Omitted = the tool's default (table below) |
| `async` | `true` → respond **202** at once and run in the background. Poll `GET /api/scans/<scan_id>`. Without it the request blocks until the scan ends (old behaviour) |
| `dry_run` | `true` → only validate the request: `200 { success, dry_run, command, timeout }`, nothing runs. `POST /api/workflows/recon` accepts it too (`200 { success, dry_run, options }`) |

**`additional_args` (and nmap's `scan_type`)** are split into words like a shell would
(quotes group words, e.g. `-H "Cookie: a=b"`), and every word is passed to the tool as one
literal argument. Shell syntax such as `;`, `&&`, `|`, `$(...)` or `>` is not run; the tool
just gets it as text. Unbalanced quotes or line breaks are a `400`.

Flags that would let a request run code or read/write files on the server are refused with
`400` (`'<flag>' is not allowed for <tool>`). Examples: nmap `-oN/-oX/-oA...`, `--datadir`,
`--script` / `--script-args` with a local path; sqlmap `--eval`, `--alert`, `--output-dir`,
`--tamper` with a path, `-c`, `-s`, `-t`; nuclei `-code`, `-o`, `-t`/`-w` with an absolute path;
ffuf `-input-cmd`, `-o`; output flags of gobuster, dirb, nikto, feroxbuster, wpscan, hydra,
subfinder; john `--pot`, `--session`; smbmap `--upload`, `--download`. The full list is in
`src/backend/argsafety.py`. Recon flow steps go through the same check.

At most `MAX_CONCURRENT_SCANS` (default 5) single-tool scans run at once; more return **429**.

Input files (`wordlist`, john `hash_file`, hydra `username_file` / `password_file`, and the
wordlist of every recon step) must exist on the server, otherwise the request is a **400**
(`wordlist not found on the server: <path>`) and nothing runs. Some tools (feroxbuster) exit
with code 0 when they can't open the wordlist, so without this check the scan looked completed.

Every file a tool reads has to be an absolute path inside an **allowed folder**: `/usr/share`
(the system wordlists: `wordlists`, `seclists`, `dirb`, `john` ...) and `/data` (the Docker
volume), plus the folders in `ALLOWED_FILE_DIRS` (comma separated; `*` turns the check off).
Symlinks and `../` are resolved first. This covers the fields above and files given through
flags in `additional_args` or recon step args: nmap `-iL` / `--excludefile`, gobuster / ffuf /
feroxbuster `-w`, hydra `-L` / `-P` / `-C` / `-M`, sqlmap `-r` / `-m` / `-l`, nuclei `-l` / `-r`,
subfinder `-dL`, smbmap `--host-file`, wpscan `--passwords` / `--usernames` and rustscan `-a` when
the value is a path, and every bare word in john's arguments (john reads them as hash files).
Anything else is a **400** (`... is outside the folders the server may read`), so a request
can't make a tool print `/etc/shadow` or a private key. John's options are matched the way john
reads them (abbreviated, one or two dashes, `=` or `:`), so `--po:/tmp/x` counts as `--pot`.

Default timeouts per tool (override with env `TIMEOUT_<TOOL>`, e.g. `TIMEOUT_GOBUSTER=3600`):

| Tool | Default (s) |
|------|-------------|
| nmap | 900 |
| gobuster, dirb, nikto, sqlmap, nuclei, ffuf, feroxbuster | 1800 |
| wpscan | 1200 |
| enum4linux, smbmap, subfinder, rustscan | 600 |
| hydra, john | 3600 |

When a scan hits its timeout the process group is killed, the output collected so far is saved
to history and the status is `timeout` (`success: true`, `partial_results: true`).

Async start response (**202**):
```json
{ "success": true, "async": true, "scan_id": "3f2b9c1e-8d4a-4b6f-9a1c-2e7d5f0b8c34", "status": "running",
  "command": "gobuster dir -u http://10.0.0.5 -w ...", "timeout": 1800,
  "status_url": "/api/scans/3f2b9c1e-8d4a-4b6f-9a1c-2e7d5f0b8c34" }
```

### Nmap
```
POST /api/tools/nmap
{
  "target": "10.0.0.5",
  "scan_type": "-sV",             // optional (default -sCV)
  "ports": "1-1000",              // optional
  "additional_args": "-T4 -Pn"    // optional
}
```

### Gobuster
```
POST /api/tools/gobuster
{
  "url": "http://10.0.0.5",
  "mode": "dir",                  // dir | dns | fuzz | vhost
  "wordlist": "/usr/share/wordlists/dirb/common.txt",
  "additional_args": "-t 50"
}
```

### Dirb
```
POST /api/tools/dirb
{ "url": "http://10.0.0.5", "wordlist": "/usr/share/wordlists/dirb/common.txt", "additional_args": "" }
```

### Nikto
```
POST /api/tools/nikto
{ "target": "http://10.0.0.5", "additional_args": "" }
```

### SQLmap
```
POST /api/tools/sqlmap
{ "url": "http://10.0.0.5/page?id=1", "data": "", "additional_args": "--batch --dbs" }
```

### Enum4linux
```
POST /api/tools/enum4linux
{ "target": "10.0.0.5", "additional_args": "-a" }
```

### WPScan
```
POST /api/tools/wpscan
{ "url": "http://wordpress-site.com", "additional_args": "--enumerate vp" }
```

### Nuclei
```
POST /api/tools/nuclei
{
  "url": "http://10.0.0.5",       // or "target"
  "severity": "critical,high",    // optional (-severity)
  "tags": "cve,exposure",         // optional (-tags)
  "additional_args": "-rl 50"     // optional
}
```
Runs `nuclei -u <url> -jsonl -silent -nc ...`; every JSON line becomes a finding
(`critical` and `high` → high, with a `KRİTİK:` prefix for critical).

### ffuf
```
POST /api/tools/ffuf
{
  "url": "http://10.0.0.5/FUZZ",
  "mode": "dir",                  // dir (default) | vhost | subdomain
  "wordlist": "/usr/share/wordlists/dirb/common.txt",   // optional, default depends on mode
  "domain": "",                   // vhost only: the site's domain when url is an IP
  "additional_args": "-mc all -fc 404"
}
```
Always adds `-json -noninteractive`.

| Mode | What it fuzzes | Default wordlist |
|------|----------------|------------------|
| `dir` | `FUZZ` in the URL (path, parameter) or in `additional_args`. Without `FUZZ`, `/FUZZ` is appended. | `/usr/share/wordlists/dirb/common.txt` |
| `vhost` | Same URL, header `Host: FUZZ.<domain>` (domain from `domain` or the URL host). Adds `-ac` unless `additional_args` has a filter (`-fs`, `-fw`, `-fl`, `-fc`, `-fr`, `-ft`, `-ac`). | `/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt` |
| `subdomain` | `http(s)://FUZZ.<host>/...` (names must resolve in DNS). | same as vhost |

`vhost` and `subdomain` need a domain name, not an IP (**400** otherwise). Example for a lab box
without DNS: `{"url": "http://10.0.0.5", "mode": "vhost", "domain": "site.thm"}` →
`ffuf -u http://10.0.0.5 -w .../subdomains-top1million-5000.txt -json -noninteractive -H 'Host: FUZZ.site.thm' -ac`.
In vhost mode a finding is titled with the vhost it found (`Vhost: dev.site.thm → HTTP 200`).

### Feroxbuster
```
POST /api/tools/feroxbuster
{ "url": "https://10.0.0.5", "wordlist": "/usr/share/wordlists/dirb/common.txt", "additional_args": "-d 2 -x php" }
```
Always adds `--no-state -q`; https URLs also get `-k`.

### SMBMap
```
POST /api/tools/smbmap
{ "target": "10.0.0.5", "username": "", "password": "", "domain": "", "additional_args": "-r" }
```
Without credentials smbmap tries a null / guest session. Writable shares are rated high,
readable non-default shares medium.

### Subfinder
```
POST /api/tools/subfinder
{ "domain": "example.com", "additional_args": "-all" }   // or "target"
```
Runs `subfinder -d <domain> -silent ...`. Subfinder is passive (it asks public sources such as
certificate logs) and takes no wordlist; to brute-force names use ffuf in `vhost` or `subdomain`
mode. With `-active -ip` the IP of each name is shown in the finding. Subdomains such as `dev.`,
`admin.`, `staging.` are rated low, the rest info.

### RustScan
```
POST /api/tools/rustscan
{ "target": "10.0.0.5", "ports": "1-65535", "additional_args": "--ulimit 5000" }
```
Runs `rustscan -a <target> -g ...` (greppable output, no automatic nmap run).
`additional_args` defaults to `--ulimit 5000` when omitted. Returns open ports; the service
name is guessed from the port number, so follow up with nmap `-sV`.

### Hydra
```
POST /api/tools/hydra
{
  "target": "10.0.0.5",
  "service": "ssh",
  "username": "admin",            // or "username_file": "/path/users.txt"
  "password_file": "/path/passwords.txt",
  "additional_args": "-t 4 -f"
}
```

### John the Ripper
```
POST /api/tools/john
{ "hash_file": "/root/hashes.txt", "wordlist": "/usr/share/wordlists/rockyou.txt", "format": "raw-md5" }
```

### Generic command
```
POST /api/command
{ "command": "whoami" }     // basic injection guard applied
```
**Disabled by default** (returns `403`): it is a full shell, and its small pattern filter is not
a security boundary (pipes and redirects pass). Enable it with `KALI_ENABLE_COMMAND=1` only on
a machine nobody else can reach.

### Live scan state & buffered output
```
GET /api/scans/<scan_id>?since=0     # state + output lines from absolute index `since`
GET /api/scans/<scan_id>?lines=0     # state only
GET /api/scans/active                # scans still running (to re-attach after a page reload)
```
The server keeps each scan's output in memory (last 5000 lines, the 200 most recent scans).
Pass the previous response's `next` as `since` to get only the new lines. This works even if
WebSocket events were missed or the socket never connected.
```json
{
  "scan_id": "scan_…", "tool": "gobuster", "status": "running",
  "elapsed": 412.3, "timeout": 1800,
  "progress": {"done": 1840, "total": 4614, "percent": 39.88},
  "lines": [{"n": 5, "type": "stdout", "line": "/admin (Status: 301) [Size: 312]"}],
  "next": 6, "total_lines": 6, "skipped": 0, "more": false,
  "return_code": null, "timed_out": false, "history_id": null
}
```
- `status`: `starting` · `running` · `completed` · `failed` · `timeout` · `cancelled`
- `progress` is only set for tools that report it (gobuster's `Progress: x / y (p%)` ticker).
  Those ticker lines are not stored as output.
- ANSI escape codes (e.g. gobuster's line-clear prefix) are stripped from output and history.
- `history_id` is set once the scan is saved; then use `/api/history/<history_id>`.
- `404` = unknown or expired scan ID; use `/api/history` instead.

### Cancel a running scan
```
POST /api/scans/cancel/<scan_id>
```

---

## Chained Recon Workflow

Runs an ordered list of tools on **one host**. You pick the tools and their order in `steps`:

| Tool | Scope | Default args | Wordlist |
|------|-------|--------------|----------|
| `rustscan` | host (port discovery) | `--ulimit 5000` (always `-g`) | — |
| `nmap` | host (port discovery) | `-sV -T4 -Pn` | — |
| `enum4linux` | host | `-a` | — |
| `smbmap` | host | — | — |
| `subfinder` | host (domain only) | — (always `-silent`) | — |
| `gobuster` | web | `-t 30` (https also gets `-k`) | yes |
| `dirb` | web | — | yes |
| `ffuf` | web | — (`<url>/FUZZ`, always `-json -noninteractive`) | yes |
| `feroxbuster` | web | `-d 2` (always `--no-state -q`, https also `-k`) | yes |
| `nikto` | web | — | — |
| `nuclei` | web | — (always `-jsonl -silent -nc`) | — |
| `wpscan` | web | — (https also gets `--disable-tls-checks`) | — |
| `sqlmap` | web | `--crawl=2` (always `--batch`) | — |

- **host** tools run once on the target.
- **web** tools run once per web port found by the **last port-discovery step before them**
  (nmap or rustscan; http/https: `80`, `443`, `8080`, `8443`, `ssl/http`, `http-proxy`, ...).
  With no port-discovery step before them they run on `http://<target>`. If that step found no
  web port (or failed), the web step is `skipped`.
- A finished **rustscan** step hands its open ports to the next **nmap** step as `-p <ports>`
  (unless the request sets `ports`), so `rustscan → nmap` gives a fast full scan plus versions.
  rustscan alone guesses web ports from the port number (80, 443, 8080, 8443, ...).
- **subfinder** needs a domain: when the target is an IP address the step is `skipped`.
- The list comes from `recon.FLOW_TOOLS`; `GET /api/tools/available` returns it as `flow_tools`.

Steps run one at a time in a background thread. Every step is a normal scan:
it is saved in `<tool>_history`, streams over Socket.IO and can be cancelled.

### Start
```
POST /api/workflows/recon
{
  "target": "10.0.0.5",          // required: single IP or hostname (no CIDR, no URL)
  "workflow_id": "<uuid>",       // optional: pick the ID to join its Socket.IO room first
  "steps": [                     // optional, 1-10 steps, run in this order
    {"tool": "nmap", "args": "-sV -T4 -Pn"},     // args omitted = tool default, "" = none
    {"tool": "gobuster", "wordlist": "/usr/share/wordlists/dirb/big.txt"},
    "nikto"                                      // a bare tool name uses its defaults
  ],
  "ports": "1-1000,8080",        // optional nmap port spec (added to every nmap step)
  "max_web_targets": 5,          // optional, 1-20
  "step_timeout": 2400           // optional, one timeout for every step (10-14400);
                                 // omitted = each tool's default (nmap 900, gobuster/nikto 1800)
}
```
Without `steps`, the older fields build the classic chain nmap → gobuster → nikto:
```
{
  "target": "10.0.0.5",
  "nmap_scan_type": "-sV",       // optional
  "nmap_args": "-T4 -Pn",        // optional
  "ports": "1-1000,8080",        // optional nmap port spec
  "run_gobuster": true,          // optional (default true)
  "run_nikto": true,             // optional (default true)
  "wordlist": "/usr/share/wordlists/dirb/common.txt",
  "gobuster_args": "-t 30",      // optional (https targets also get -k)
  "nikto_args": ""               // optional
}
```
Returns **202** right away:
```json
{ "success": true, "workflow_id": "3f1c...", "workflow": { "status": "running", "steps": [ ... ] } }
```
Argument fields only accept letters, digits, spaces and `- _ = . , : / +`.
Shell metacharacters (`;`, `|`, `&`, `>`, `<`, backtick, `$`, quotes) are rejected with **400**.
At most `MAX_CONCURRENT_WORKFLOWS` (default 2) run at once; more return **429**.
A duplicate `workflow_id` returns **409**.

### Read / list / cancel / report
```
GET  /api/workflows?limit=20            # recent workflows (light step view)
GET  /api/workflows/<id>                # full state: steps, web targets, summary, findings
POST /api/workflows/<id>/cancel         # kill the running step, skip the rest (404 if not running)
GET  /api/workflows/<id>/report         # PDF report of the whole workflow
```

`GET /api/workflows/<id>` response (shortened):
```json
{
  "success": true,
  "workflow": {
    "id": "3f1c...", "target": "10.0.0.5", "status": "completed",
    "web_targets": [
      {"port": "80",  "scheme": "http",  "service": "http",     "url": "http://10.0.0.5"},
      {"port": "443", "scheme": "https", "service": "ssl/http", "url": "https://10.0.0.5"}
    ],
    "steps": [
      {"index": 0, "tool": "nmap", "target": "10.0.0.5", "status": "done",
       "command": "nmap -sV -T4 -Pn 10.0.0.5", "history_id": "...", "duration": 41.2,
       "note": "", "summary": {"open_ports": 7, "high": 2}, "ports": [], "findings": []},
      {"index": 1, "tool": "gobuster", "target": "http://10.0.0.5", "status": "done"}
    ],
    "summary": {"open_ports": 7, "web_targets": 2, "high": 2, "medium": 10, "low": 4,
                "info": 2, "total": 18, "steps_total": 5, "steps_done": 5, "steps_failed": 0},
    "findings": [ {"severity": "high", "title": "...", "tool": "nmap", "source": "10.0.0.5", "step": 0} ]
  }
}
```

- `options.steps` holds the requested flow; `steps` grows as the flow runs (a web tool adds one step per web port).
- Workflow `status`: `running` / `completed` / `failed` (no step finished, or server restarted) / `cancelled`
- Step `status`: `pending` / `running` / `done` / `failed` / `skipped` (tool not installed) / `cancelled`
- A step that exits non-zero but produced parseable findings (common with nikto) is `done`, with a `note`.
- Each step keeps at most 50 findings (most severe first). Use `history_id` with
  `/api/history/<id>` for the full raw output.

---

## Wordlists

```
GET /api/wordlists                 # wordlists on the server, popular ones first
    ?kind=web|dns|pass|user|other|own   # own = files in /data and ALLOWED_FILE_DIRS
    &q=raft+medium                 # words the path must contain
    &favorites=1                   # popular lists only
    &limit=100                     # max 500
    &wait=0.3                      # seconds to wait for line counts (max 10)
    &refresh=1                     # look at the disk again (the list is cached for 60 s)
GET /api/wordlists/check?path=...  # can a scan use this path?
```

```json
{
  "success": true, "kind": "web", "total": 8, "returned": 8, "counting": false,
  "counts": {"web": 8, "dns": 0, "pass": 0, "user": 0, "other": 0, "own": 0},
  "wordlists": [
    {"path": "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
     "kind": "web", "label": "raft-medium-dirs", "favorite": true, "own": false,
     "size": 250427, "lines": 29999}
  ]
}
```

The server looks in `/usr/share/seclists`, `/usr/share/wordlists`, `/data` and the
`ALLOWED_FILE_DIRS` folders (4 levels deep) for `.txt`, `.lst`, `.dic`, `.dict`, `.list` and
`.wordlist` files. A file with several names (Kali links many) is listed once. Lines are counted
in the background, only for the lists in the answer: `lines` is `null` and `counting` is `true`
until then (`lines` stays `null` above 1 GB). `counts` has the matches per kind.

`check` returns `allowed`, `exists`, `size`, `lines` and `counting`. For a path outside the
allowed folders it returns `allowed: false` and doesn't say whether the file exists.

MCP tool: `wordlist_list(kind, query, limit)`.

---

## Tools & Health

`GET /health` also returns `allowed_file_dirs` (the folders above; `null` when the check is off).

```
GET /health                    # server status, per-tool availability,
                               #   command_endpoint_enabled
GET /api/tools/available       # tools grouped by category, with availability, timeouts and
                               # flow_tools (what a recon flow can chain: scope, default args, wordlist)
```

---

## Scan History

```
GET  /api/history?limit=50&tool=nmap      # list (optionally filter by tool)
GET  /api/history/<id>                     # single scan (id = UUID) or tool history (id = tool name)
GET  /api/history/detail/<id>              # single scan detail
GET  /api/history/stats?tool=nmap          # statistics
DELETE /api/history?tool=nmap              # clear all, or one tool
```

---

## Findings (parsed results)

```
GET /api/history/<id>/findings
```
Returns structured, risk-rated findings parsed from the scan output
(supported: nmap, rustscan, nikto, nuclei, gobuster, dirb, ffuf, feroxbuster, sqlmap, hydra,
wpscan, enum4linux, smbmap, subfinder;
others return `"supported": false`):

```json
{
  "tool": "nmap",
  "supported": true,
  "ports": [
    {"port": "3306", "proto": "tcp", "state": "open",
     "service": "mysql", "version": "MySQL 5.7.33", "risk": "high"}
  ],
  "findings": [
    {"title": "mysql (3306/tcp) exposed", "detail": "...", "severity": "high"}
  ],
  "summary": {"open_ports": 4, "high": 1, "medium": 2, "low": 1, "info": 0, "total": 3}
}
```

---

## PDF Reports

```
GET /api/history/<id>/report      # per-scan PDF (includes findings)
GET /api/report/summary?limit=50  # summary PDF of recent scans
```
Returns `application/pdf` as a download. Requires `reportlab`
(`pip install reportlab`); otherwise responds `503`.

---

## Scan Templates

```
GET    /api/templates             # list (built-in + user)
POST   /api/templates             # create  { name, tool, target?, params?, wordlist?, description? }
GET    /api/templates/<id>        # read
PUT    /api/templates/<id>        # update (user templates only)
DELETE /api/templates/<id>        # delete (user templates only)
```

---

## Scheduled Scans

A schedule repeats one scan request on its own: a single tool (`kind: "tool"`, `params` = the
body of `POST /api/tools/<tool>`) or a recon flow (`kind: "recon"`, `params` = the body of
`POST /api/workflows/recon`). The request is checked with a dry run when it is saved, and each
run goes through the same endpoint, so validation, quoting, flag checks, limits and history are
the same as for a scan started by hand. `async`, `scan_id`, `workflow_id` and `dry_run` are
dropped from `params`.

```
GET    /api/schedules                 # list, with each schedule's last run
POST   /api/schedules                 # create  { name, kind, tool?, params, schedule, enabled? } → 201
GET    /api/schedules/<id>?runs=20    # schedule + latest runs (max 50) with their diff
PUT    /api/schedules/<id>            # update any of { name, tool, params, schedule, enabled }
DELETE /api/schedules/<id>            # delete the schedule and its runs (scan history stays)
POST   /api/schedules/<id>/run        # run now → 202 { run_id }; 409 if it is already running
```

`schedule` (times are the server's local time; set `TZ` in Docker):

```json
{ "type": "once",   "in_minutes": 180 }         // one run, 3 hours from now
{ "type": "once",   "at": "2026-12-14T18:30" }  // one run at that time (an ISO offset is converted)
{ "type": "interval", "minutes": 360 }          // 10 – 43200
{ "type": "daily",  "time": "03:00" }
{ "type": "weekly", "day": 0, "time": "03:00" } // day: 0 = Monday … 6 = Sunday
```

A `once` schedule must be in the future (at most 365 days ahead). After it runs, its
`next_run_at` is `null` and the schedule shows `"finished": true`; its run and diff stay.

A background thread checks for due schedules every `SCHEDULER_TICK` seconds (`SCHEDULER_ENABLED=0`
turns it off). An overdue schedule (e.g. the server was off) runs once, and its next time is
counted from then. A schedule that is still running skips its turn. The newest 50 runs are kept.

Run object: `status` is `running`, `completed`, `failed` or `skipped` (the scan limit was full);
`trigger` is `schedule` or `manual`; `ref_id` is the history ID (tool) or workflow ID (recon).
A completed run is compared with the previous completed run of the same schedule:

```json
"diff": {
  "baseline": false,
  "new_ports":     [{ "port": "8080/tcp", "service": "http-proxy Werkzeug httpd 3.0.1" }],
  "closed_ports":  [{ "port": "21/tcp", "service": "ftp vsftpd 2.3.4" }],
  "changed_ports": [{ "port": "22/tcp", "before": "ssh OpenSSH 8.9p1", "after": "ssh OpenSSH 9.6p1" }],
  "new_findings":      [{ "tool": "nmap", "title": "…", "severity": "high" }],
  "resolved_findings": [],
  "counts": { "ports": 4, "findings": 6, "new_ports": 1, "closed_ports": 1, "changed_ports": 1,
              "new_findings": 1, "new_high": 1, "resolved_findings": 0 }
}
```

The first completed run is the `baseline` (nothing to compare with). Findings are matched by
tool and title; summary lines such as "5 açık port bulundu" are left out, since the port diff
already covers them. Times in responses carry the server's UTC offset.

---

## WebSocket (Socket.IO)

Connect to the same origin (`http://<host>:5001`). Events:

| Direction | Event | Payload |
|-----------|-------|---------|
| client → server | `join_scan` | `{ scan_id }` |
| client → server | `cancel_scan` | `{ scan_id }` |
| server → client | `scan_started` | `{ scan_id, command }` |
| server → client | `scan_output` | `{ scan_id, type, line, line_count, elapsed }` |
| server → client | `scan_progress` | `{ scan_id, done, total, percent, elapsed }` (gobuster) |
| server → client | `scan_completed` | `{ scan_id, return_code, line_count, elapsed }` |
| server → client | `scan_timeout` / `scan_cancelled` | `{ scan_id, ... }` |
| server → client | `workflow_update` | light workflow (status, steps, summary) + `workflow_id` |
| server → client | `workflow_step_started` | `{ workflow_id, index, tool, target, command, scan_id }` |
| server → client | `workflow_finished` | `{ workflow_id, status }` |

For a recon workflow, send `join_scan` with the **workflow ID** as `scan_id`. That room receives the
workflow events **and** every step's `scan_started` / `scan_output` / `scan_completed`
(each step's own `scan_id` is `<workflow_id>_s<index>`).

---

## Errors

```json
{ "error": "Target parameter is required" }        // 400
{ "error": "'-oN' is not allowed for nmap ..." }    // 400
{ "error": "The generic command endpoint is disabled..." } // 403
Forbidden: unknown Host header ...                  // 403 (plain text, see Notes)
{ "error": "Scan not found in history" }            // 404
{ "error": "workflow_id already exists" }           // 409
{ "error": "Aynı anda en fazla 2 recon akışı ..." } // 429
{ "error": "At most 5 scans can run at once ..." }  // 429
{ "error": "PDF support not installed..." }         // 503
{ "error": "Server error: ..." }                    // 500
```

## Example (cURL)

```bash
# Health
curl http://127.0.0.1:5001/health

# Run an nmap scan
curl -X POST http://127.0.0.1:5001/api/tools/nmap \
  -H "Content-Type: application/json" \
  -d '{"target":"10.0.0.5","scan_type":"-sV"}'

# History + findings + report
curl "http://127.0.0.1:5001/api/history?limit=10"
curl http://127.0.0.1:5001/api/history/<scan-id>/findings
curl -OJ http://127.0.0.1:5001/api/history/<scan-id>/report

# Chained recon: nmap -> gobuster + nikto on every web port
curl -X POST http://127.0.0.1:5001/api/workflows/recon \
  -H "Content-Type: application/json" \
  -d '{"target":"10.0.0.5","max_web_targets":3}'

# Your own order: SMB first, then nmap, then wpscan on every web port
curl -X POST http://127.0.0.1:5001/api/workflows/recon \
  -H "Content-Type: application/json" \
  -d '{"target":"10.0.0.5","steps":["enum4linux","nmap",{"tool":"wpscan","args":"--enumerate vp"}]}'
curl http://127.0.0.1:5001/api/workflows/<workflow-id>
curl -OJ http://127.0.0.1:5001/api/workflows/<workflow-id>/report
```

## Notes

- **No authentication** is implemented — run on a trusted network only.
- The `Host` header must be an IP address, `localhost`, or a name listed in `ALLOWED_HOSTS`
  (comma separated; `*` turns the check off). Other hosts get a plain-text **403**. This blocks
  DNS-rebinding attacks, where a website points its own domain at `127.0.0.1` to reach the API
  from your browser. It applies to REST and Socket.IO.
- CORS is off by default (REST and Socket.IO accept same-origin browsers only). Set
  `CORS_ORIGINS="http://a,http://b"` to allow other origins.
- Each tool has its own default timeout (see *Tool Execution*); `COMMAND_TIMEOUT` (180 s) only
  applies to `/api/command` and unknown tools. `MAX_COMMAND_TIMEOUT` (14400 s) caps any request.
- For long scans prefer `"async": true` + `GET /api/scans/<id>`: a blocking HTTP request that stays
  open for 30 minutes is easily cut by browsers, proxies or the MCP client.

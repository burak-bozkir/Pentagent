# Kali Deployment Guide

How to run Pentagent on a Kali Linux machine. The whole app is a single
server — no separate dashboard process.

> **Docker alternative:** with Docker installed you can skip the steps below and
> run `docker compose up -d --build` from the repo root. See the *Docker*
> section of the README.

## 1. Get the code onto Kali

**Option A — git (recommended):**
```bash
cd ~
git clone https://github.com/burak-bozkir/pentagent.git
cd pentagent
```

**Option B — copy from another machine (scp):**
```bash
scp -r ./pentagent kali@<kali-ip>:/home/kali/
```

**Option C — VirtualBox/VMware shared folder:**
```bash
cp -r /media/sf_pentagent ~/pentagent
```

## 2. Install dependencies

Always use the **Python 3** interpreter (`python3` / `python3 -m pip`), never the
legacy Python 2 `pip`:

```bash
cd ~/pentagent
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

> On newer Kali without a venv you may need:
> `python3 -m pip install -r requirements.txt --break-system-packages`

The scan tools come from apt. A default Kali install has most of them; add the newer ones with:

```bash
sudo apt update
sudo apt install -y nuclei ffuf feroxbuster smbmap subfinder rustscan seclists
nuclei -update-templates      # nuclei templates (also fetched on first run)
```

The dashboard's **Araçlar** page (and `GET /api/tools/available`) shows which tools the server found.

## 3. Run the server

```bash
python3 src/backend/kali_server.py --port 5001 --ip 0.0.0.0
```

- `--ip 0.0.0.0` makes it reachable from other machines on the network.
- Runs in the foreground; add `&` (or use `tmux`/`systemd`) to keep it running.

To stop a background instance:
```bash
pkill -f kali_server.py
```

## 4. Open the dashboard

From the Kali machine: **http://127.0.0.1:5001/**
From another machine on the LAN: **http://<kali-ip>:5001/**

## Persisting the database

Scan history is stored in SQLite (`DATABASE_PATH`, default `scan_history.db`, created
next to the app). Set an absolute path to keep it in a fixed location:

```bash
export DATABASE_PATH=/home/kali/scan_history.db
python3 src/backend/kali_server.py --port 5001 --ip 0.0.0.0
```

Scheduled scans and their run history live in the same database.

## Your own wordlists and hash files

Tools only read input files from `/usr/share` (Kali's wordlists) and `/data`. To use files
from another folder, e.g. hashes in your home directory, add it before starting the server:

```bash
export ALLOWED_FILE_DIRS=/home/kali/loot
```

In Docker, copy them into the volume instead (`docker cp hashes.txt pentagent:/data/`) and
use `/data/hashes.txt`.

`.txt`, `.lst`, `.dic`, `.dict`, `.list` and `.wordlist` files in these folders show up in the
dashboard's wordlist picker under "Benimkiler" the next time it is opened.

## Scheduled scans

Schedules run from a thread inside the server, so they only run while the server is up
(a systemd service, below, keeps it up). Their times are the server's local time: check it
with `timedatectl`, or set `TZ=Europe/Istanbul` (Docker: in `.env`). A schedule missed
while the server was off runs once when it comes back. `SCHEDULER_ENABLED=0` stops them
from running on their own.

## Run as a service (optional)

`/etc/systemd/system/pentagent.service`:
```ini
[Unit]
Description=Pentagent
After=network.target

[Service]
User=kali
WorkingDirectory=/home/kali/pentagent
ExecStart=/home/kali/pentagent/.venv/bin/python src/backend/kali_server.py --port 5001 --ip 0.0.0.0
Restart=on-failure

[Install]
WantedBy=multi-user.target
```
```bash
sudo systemctl enable --now pentagent
```

## Troubleshooting

```bash
# is it up?
curl http://localhost:5001/health

# which process holds the port?
sudo lsof -i :5001

# PDF export 503 -> reportlab missing
python3 -m pip install reportlab
```

## Security note

There is no authentication. Bind to `127.0.0.1` for local-only use, or restrict
network access with a firewall (e.g. a VirtualBox host-only network). CORS is off and
`/api/command` (any shell command) is disabled unless `KALI_ENABLE_COMMAND=1`.

Free-form parameters (`additional_args`) are quoted word by word, so they can't run shell
commands, and tool flags that run code or write files (e.g. `nmap -oN`, `sqlmap --eval`) are
refused. Tools only read input files from `/usr/share`, `/data` and `ALLOWED_FILE_DIRS`, so a
request can't make them print `/etc/shadow` or a key. Requests whose `Host` header is a domain name not in `ALLOWED_HOSTS` are refused
(IP addresses and `localhost` always work). With `--debug` on a non-loopback address the
interactive Werkzeug debugger stays off. Only scan systems you are authorized to test.

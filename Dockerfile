# Pentagent - all-in-one image
# Kali tools + the unified server (REST API, WebSocket, dashboard) on port 5001.
# mcp_server.py is included too, so an MCP client can start it with `docker exec -i`.
FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/opt/venv/bin:$PATH"

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        python3 python3-venv ca-certificates curl fonts-dejavu-core libcap2-bin tzdata \
        nmap gobuster dirb nikto sqlmap enum4linux wpscan hydra john wordlists \
        nuclei ffuf feroxbuster smbmap subfinder rustscan \
        seclists dnsmap \
    && if [ -f /usr/share/wordlists/rockyou.txt.gz ]; then \
        gunzip /usr/share/wordlists/rockyou.txt.gz; fi \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# Kali's usual wordlist paths (/usr/share/wordlists/...), which writeups and the
# dashboard use. The "wordlists" package links them only for packages that are
# already installed, so run its link step again now that everything is in.
# The dirbuster lists come from seclists (same files) instead of the dirbuster
# package, which would pull in a whole Java runtime.
RUN sh /var/lib/dpkg/info/wordlists.postinst configure \
    && mkdir -p /usr/share/wordlists/dirbuster \
    && for f in /usr/share/seclists/Discovery/Web-Content/DirBuster-2007_*.txt; do \
        ln -sf "$f" "/usr/share/wordlists/dirbuster/$(basename "$f" | sed 's/^DirBuster-2007_//')"; \
    done \
    && test -r /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt \
    && test -r /usr/share/wordlists/dnsmap.txt

# The server runs as this unprivileged user, not root. nmap gets only the
# raw-socket capability it needs for SYN / OS scans (NMAP_PRIVILEGED tells it
# to use it without being root).
# On Kali, /usr/bin/nmap is a shell wrapper and the real binary is
# /usr/lib/nmap/nmap, which the package gives net_raw + net_admin +
# net_bind_service. A binary whose file capabilities exceed the container's
# bounding set can't be executed at all ("Operation not permitted"), and the
# container only gets NET_RAW, so the capabilities are reduced to that one.
RUN useradd --create-home --shell /bin/bash pentagent \
    && NMAP_BIN=/usr/lib/nmap/nmap \
    && if [ ! -x "$NMAP_BIN" ]; then NMAP_BIN="$(readlink -f "$(command -v nmap)")"; fi \
    && { setcap -r /usr/bin/nmap 2>/dev/null || true; } \
    && setcap cap_net_raw+eip "$NMAP_BIN" \
    && getcap "$NMAP_BIN"
ENV NMAP_PRIVILEGED=1

# Nuclei templates baked into the image for that user (nuclei also fetches
# them on first run). Tolerant: a failed download (offline build) must not
# break the image.
RUN su pentagent -s /bin/sh -c "nuclei -update-templates -silent" || true

WORKDIR /app

# Install Python deps first so code changes don't re-run pip
COPY requirements.txt .
RUN python3 -m venv /opt/venv \
    && pip install --no-cache-dir -r requirements.txt

COPY src/ ./src/

# Scan history lives on a volume so it survives `docker compose down`
ENV API_IP=0.0.0.0 \
    API_PORT=5001 \
    DATABASE_PATH=/data/scan_history.db
RUN mkdir -p /data && chown pentagent:pentagent /data
VOLUME ["/data"]

# Fixes /data ownership as root, then runs CMD as "pentagent"
COPY scripts/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN sed -i 's/\r$//' /usr/local/bin/docker-entrypoint.sh \
    && chmod 755 /usr/local/bin/docker-entrypoint.sh
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]

EXPOSE 5001

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS http://127.0.0.1:5001/health > /dev/null || exit 1

CMD ["python3", "src/backend/kali_server.py"]

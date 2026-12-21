"""
API route tests through Flask's test client.

No Kali tool runs: the `fake_exec` fixture (conftest.py) stands in for the
process, so each tool endpoint still builds its real command, goes through
run_tool() / run_executor(), and is recorded in the SQLite history.
"""
import os
import shlex
import subprocess
import sys
import uuid

import pytest

from .test_findings import NMAP_OUTPUT


# --------------------------------------------------------------------------- basics
def test_dashboard_is_served(client):
    for path in ("/", "/dashboard"):
        r = client.get(path)
        assert r.status_code == 200
        assert "<html" in r.get_data(as_text=True).lower()


def test_socketio_client_is_vendored(client):
    r = client.get("/static/socket.io.min.js")
    assert r.status_code == 200
    r.close()


def test_health(client):
    data = client.get("/health").get_json()
    assert data["status"] == "healthy"
    assert data["available_tools_count"] == data["total_tools_count"] == 5
    assert data["command_endpoint_enabled"] is False


def test_command_endpoint_off_by_default(client):
    r = client.post("/api/command", json={"command": "id"})
    assert r.status_code == 403


# --------------------------------------------------------------------------- tool endpoints
@pytest.mark.parametrize("tool,body", [
    ("nmap", {}),
    ("nmap", {"target": ""}),
    ("gobuster", {}),
    ("nikto", {}),
    ("sqlmap", {}),
])
def test_tool_requires_target(client, fake_exec, tool, body):
    r = client.post(f"/api/tools/{tool}", json=body)
    assert r.status_code == 400
    assert fake_exec.commands == []


@pytest.mark.parametrize("target", ["10.0.0.5; rm -rf /", "$(id)", "a b", "x" * 300])
def test_nmap_rejects_bad_target(client, fake_exec, target):
    r = client.post("/api/tools/nmap", json={"target": target})
    assert r.status_code == 400
    assert fake_exec.commands == []


def test_bad_timeout_is_400(client, fake_exec):
    r = client.post("/api/tools/nmap", json={"target": "10.0.0.5", "timeout": "soon"})
    assert r.status_code == 400
    assert "timeout" in r.get_json()["error"]


def test_nmap_command_is_built_from_params(client, fake_exec):
    r = client.post("/api/tools/nmap", json={
        "target": "10.0.0.5", "scan_type": "-sV", "ports": "22,80",
        "additional_args": "-T4"})
    assert r.status_code == 200
    assert fake_exec.commands == ["nmap -sV -p 22,80 -T4 10.0.0.5"]


def test_url_with_ampersand_stays_one_argument(client, fake_exec):
    url = "http://10.0.0.5/item.php?id=1&cat=2"
    r = client.post("/api/tools/sqlmap", json={"url": url})
    assert r.status_code == 200
    assert url in shlex.split(fake_exec.commands[0])


def test_sync_scan_result(client, fake_exec):
    fake_exec.stdout = NMAP_OUTPUT
    data = client.post("/api/tools/nmap", json={"target": "10.0.0.5"}).get_json()
    assert data["success"] is True
    assert data["status"] == "completed"
    assert data["stdout"] == NMAP_OUTPUT
    assert data["history_id"]
    assert data["timeout"] > 0


# --------------------------------------------------------------------------- history + findings
@pytest.fixture()
def nmap_scan(client, fake_exec):
    """Run one fake nmap scan and return its history id."""
    fake_exec.stdout = NMAP_OUTPUT
    data = client.post("/api/tools/nmap", json={"target": "10.0.0.5"}).get_json()
    return data["history_id"]


def test_scan_is_in_history(client, nmap_scan):
    data = client.get("/api/history?tool=nmap&limit=500").get_json()
    assert data["success"] is True
    assert data["filtered_by_tool"] == "nmap"
    assert nmap_scan in [h["id"] for h in data["history"]]


def test_history_detail(client, nmap_scan):
    r = client.get(f"/api/history/detail/{nmap_scan}")
    assert r.status_code == 200
    cmd = r.get_json()["command"]
    assert cmd["target"] == "10.0.0.5"
    assert cmd["stdout"] == NMAP_OUTPUT


def test_history_detail_unknown_id(client):
    assert client.get(f"/api/history/detail/{uuid.uuid4()}").status_code == 404


def test_history_stats(client, nmap_scan):
    data = client.get("/api/history/stats").get_json()
    assert data["success"] is True


def test_findings_endpoint_parses_the_scan(client, nmap_scan):
    r = client.get(f"/api/history/{nmap_scan}/findings")
    assert r.status_code == 200
    data = r.get_json()
    assert data["tool"] == "nmap" and data["scan_id"] == nmap_scan
    assert {p["port"] for p in data["ports"]} == {"21", "22", "80", "3306"}
    assert data["summary"]["high"] >= 2


def test_findings_endpoint_unknown_id(client):
    assert client.get(f"/api/history/{uuid.uuid4()}/findings").status_code == 404


# --------------------------------------------------------------------------- async scans
def test_async_scan_and_polling(client, fake_exec):
    fake_exec.stdout = "line one\nline two\nline three\n"
    scan_id = str(uuid.uuid4())
    r = client.post("/api/tools/nmap", json={"target": "10.0.0.5", "async": True,
                                             "scan_id": scan_id})
    assert r.status_code == 202
    body = r.get_json()
    assert body["scan_id"] == scan_id
    assert body["status_url"] == f"/api/scans/{scan_id}"

    # The fake process finishes instantly; wait for the thread to record it.
    import time
    for _ in range(100):
        snap = client.get(f"/api/scans/{scan_id}").get_json()
        if snap["status"] == "completed":
            break
        time.sleep(0.02)
    assert snap["status"] == "completed"
    assert [line["line"] for line in snap["lines"]] == ["line one", "line two", "line three"]
    assert snap["history_id"]

    # Pull from an offset, like the dashboard does
    snap = client.get(f"/api/scans/{scan_id}?since=2").get_json()
    assert [line["line"] for line in snap["lines"]] == ["line three"]
    assert snap["next"] == 3


def test_unknown_scan_is_404(client):
    assert client.get(f"/api/scans/{uuid.uuid4()}").status_code == 404
    assert client.post(f"/api/scans/cancel/{uuid.uuid4()}").status_code == 404


def test_active_scans_list(client):
    data = client.get("/api/scans/active").get_json()
    assert data["success"] is True and isinstance(data["scans"], list)


# --------------------------------------------------------------------------- templates
def test_builtin_templates_are_seeded(client):
    data = client.get("/api/templates").get_json()
    builtin = [t for t in data["templates"] if t["builtin"]]
    assert len(builtin) == 8


def test_builtin_template_is_protected(client):
    tpl = next(t for t in client.get("/api/templates").get_json()["templates"] if t["builtin"])
    assert client.put(f"/api/templates/{tpl['id']}", json={"name": "x"}).status_code == 403
    assert client.delete(f"/api/templates/{tpl['id']}").status_code == 403


def test_template_crud(client):
    r = client.post("/api/templates", json={"name": "Hızlı tarama", "tool": "nmap",
                                            "params": "-F", "target": "10.0.0.5"})
    assert r.status_code == 201
    tpl = r.get_json()["template"]
    assert tpl["builtin"] is False and tpl["name"] == "Hızlı tarama"

    r = client.put(f"/api/templates/{tpl['id']}", json={"params": "-sV"})
    assert r.status_code == 200 and r.get_json()["template"]["params"] == "-sV"
    assert client.get(f"/api/templates/{tpl['id']}").get_json()["template"]["params"] == "-sV"

    assert client.delete(f"/api/templates/{tpl['id']}").status_code == 200
    assert client.get(f"/api/templates/{tpl['id']}").status_code == 404


@pytest.mark.parametrize("body", [{"tool": "nmap"}, {"name": "x", "tool": "rm"}, {}])
def test_template_validation(client, body):
    assert client.post("/api/templates", json=body).status_code == 400


# --------------------------------------------------------------------------- recon workflows
@pytest.mark.parametrize("body", [
    {},
    {"target": "10.0.0.0/24"},
    {"target": "http://10.0.0.5"},
    {"target": "10.0.0.5; id"},
])
def test_recon_rejects_bad_target(client, fake_exec, body):
    assert client.post("/api/workflows/recon", json=body).status_code == 400
    assert fake_exec.commands == []


def test_recon_rejects_bad_workflow_id(client, fake_exec):
    r = client.post("/api/workflows/recon", json={"target": "10.0.0.5",
                                                  "workflow_id": "not-a-uuid"})
    assert r.status_code == 400


def test_unknown_workflow(client):
    wid = str(uuid.uuid4())
    assert client.get(f"/api/workflows/{wid}").status_code == 404
    assert client.post(f"/api/workflows/{wid}/cancel").status_code == 404


def test_workflow_list(client):
    data = client.get("/api/workflows").get_json()
    assert data["success"] is True and isinstance(data["workflows"], list)


NMAP_WEB_OUT = """PORT     STATE SERVICE      VERSION
80/tcp   open  http         Apache httpd 2.4.41
445/tcp  open  microsoft-ds Samba smbd 4.6.2
8443/tcp open  ssl/http     nginx 1.18.0
"""


def _run_flow(server, monkeypatch, fake_exec, steps, stdout):
    """Run a recon workflow synchronously with every tool 'installed'."""
    monkeypatch.setattr(server.shutil, "which", lambda name: f"/usr/bin/{name}")
    fake_exec.stdout = stdout
    opts, err = server.recon.normalize_options({"target": "10.0.0.5", "steps": steps})
    assert err is None
    runner = server.ReconRunner(str(uuid.uuid4()), opts)
    server.active_workflows[runner.id] = runner   # run() removes it when done
    runner.run()
    return runner


def test_recon_runs_steps_in_user_order(server, client, fake_exec, monkeypatch):
    runner = _run_flow(server, monkeypatch, fake_exec,
                       ["enum4linux", {"tool": "nmap", "args": "-sV"}, "nikto", "wpscan"], NMAP_WEB_OUT)
    assert [c.split()[0] for c in fake_exec.commands] == \
        ["enum4linux", "nmap", "nikto", "nikto", "wpscan", "wpscan"]
    assert "nikto -h https://10.0.0.5:8443" in fake_exec.commands
    assert runner.status == "completed"
    wf = client.get(f"/api/workflows/{runner.id}").get_json()["workflow"]
    assert [s["tool"] for s in wf["options"]["steps"]] == ["enum4linux", "nmap", "nikto", "wpscan"]
    assert len(wf["steps"]) == 6 and wf["summary"]["web_targets"] == 2


def test_recon_web_step_without_nmap_uses_host(server, fake_exec, monkeypatch):
    _run_flow(server, monkeypatch, fake_exec, ["nikto"], "")
    assert fake_exec.commands == ["nikto -h http://10.0.0.5"]


def test_recon_web_step_skipped_when_nmap_finds_no_web(server, fake_exec, monkeypatch):
    runner = _run_flow(server, monkeypatch, fake_exec, ["nmap", "gobuster"], "")
    assert [c.split()[0] for c in fake_exec.commands] == ["nmap"]
    assert [s["status"] for s in runner.steps] == ["done", "skipped"]
    assert runner.status == "completed"


def test_recon_rejects_unknown_step(client, fake_exec):
    r = client.post("/api/workflows/recon", json={"target": "10.0.0.5", "steps": ["hydra"]})
    assert r.status_code == 400 and fake_exec.commands == []


def test_tools_available_lists_flow_tools(server, client, monkeypatch):
    monkeypatch.setattr(server, "get_all_tools_status", lambda force_refresh=False: {
        "nmap": {"available": True, "name": "Nmap", "description": "d", "category": "network"}})
    data = client.get("/api/tools/available").get_json()
    assert {"nmap", "gobuster", "nikto"} <= set(data["flow_tools"])
    assert data["flow_tools"]["gobuster"]["wordlist"] is True


def test_metasploit_removed(server, client):
    assert client.post("/api/tools/metasploit", json={"module": "x"}).status_code == 404
    assert "metasploit" not in server.KALI_TOOLS and "metasploit" not in server.VALID_TOOLS


# --------------------------------------------------------------------------- new tools
DNS_WL = "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt"


@pytest.mark.parametrize("tool, body, expected", [
    ("nuclei", {"url": "http://10.0.0.5/?a=1&b=2", "severity": "high,critical"},
     "nuclei -u 'http://10.0.0.5/?a=1&b=2' -jsonl -silent -nc -severity high,critical"),
    ("ffuf", {"url": "http://10.0.0.5/"},
     "ffuf -u http://10.0.0.5/FUZZ -w /usr/share/wordlists/dirb/common.txt -json -noninteractive"),
    ("ffuf", {"url": "http://10.0.0.5", "additional_args": "-H Host:FUZZ.site.thm"},
     "ffuf -u http://10.0.0.5 -w /usr/share/wordlists/dirb/common.txt -json -noninteractive -H Host:FUZZ.site.thm"),
    ("feroxbuster", {"url": "https://10.0.0.5", "wordlist": "/data/w.txt", "additional_args": "-d 2"},
     "feroxbuster -u https://10.0.0.5 -w /data/w.txt --no-state -q -k -d 2"),
    ("ffuf", {"url": "http://site.thm", "mode": "vhost"},
     f"ffuf -u http://site.thm -w {DNS_WL} -json -noninteractive -H 'Host: FUZZ.site.thm' -ac"),
    ("ffuf", {"url": "http://10.0.0.5", "mode": "vhost", "domain": "site.thm", "additional_args": "-fs 0"},
     f"ffuf -u http://10.0.0.5 -w {DNS_WL} -json -noninteractive -H 'Host: FUZZ.site.thm' -fs 0"),
    ("ffuf", {"url": "https://site.thm:8443/", "mode": "subdomain", "wordlist": "/data/w.txt"},
     "ffuf -u https://FUZZ.site.thm:8443/ -w /data/w.txt -json -noninteractive"),
    ("smbmap", {"target": "10.0.0.5", "username": "guest"}, "smbmap -H 10.0.0.5 -u guest"),
    ("subfinder", {"domain": "example.com"}, "subfinder -d example.com -silent"),
    ("rustscan", {"target": "10.0.0.5"}, "rustscan -a 10.0.0.5 -g --ulimit 5000"),
])
def test_new_tool_commands(client, fake_exec, tool, body, expected):
    r = client.post(f"/api/tools/{tool}", json=body)
    assert r.status_code == 200, r.get_json()
    assert fake_exec.commands == [expected]


@pytest.mark.parametrize("body", [{"url": "http://10.0.0.5", "mode": "vhost"},
                                  {"url": "http://10.0.0.5", "mode": "subdomain", "domain": "x.thm"},
                                  {"url": "http://site.thm", "mode": "dns"}])
def test_ffuf_mode_rejects(client, fake_exec, body):
    assert client.post("/api/tools/ffuf", json=body).status_code == 400
    assert fake_exec.commands == []


@pytest.mark.parametrize("tool", ["nuclei", "ffuf", "feroxbuster", "smbmap", "subfinder", "rustscan"])
def test_new_tools_require_target(client, fake_exec, tool):
    assert client.post(f"/api/tools/{tool}", json={}).status_code == 400
    assert fake_exec.commands == []


def test_recon_rustscan_ports_go_to_nmap(server, fake_exec, monkeypatch):
    runner = _run_flow(server, monkeypatch, fake_exec,
                       ["rustscan", "nmap", "ffuf", "subfinder"], "10.0.0.5 -> [22,80]\n")
    cmds = fake_exec.commands
    assert cmds[0] == "rustscan -a 10.0.0.5 -g --ulimit 5000"
    assert cmds[1] == "nmap -sV -T4 -Pn -p 22,80 10.0.0.5"
    # nmap's (fake) output has no ports, so the web steps follow nmap: none
    assert [s["tool"] + ":" + s["status"] for s in runner.steps][2:] == ["ffuf:skipped", "subfinder:skipped"]


def test_recon_rustscan_alone_feeds_web_steps(server, fake_exec, monkeypatch):
    _run_flow(server, monkeypatch, fake_exec, ["rustscan", "nuclei"], "10.0.0.5 -> [22,8080]\n")
    assert fake_exec.commands[1] == "nuclei -u http://10.0.0.5:8080 -jsonl -silent -nc"


# --------------------------------------------------------------------------- output buffer, history limit
def test_long_output_is_kept_complete_and_in_order(server):
    ex = server.CommandExecutor("x")
    ex.start_time = server.time.time()
    n = server.MAX_BUFFER_LINES + 1000
    for i in range(n):
        ex._handle_line("stdout", f"\x1b[2Kline {i}\n")
    ex._handle_line("stderr", "oops\n")
    # the live buffer is capped, the full output (history, findings) is not
    assert ex.stdout_data == "".join(f"line {i}\n" for i in range(n))
    assert ex.stderr_data == "oops\n"
    assert ex.line_count == n
    assert len(ex.lines) == server.MAX_BUFFER_LINES


def test_history_keeps_only_the_newest_scans(server, monkeypatch):
    h = server.command_history
    h.clear("smbmap")
    monkeypatch.setattr(h, "max_history", 3)
    ids = [h.add_command(f"smbmap -H 10.0.0.{i}", {"success": True}, tool_name="smbmap") for i in range(5)]
    assert {r["id"] for r in h.get_all(tool_name="smbmap")} == set(ids[2:])
    h.clear("smbmap")


@pytest.mark.parametrize("value, expected", [(None, 100), ("250", 250), ("0", 1)])
def test_max_history_env(server, tmp_path, value, expected):
    env = {k: v for k, v in os.environ.items() if k != "MAX_HISTORY"}
    env["DATABASE_PATH"] = str(tmp_path / "h.db")
    if value is not None:
        env["MAX_HISTORY"] = value
    code = "import kali_server as k; print('limit', k.command_history.max_history)"
    out = subprocess.run([sys.executable, "-c", code], cwd=os.path.dirname(server.__file__),
                         env=env, capture_output=True, text=True, timeout=60)
    assert f"limit {expected}" in out.stdout, out.stderr

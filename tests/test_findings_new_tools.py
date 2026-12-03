"""Parsers for nuclei, ffuf, feroxbuster, smbmap, subfinder and rustscan."""
import findings

NUCLEI_JSONL = "\n".join([
    "[INF] Current nuclei version: v3.3.0",
    '{"template-id":"apache-detect","info":{"name":"Apache Detection","severity":"info"},"type":"http","host":"http://10.0.0.5","matched-at":"http://10.0.0.5"}',
    '{"template-id":"CVE-2021-41773","info":{"name":"Apache 2.4.49 - Path Traversal","severity":"critical","classification":{"cve-id":["cve-2021-41773"]}},"matched-at":"http://10.0.0.5/cgi-bin/.%2e/etc/passwd"}',
    '{"template-id":"git-config","info":{"name":"Git Config Disclosure","severity":"medium"},"matched-at":"http://10.0.0.5/.git/config"}',
    '{"template-id":"git-config","info":{"name":"Git Config Disclosure","severity":"medium"},"matched-at":"http://10.0.0.5/.git/config"}',
])

NUCLEI_TEXT = """\
[apache-detect] [http] [info] http://10.0.0.5 [Apache/2.4.41]
[git-config] [http] [medium] http://10.0.0.5/.git/config
"""

FFUF_JSON = "\n".join([
    '{"input":{"FUZZ":"admin"},"position":1,"status":301,"length":0,"words":1,"lines":1,"url":"http://10.0.0.5/admin","redirectlocation":"/admin/"}',
    '{"input":{"FUZZ":"secret"},"status":403,"length":277,"url":"http://10.0.0.5/secret"}',
    'not json',
])
FFUF_TEXT = "admin                   [Status: 301, Size: 0, Words: 1, Lines: 1, Duration: 5ms]\n"

FEROX = """\
 ___  ___  __   __     __      __         __   ___
by Ben "epi" Risher                    ver: 2.10.0
200      GET       48l      132w     1532c http://10.0.0.5/index.html
301      GET        9l       28w      312c http://10.0.0.5/uploads => http://10.0.0.5/uploads/
403      GET        9l       28w      277c http://10.0.0.5/server-status
200      GET       48l      132w     1532c http://10.0.0.5/index.html
"""

SMBMAP = """\
[+] IP: 10.0.0.5:445	Name: 10.0.0.5                	Status: Guest session
        Disk                                                  	Permissions	Comment
	----                                                  	-----------	-------
	print$                                            	READ ONLY	Printer Drivers
	tmp                                               	READ, WRITE	oh noes!
	opt                                               	NO ACCESS
	IPC$                                              	NO ACCESS	IPC Service (Samba 4.3.11)
	backups                                           	READ ONLY	
"""

SUBFINDER = """\
www.example.com
dev.example.com
not a host
www.example.com
"""

RUSTSCAN_G = "10.0.0.5 -> [22,80,445,3306]\n"
RUSTSCAN_PLAIN = "Open 10.0.0.5:22\nOpen 10.0.0.5:8080\n"


def sev(res):
    return [f["severity"] for f in res["findings"]]


def test_nuclei_jsonl():
    res = findings.parse_findings("nuclei", "", NUCLEI_JSONL)
    assert res["summary"]["total"] == 3            # duplicate record dropped
    crit = res["findings"][1]
    assert crit["severity"] == "high" and crit["title"].startswith("KRİTİK")
    assert "cve-2021-41773" in crit["detail"]
    assert sev(res).count("medium") == 1


def test_nuclei_text_fallback():
    res = findings.parse_findings("nuclei", "", NUCLEI_TEXT)
    assert sev(res) == ["info", "medium"]


def test_ffuf_json_and_text():
    res = findings.parse_findings("ffuf", "", FFUF_JSON)
    assert [f["title"] for f in res["findings"]] == ["http://10.0.0.5/admin  →  HTTP 301",
                                                     "http://10.0.0.5/secret  →  HTTP 403"]
    assert sev(res) == ["medium", "low"] and "FUZZ=admin" in res["findings"][0]["detail"]
    assert findings.parse_findings("ffuf", "", FFUF_TEXT)["summary"]["total"] == 1


def test_feroxbuster():
    res = findings.parse_findings("feroxbuster", "", FEROX)
    assert res["summary"]["total"] == 3
    assert "→ http://10.0.0.5/uploads/" in res["findings"][1]["detail"]
    assert sev(res) == ["medium", "medium", "low"]


def test_smbmap():
    res = findings.parse_findings("smbmap", "", SMBMAP)
    titles = {f["title"]: f["severity"] for f in res["findings"]}
    assert titles["Yazılabilir paylaşım: tmp"] == "high"
    assert titles["Okunabilir paylaşım: backups"] == "medium"
    assert titles["Okunabilir yönetim paylaşımı: print$"] == "low"
    assert titles["SMB oturumu: Guest session"] == "medium"
    assert not any("opt" in t or "IPC$" in t for t in titles)


def test_subfinder():
    res = findings.parse_findings("subfinder", "", SUBFINDER)
    assert [f["title"] for f in res["findings"]] == ["Alt alan adı: www.example.com", "Alt alan adı: dev.example.com"]
    assert sev(res) == ["info", "low"]


def test_rustscan():
    res = findings.parse_findings("rustscan", "", RUSTSCAN_G)
    assert [p["port"] for p in res["ports"]] == ["22", "80", "445", "3306"]
    assert res["summary"]["open_ports"] == 4
    assert {p["port"]: p["service"] for p in res["ports"]}["3306"] == "mysql"
    assert "high" in sev(res)
    plain = findings.parse_findings("rustscan", "", RUSTSCAN_PLAIN)
    assert [p["port"] for p in plain["ports"]] == ["22", "8080"]


def test_ffuf_vhost_titles_name_the_vhost():
    out = '{"input":{"FUZZ":"dev"},"status":200,"length":1234,"url":"http://10.0.0.5/","host":"dev.site.thm"}'
    cmd = "ffuf -u http://10.0.0.5 -w /w.txt -json -noninteractive -H 'Host: FUZZ.site.thm' -ac"
    res = findings.parse_findings("ffuf", cmd, out)
    assert res["findings"][0]["title"] == "Vhost: dev.site.thm  →  HTTP 200"


def test_subfinder_ip_output():
    res = findings.parse_findings("subfinder", "", "admin.example.com,10.0.0.7\nwww.example.com,10.0.0.8\n")
    assert [f["title"] for f in res["findings"]] == ["Alt alan adı: admin.example.com", "Alt alan adı: www.example.com"]
    assert res["findings"][0]["detail"].startswith("10.0.0.7") and sev(res) == ["low", "info"]

"""
Wordlist catalog (wordlists.py) and /api/wordlists: finding lists, sorting them
by kind, counting lines, and not revealing files outside the allowed folders.
"""
import os

import pytest

wordlists = pytest.importorskip("wordlists")


def _write(path, text="a\nb\n"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode())
    return str(path).replace("\\", "/")


@pytest.fixture()
def disk(tmp_path):
    """A small copy of the Kali layout plus a user folder."""
    sec, wl, own = tmp_path / "seclists", tmp_path / "wordlists", tmp_path / "data"
    files = {
        "common": _write(wl / "dirb" / "common.txt", "admin\nlogin\nindex"),
        "rockyou": _write(wl / "rockyou.txt", "123456\n" * 5),
        "raft": _write(sec / "Discovery" / "Web-Content" / "raft-medium-words.txt"),
        "dns": _write(sec / "Discovery" / "DNS" / "top5000.txt"),
        "users": _write(sec / "Usernames" / "names.txt"),
        "fuzz": _write(sec / "Fuzzing" / "1password.txt"),
        "mine": _write(own / "lists" / "mine.txt", "x\n"),
    }
    for skipped in ("README.txt", "notes.md", "list.txt.gz", ".hidden.txt"):
        _write(sec / skipped)
    _write(own / "scan_history.db")
    favorites = {"web": [(files["common"], "dirb/common"), (str(wl / "missing.txt"), "missing")]}
    return {"files": files, "favorites": favorites, "system": [str(sec), str(wl)], "own": [str(own)], "root": tmp_path}


def _catalog(monkeypatch, disk, allowed=lambda p: True):
    real_scan = wordlists.scan
    monkeypatch.setattr(wordlists, "scan", lambda s, o, a: real_scan(s, o, a, disk["favorites"]))
    return wordlists.Catalog(disk["system"], disk["own"], allowed)


def _kinds(items):
    return {w["path"].rsplit("/", 1)[1]: w["kind"] for w in items}


def test_scan_finds_and_sorts_lists(disk):
    items = wordlists.scan(disk["system"], disk["own"], lambda p: True, disk["favorites"])
    assert _kinds(items) == {"common.txt": "web", "rockyou.txt": "pass", "raft-medium-words.txt": "web",
                             "top5000.txt": "dns", "names.txt": "user", "1password.txt": "other",
                             "mine.txt": "own"}
    assert items[0]["favorite"] and items[0]["label"] == "dirb/common"   # popular first
    assert items[1]["own"]                                                # then the user's own
    assert not any("missing" in w["path"] for w in items)


def test_scan_missing_folders():
    assert wordlists.scan(["/no/such/dir"], ["/nor/this"], lambda p: True) == [] or os.path.isdir("/usr/share/seclists")


@pytest.mark.parametrize("path, kind", [
    ("/usr/share/wordlists/dirbuster/directory-list-2.3-big.txt", "web"),
    ("/usr/share/wordlists/dnsmap.txt", "dns"),
    ("/usr/share/wordlists/john.lst", "pass"),
    ("/usr/share/seclists/Passwords/days.txt", "pass"),
    ("/usr/share/seclists/Fuzzing/User-Agents/software-name/1password.txt", "other"),
])
def test_classify(path, kind):
    assert wordlists.classify(path) == kind


@pytest.mark.parametrize("data, lines", [(b"", 0), (b"a", 1), (b"a\n", 1), (b"a\nb", 2), (b"\n\n", 2)])
def test_count_lines(tmp_path, data, lines):
    f = tmp_path / "l.txt"
    f.write_bytes(data)
    assert wordlists.count_lines(str(f)) == lines


def test_links(tmp_path):
    """One entry per file, links out of the allowed folders skipped, no endless loop."""
    real = _write(tmp_path / "sec" / "Discovery" / "Web-Content" / "DirBuster-long-name.txt")
    _write(tmp_path / "secret" / "shadow.txt")
    wl = tmp_path / "wl"
    wl.mkdir()
    try:
        os.symlink(real, wl / "short.txt")
        os.symlink(tmp_path / "secret", wl / "out", target_is_directory=True)
        os.symlink(wl, wl / "loop", target_is_directory=True)
    except OSError:
        pytest.skip("no permission to create symlinks here")
    allowed = lambda p: "secret" not in os.path.realpath(p)
    items = wordlists.scan([str(tmp_path / "sec"), str(wl)], [], allowed, {})
    assert [w["path"].rsplit("/", 1)[1] for w in items] == ["short.txt"]


def test_search_and_line_counts(monkeypatch, disk):
    c = _catalog(monkeypatch, disk)
    r = c.search(query="medium raft", wait=5)
    assert [w["lines"] for w in r["wordlists"]] == [2] and r["counting"] is False
    r = c.search(kind="web", limit=1, wait=5)
    assert (r["total"], r["returned"]) == (2, 1)
    assert r["wordlists"][0]["lines"] == 3 and r["counts"]["pass"] == 1
    assert [w["label"] for w in c.search(favorites=True)["wordlists"]] == ["dirb/common"]


def test_line_count_follows_the_file(monkeypatch, disk):
    c = _catalog(monkeypatch, disk)
    path = disk["files"]["mine"]
    assert c.check(path, wait=5)["lines"] == 1
    with open(path, "a") as f:
        f.write("y\nz\n")
    assert c.check(path, wait=5)["lines"] == 3


def test_new_file_appears_after_refresh(monkeypatch, disk):
    c = _catalog(monkeypatch, disk)
    assert c.search(kind="own")["total"] == 1
    _write(disk["root"] / "data" / "new.txt")
    assert c.search(kind="own")["total"] == 1
    assert c.search(kind="own", refresh=True)["total"] == 2


# ---- API
def test_api_list(client, server, monkeypatch, disk):
    monkeypatch.setattr(server, "wordlist_catalog", _catalog(monkeypatch, disk))
    d = client.get("/api/wordlists?kind=web&wait=5").get_json()
    assert d["success"] and d["total"] == 2 and d["wordlists"][0]["path"] == disk["files"]["common"]
    assert client.get("/api/wordlists?kind=nope").status_code == 400


def test_api_check_does_not_reveal_files_outside(client, server, monkeypatch, disk):
    root = disk["root"].as_posix()
    c = _catalog(monkeypatch, disk, allowed=lambda p: p.startswith(f"{root}/data"))
    monkeypatch.setattr(server, "wordlist_catalog", c)
    ok = client.get("/api/wordlists/check", query_string={"path": disk["files"]["mine"], "wait": 5}).get_json()
    assert ok["allowed"] and ok["exists"] and ok["lines"] == 1
    gone = client.get("/api/wordlists/check", query_string={"path": f"{root}/data/nope.txt"}).get_json()
    assert gone["allowed"] and not gone["exists"]
    # an existing and a missing file outside look the same
    for path in (disk["files"]["rockyou"], f"{root}/wordlists/nope.txt"):
        d = client.get("/api/wordlists/check", query_string={"path": path}).get_json()
        assert (d["allowed"], d["exists"]) == (False, False) and "size" not in d
    assert client.get("/api/wordlists/check").status_code == 400


def test_server_catalog_uses_the_path_check(server):
    assert server.wordlist_catalog.allowed is server.path_allowed
    assert "/data" in server.wordlist_catalog.own_dirs
    assert server.wordlist_catalog.check("/etc/passwd") == {"allowed": False, "exists": False}

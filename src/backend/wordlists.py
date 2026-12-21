"""
Which wordlists are on this machine: finds them, sorts them by kind (web paths,
DNS names, passwords, user names) and counts their lines. Used by
GET /api/wordlists, so the dashboard's picker and AI agents choose from files
that exist instead of guessing paths.

No Flask or DB here. The folders and the "may this path be read" check are
passed in by kali_server.py.
"""
import os
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

# seclists comes first: Kali also links it as /usr/share/wordlists/seclists and
# a folder is only walked once, so its lists keep their usual path.
SYSTEM_DIRS = ("/usr/share/seclists", "/usr/share/wordlists")

KINDS = ("web", "dns", "pass", "user", "other", "own")

# Popular lists, shown first (and as suggestion chips in the dashboard)
FAVORITES: Dict[str, List[Tuple[str, str]]] = {
    "web": [("/usr/share/wordlists/dirb/common.txt", "dirb/common"),
            ("/usr/share/wordlists/dirb/big.txt", "dirb/big"),
            ("/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt", "dirbuster medium"),
            ("/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt", "raft-medium-dirs"),
            ("/usr/share/seclists/Discovery/Web-Content/common.txt", "seclists common")],
    "dns": [("/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt", "top1m-5000"),
            ("/usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt", "top1m-20000"),
            ("/usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt", "top1m-110000"),
            ("/usr/share/seclists/Discovery/DNS/bitquark-subdomains-top100000.txt", "bitquark-100k"),
            ("/usr/share/wordlists/dnsmap.txt", "dnsmap")],
    "pass": [("/usr/share/wordlists/rockyou.txt", "rockyou"),
             ("/usr/share/seclists/Passwords/Common-Credentials/500-worst-passwords.txt", "500-worst"),
             ("/usr/share/john/password.lst", "john password.lst"),
             ("/usr/share/seclists/Passwords/Common-Credentials/10k-most-common.txt", "10k-most-common"),
             ("/usr/share/seclists/Passwords/Leaked-Databases/rockyou-75.txt", "rockyou-75")],
    "user": [("/usr/share/seclists/Usernames/top-usernames-shortlist.txt", "top-usernames"),
             ("/usr/share/seclists/Usernames/xato-net-10-million-usernames.txt", "xato usernames")],
}

_EXTENSIONS = {".txt", ".lst", ".dic", ".dict", ".list", ".wordlist"}
_NOT_WORDLISTS = {"readme.txt", "license.txt", "changelog.txt"}
MAX_FILES = 20000           # stop looking after this many lists
MAX_OWN_DEPTH = 4           # folder levels below an ALLOWED_FILE_DIRS folder
MAX_COUNT_BYTES = 1 << 30   # don't count the lines of anything larger
CACHE_SECONDS = 60


def _posix(path: str) -> str:
    return path.replace("\\", "/")


def classify(path: str) -> str:
    """Kind of a system list, from its folder and file name."""
    p = path.lower()
    folder, name = os.path.split(p)
    folder += "/"
    if "/discovery/dns/" in folder or "/amass/" in folder:
        return "dns"
    if any(d in folder for d in ("/discovery/web-content/", "/dirb/", "/dirbuster/", "/wfuzz/")):
        return "web"
    if "/usernames/" in folder:
        return "user"
    if "/passwords/" in folder:
        return "pass"
    if "/seclists/" not in folder:      # loose files in /usr/share/wordlists
        if "dnsmap" in name or "subdomain" in name:
            return "dns"
        if "password" in name or name in ("rockyou.txt", "john.lst", "nmap.lst", "fasttrack.txt"):
            return "pass"
    return "other"


def count_lines(path: str) -> int:
    """Lines in a file (a last line without a newline counts too)."""
    lines, last = 0, b"\n"
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            lines += chunk.count(b"\n")
            last = chunk[-1:]
    return lines + (last != b"\n")


def _walk(root: str, max_depth: Optional[int], allowed: Callable[[str], bool], seen_dirs: set):
    """Yield (path, real path, size) of the list files under root. Links are
    followed only to places that may be read, and each folder is walked once."""
    stack = [(root, 0)]
    while stack:
        folder, depth = stack.pop()
        real = os.path.realpath(folder)
        if real in seen_dirs:
            continue
        seen_dirs.add(real)
        try:
            entries = sorted(os.scandir(folder), key=lambda e: e.name)
        except OSError:
            continue        # missing or not readable
        for e in entries:
            try:
                if e.name.startswith("."):
                    continue
                path = _posix(e.path)
                if e.is_symlink() and not allowed(path):
                    continue
                if e.is_dir():
                    if max_depth is None or depth < max_depth:
                        stack.append((path, depth + 1))
                elif (e.is_file() and os.path.splitext(e.name)[1].lower() in _EXTENSIONS
                      and e.name.lower() not in _NOT_WORDLISTS):
                    real_file = os.path.realpath(path) if e.is_symlink() else os.path.join(real, e.name)
                    yield path, real_file, e.stat().st_size
            except OSError:
                continue    # e.g. a dangling link


def scan(system_dirs: Iterable[str], own_dirs: Iterable[str], allowed: Callable[[str], bool],
         favorites: Dict[str, List[Tuple[str, str]]] = FAVORITES) -> List[Dict[str, Any]]:
    """Every list on the machine, favorites first. A file reachable under
    several names appears once, under its favorite or its shortest name."""
    found: Dict[str, Dict[str, Any]] = {}
    seen_dirs: set = set()
    for own, roots in ((False, system_dirs), (True, own_dirs)):
        for root in roots:
            for path, real, size in _walk(root, MAX_OWN_DEPTH if own else None, allowed, seen_dirs):
                old = found.get(real)
                if old is None:
                    if len(found) >= MAX_FILES:
                        break
                    found[real] = {"path": path, "kind": "own" if own else classify(path),
                                   "size": size, "favorite": False, "own": own, "label": ""}
                elif len(path) < len(old["path"]) and not own:
                    old.update(path=path, kind=classify(path))
    top = []
    for kind, items in favorites.items():
        for path, label in items:
            if not os.path.isfile(path) or not allowed(path):
                continue
            entry = found.pop(os.path.realpath(path), None) or {"size": os.path.getsize(path), "own": False}
            top.append({**entry, "path": path, "kind": kind, "favorite": True, "label": label})
    return top + sorted(found.values(), key=lambda w: (not w["own"], w["path"].lower()))


class Catalog:
    """The lists of this machine, cached, with line counts filled in on demand.

    All of seclists is about 2 GB, so only the lists that are shown get counted,
    by one background thread."""

    def __init__(self, system_dirs: Iterable[str], own_dirs: Iterable[str], allowed: Callable[[str], bool]):
        self.system_dirs, self.own_dirs, self.allowed = tuple(system_dirs), tuple(own_dirs), allowed
        self._lock = threading.Lock()
        self._items: List[Dict[str, Any]] = []
        self._loaded_at: Optional[float] = None
        self._lines: Dict[str, Tuple[Tuple[int, int], Optional[int]]] = {}  # path -> ((size, mtime), lines)
        self._wanted: List[str] = []
        self._worker: Optional[threading.Thread] = None

    def items(self, refresh: bool = False) -> List[Dict[str, Any]]:
        with self._lock:
            if refresh or self._loaded_at is None or time.monotonic() - self._loaded_at > CACHE_SECONDS:
                self._items = scan(self.system_dirs, self.own_dirs, self.allowed)
                self._loaded_at = time.monotonic()
            return self._items

    # ---- line counts ------------------------------------------------------
    @staticmethod
    def _stamp(path: str) -> Tuple[int, int]:
        st = os.stat(path)
        return st.st_size, st.st_mtime_ns

    def _known(self, path: str) -> Tuple[bool, Optional[int]]:
        """(counted?, lines). lines is None for a file that is too large or unreadable."""
        try:
            hit = self._lines.get(path)
            return (True, hit[1]) if hit and hit[0] == self._stamp(path) else (False, None)
        except OSError:
            return True, None

    def _count(self, path: str):
        try:
            stamp = self._stamp(path)
        except OSError:
            return
        try:
            lines = count_lines(path) if stamp[0] <= MAX_COUNT_BYTES else None
        except OSError:
            lines = None
        self._lines[path] = (stamp, lines)

    def _work(self):
        while True:
            with self._lock:
                if not self._wanted:
                    self._worker = None
                    return
                path = self._wanted.pop(0)
            if not self._known(path)[0]:
                self._count(path)

    def lines(self, paths: List[str], wait: float = 0.0) -> Dict[str, Tuple[bool, Optional[int]]]:
        """Line counts of `paths`; waits up to `wait` seconds for missing ones."""
        missing = [p for p in paths if not self._known(p)[0]]
        if missing:
            with self._lock:
                # the lists asked for last are the ones on screen: count them first
                self._wanted = missing + [p for p in self._wanted if p not in set(missing)]
                if self._worker is None:
                    self._worker = threading.Thread(target=self._work, name="wordlist-lines", daemon=True)
                    self._worker.start()
            deadline = time.monotonic() + wait
            while time.monotonic() < deadline and not all(self._known(p)[0] for p in missing):
                time.sleep(0.02)
        return {p: self._known(p) for p in paths}

    # ---- queries ----------------------------------------------------------
    def search(self, kind: str = "", query: str = "", favorites: bool = False, limit: int = 100,
               wait: float = 0.0, refresh: bool = False) -> Dict[str, Any]:
        """Lists whose path contains every word of `query`. `counts` has the
        number of matches per kind."""
        words = query.lower().split()
        hits = [w for w in self.items(refresh)
                if (not favorites or w["favorite"])
                and all(q in f"{w['path']} {w['label']}".lower() for q in words)]
        counts = {k: sum(1 for w in hits if w["kind"] == k) for k in KINDS}
        if kind:
            hits = [w for w in hits if w["kind"] == kind]
        page = hits[:limit]
        lines = self.lines([w["path"] for w in page], wait)
        return {
            "total": len(hits), "returned": len(page), "counts": counts,
            "counting": any(not done for done, _ in lines.values()),
            "wordlists": [{**w, "lines": lines[w["path"]][1]} for w in page],
        }

    def check(self, path: str, wait: float = 0.0) -> Dict[str, Any]:
        """One path as typed by the user: may it be read, does it exist, how long is it."""
        if not self.allowed(path):
            return {"allowed": False, "exists": False}
        if not os.path.isfile(path):
            return {"allowed": True, "exists": False}
        done, n = self.lines([path], wait)[path]
        return {"allowed": True, "exists": True, "size": os.path.getsize(path), "lines": n, "counting": not done}

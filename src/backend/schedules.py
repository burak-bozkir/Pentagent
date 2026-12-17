"""
Scheduled scans: when a schedule runs next, and what changed between runs.

A schedule repeats one scan request: a single tool (the body of
POST /api/tools/<tool>) or a recon flow (the body of POST /api/workflows/recon).
kali_server.py stores schedules, runs the due ones from a background thread and
calls the functions here. Nothing in this module touches the database or runs
a tool, so it is easy to test.

Times are naive local server time (set TZ in Docker to change it).
"""
import re
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

MIN_INTERVAL_MINUTES = 10          # a scan every few seconds would only flood the box
MAX_INTERVAL_MINUTES = 30 * 24 * 60
MAX_RUNS_KEPT = 50                 # run records kept per schedule (oldest dropped)
SCHEDULE_KINDS = ("tool", "recon")
SPEC_TYPES = ("once", "interval", "daily", "weekly")
MAX_ONCE_DAYS = 365                # how far ahead a one-time scan may be set
_TIME_RE = re.compile(r'^([01]?\d|2[0-3]):([0-5]\d)$')


# ---------------------------------------------------------------------------
# When to run
# ---------------------------------------------------------------------------

def _parse_at(value: Any) -> Optional[datetime]:
    """ISO date-time -> naive local server time. A value with a UTC offset
    (e.g. from a browser in another zone) is converted; one without is local."""
    try:
        dt = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.astimezone().replace(tzinfo=None) if dt.tzinfo else dt


def normalize_spec(raw: Any, now: Optional[datetime] = None) -> Tuple[Dict[str, Any], Optional[str]]:
    """Validate a schedule spec. Returns (spec, error).

    {"type": "once", "at": "2026-12-14T18:30"}        # or {"type": "once", "in_minutes": 180}
    {"type": "interval", "minutes": 360}
    {"type": "daily", "time": "03:00"}
    {"type": "weekly", "day": 0, "time": "03:00"}     # day: 0 = Monday ... 6 = Sunday
    """
    if not isinstance(raw, dict):
        return {}, "'schedule' must be an object such as {\"type\": \"daily\", \"time\": \"03:00\"}"
    kind = str(raw.get("type") or "").strip().lower()
    if kind not in SPEC_TYPES:
        return {}, f"schedule.type must be one of: {', '.join(SPEC_TYPES)}"
    if kind == "once":
        now = now or datetime.now()
        if raw.get("in_minutes") not in (None, ""):
            try:
                minutes = int(raw.get("in_minutes"))
            except (TypeError, ValueError):
                return {}, "schedule.in_minutes must be a number"
            if minutes < 1:
                return {}, "schedule.in_minutes must be at least 1"
            at = now + timedelta(minutes=minutes)
        else:
            at = _parse_at(raw.get("at"))
            if at is None:
                return {}, "schedule.at must be a date and time such as 2026-12-14T18:30 (or give in_minutes)"
        at = at.replace(second=0, microsecond=0)
        if at <= now.replace(second=0, microsecond=0):
            return {}, "schedule.at must be in the future"
        if at > now + timedelta(days=MAX_ONCE_DAYS):
            return {}, f"schedule.at must be within {MAX_ONCE_DAYS} days"
        return {"type": "once", "at": at.isoformat(timespec="minutes")}, None
    if kind == "interval":
        try:
            minutes = int(raw.get("minutes"))
        except (TypeError, ValueError):
            return {}, "schedule.minutes must be a number"
        if not MIN_INTERVAL_MINUTES <= minutes <= MAX_INTERVAL_MINUTES:
            return {}, (f"schedule.minutes must be between {MIN_INTERVAL_MINUTES} "
                        f"and {MAX_INTERVAL_MINUTES}")
        return {"type": "interval", "minutes": minutes}, None
    m = _TIME_RE.match(str(raw.get("time") or "").strip())
    if not m:
        return {}, "schedule.time must be HH:MM (24 h), e.g. 03:00"
    spec = {"type": kind, "time": f"{int(m.group(1)):02d}:{m.group(2)}"}
    if kind == "weekly":
        try:
            day = int(raw.get("day"))
        except (TypeError, ValueError):
            return {}, "schedule.day must be 0 (Monday) to 6 (Sunday)"
        if not 0 <= day <= 6:
            return {}, "schedule.day must be 0 (Monday) to 6 (Sunday)"
        spec["day"] = day
    return spec, None


def next_run(spec: Dict[str, Any], after: datetime) -> Optional[datetime]:
    """First run time strictly after `after`. None = no more runs (a one-time
    scan whose time has passed)."""
    if spec["type"] == "once":
        at = datetime.fromisoformat(spec["at"])
        return at if at > after else None
    if spec["type"] == "interval":
        return after + timedelta(minutes=spec["minutes"])
    hour, minute = (int(x) for x in spec["time"].split(":"))
    candidate = after.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if spec["type"] == "daily":
        return candidate if candidate > after else candidate + timedelta(days=1)
    candidate += timedelta(days=(spec["day"] - after.weekday()) % 7)
    return candidate if candidate > after else candidate + timedelta(days=7)


# ---------------------------------------------------------------------------
# What changed
# ---------------------------------------------------------------------------
# A snapshot keeps only what is compared between runs:
#   {"ports": {"22/tcp": "ssh OpenSSH 8.2"}, "findings": {key: {...}}}

# Count summaries change whenever the port list does; the port diff covers that
_IGNORED_TITLES = re.compile(r'^\d+ (açık port bulundu|veritabanı listelendi)$')
_SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def _port_label(p: Dict[str, Any]) -> str:
    return " ".join(x for x in (p.get("service") or "", p.get("version") or "") if x).strip()


def _finding_key(tool: str, f: Dict[str, Any]) -> str:
    title = re.sub(r'\s+', ' ', str(f.get("title") or "")).strip().lower()
    return f"{tool}|{title}"


def _add_findings(snap: Dict[str, Any], tool: str, findings: List[Dict[str, Any]]):
    for f in findings or []:
        title = str(f.get("title") or "").strip()
        if not title or _IGNORED_TITLES.match(title):
            continue
        snap["findings"].setdefault(_finding_key(tool, f), {
            "tool": tool, "title": title, "severity": f.get("severity") or "info",
            "source": f.get("source") or ""})


def _add_ports(snap: Dict[str, Any], ports: List[Dict[str, Any]]):
    for p in ports or []:
        if p.get("port"):
            snap["ports"][f"{p['port']}/{p.get('proto') or 'tcp'}"] = _port_label(p)


def snapshot_from_findings(tool: str, parsed: Dict[str, Any]) -> Dict[str, Any]:
    """Snapshot of one tool scan (findings.parse_findings output)."""
    snap = {"ports": {}, "findings": {}}
    _add_ports(snap, (parsed or {}).get("ports"))
    _add_findings(snap, tool, (parsed or {}).get("findings"))
    return snap


def snapshot_from_workflow(wf: Dict[str, Any]) -> Dict[str, Any]:
    """Snapshot of a finished recon workflow (ReconWorkflow.to_dict(include_findings=True))."""
    snap = {"ports": {}, "findings": {}}
    for st in wf.get("steps") or []:
        if st.get("status") != "done":
            continue
        if st.get("tool") in ("nmap", "rustscan"):
            _add_ports(snap, st.get("ports"))
        _add_findings(snap, st.get("tool") or "", [{**f, "source": st.get("target")}
                                                   for f in st.get("findings") or []])
    return snap


def _sorted_findings(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(items, key=lambda f: (_SEV_ORDER.get(f.get("severity"), 9), f.get("title", "")))


def diff(previous: Optional[Dict[str, Any]], current: Dict[str, Any]) -> Dict[str, Any]:
    """What changed from `previous` to `current`. No previous run = baseline."""
    cur_ports, cur_f = current.get("ports", {}), current.get("findings", {})
    if previous is None:
        return {"baseline": True, "new_ports": [], "closed_ports": [], "changed_ports": [],
                "new_findings": [], "resolved_findings": [],
                "counts": {"ports": len(cur_ports), "findings": len(cur_f),
                           "new_ports": 0, "closed_ports": 0, "changed_ports": 0,
                           "new_findings": 0, "new_high": 0, "resolved_findings": 0}}
    prev_ports, prev_f = previous.get("ports", {}), previous.get("findings", {})
    new_ports = [{"port": k, "service": cur_ports[k]} for k in sorted(cur_ports) if k not in prev_ports]
    closed_ports = [{"port": k, "service": prev_ports[k]} for k in sorted(prev_ports) if k not in cur_ports]
    changed_ports = [{"port": k, "before": prev_ports[k], "after": cur_ports[k]}
                     for k in sorted(cur_ports) if k in prev_ports and cur_ports[k] != prev_ports[k]]
    new_findings = _sorted_findings([v for k, v in cur_f.items() if k not in prev_f])
    resolved = _sorted_findings([v for k, v in prev_f.items() if k not in cur_f])
    return {
        "baseline": False, "new_ports": new_ports, "closed_ports": closed_ports,
        "changed_ports": changed_ports, "new_findings": new_findings, "resolved_findings": resolved,
        "counts": {"ports": len(cur_ports), "findings": len(cur_f),
                   "new_ports": len(new_ports), "closed_ports": len(closed_ports),
                   "changed_ports": len(changed_ports), "new_findings": len(new_findings),
                   "new_high": sum(1 for f in new_findings if f.get("severity") == "high"),
                   "resolved_findings": len(resolved)},
    }


def has_changes(d: Dict[str, Any]) -> bool:
    c = d.get("counts", {})
    return not d.get("baseline") and any(c.get(k) for k in (
        "new_ports", "closed_ports", "changed_ports", "new_findings", "resolved_findings"))

"""
Safe handling of free-form tool flags ("additional_args", nmap "scan_type").

Tools run with shell=True, so a flag string typed by the user must never reach
the shell as-is: "; id", "&& id" or "$(id)" would run as commands. split_args()
breaks the string into words the way a shell would (quotes group words) and
quote_args() turns each word into one literal argument with shlex.quote. Flags
such as "-T4 -Pn" or "--level=3" come back unchanged; shell syntax becomes
plain text that the tool sees as an (invalid) argument.

Quoting closes the shell, but some tools can still run code or write files
through their own flags (sqlmap --eval, nmap --script=/path/x.nse, nmap -oN
~/.bashrc, ffuf -input-cmd ...). check_flags() rejects those per tool.

Flags that read a file (gobuster -w, nmap -iL, hydra -P, sqlmap -r ...) are
allowed, but file_values() lists their paths so the server can check them
against its allowed folders: nmap -iL /etc/shadow would print the file's lines
as "failed to resolve" errors.
"""
import re
import shlex
from typing import Dict, List, Optional, Tuple

MAX_ARGS_LENGTH = 1000

# Per tool:
#   block:      flags rejected whatever their value (code execution, file
#               writes, config files that can set the former)
#   block_path: flags rejected when their value is a local path
#   block_abspath: flags rejected when their value is an absolute path or uses ../
#   prefixes:   single-dash prefixes rejected (nmap -oN/-oX/-oA... all write files)
#   nocase:     the tool's flags are case-insensitive (nikto)
#   files:      flags whose value is a file the tool reads (checked by the server)
#   maybe_files: flags that take a file or a plain value; checked only when the
#               value looks like a path (starts with / ~ . or \\)
#   positional_files: every word that is not a flag is a file (john)
#   john_style: options may be abbreviated, use one or two dashes and "=" or ":"
#               before the value (--po:/x means --pot=/x), so they are matched by prefix
_RULES: Dict[str, Dict] = {
    "nmap": {
        "block": {"--datadir", "--servicedb", "--versiondb", "--script-args-file",
                  "--resume", "--stylesheet"},
        "block_path": {"--script", "--script-args"},
        "prefixes": ("-o",),
        "files": {"-iL", "--excludefile"},
    },
    "sqlmap": {
        "block": {"--eval", "--alert", "--output-dir", "--save", "-c", "-s", "-t",
                  "--har", "--file-write", "--file-dest", "--tmp-dir", "--purge",
                  "--shell", "--sqlmap-shell"},
        "block_path": {"--tamper"},
        "files": {"-r", "-m", "-l", "--load-cookies", "--auth-file"},
    },
    "nuclei": {
        "block": {"-code", "-lfa", "-allow-local-file-access", "-o", "-output",
                  "-je", "-jsonl-export", "-json-export", "-me", "-markdown-export",
                  "-se", "-sarif-export", "-config", "-tc", "-tu", "-template-url",
                  "-wu", "-workflow-url", "-trace-log", "-tlog", "-error-log", "-elog",
                  "-srd", "-store-resp-dir", "-sresp", "-store-resp", "-ud",
                  "-update-template-dir", "-pt-dir", "-profile", "-tp", "-file"},
        # relative template names (http/cves/) are fine; absolute paths and ../ are not
        "block_abspath": {"-t", "-templates", "-w", "-workflows"},
        "files": {"-l", "-list", "-r", "-resolvers"},
    },
    "ffuf": {
        "block": {"-o", "-od", "-debug-log", "-config", "-input-cmd", "-input-shell"},
        "files": {"-w", "-request", "-cc", "-ck"},
    },
    "feroxbuster": {
        "block": {"-o", "--output", "--debug-log", "--resume-from"},
        "files": {"-w", "--wordlist", "--client-cert", "--client-key", "--server-certs"},
    },
    "gobuster": {
        "block": {"-o", "--output"},
        "files": {"-w", "--wordlist", "--client-cert-pem", "--client-cert-pem-key",
                  "--client-cert-p12"},
    },
    "dirb": {
        "block": {"-o"},
        "files": {"-x"},
    },
    "nikto": {
        "block": {"-o", "-output", "-config", "-save", "-sv"},
        "maybe_files": {"-h", "-host"},
        "nocase": True,
    },
    "wpscan": {
        "block": {"-o", "--output", "--cache-dir", "--cookie-jar"},
        "maybe_files": {"-P", "--passwords", "-U", "--usernames"},
    },
    "hydra": {
        "block": {"-o"},
        "files": {"-L", "-P", "-C", "-M"},
    },
    "john": {
        "block": {"--pot", "--session", "--config", "--restore", "--make-charset"},
        "files": {"--wordlist", "--loopback"},
        "positional_files": True,
        "john_style": True,
    },
    "smbmap": {
        "block": {"--download", "--upload", "--delete", "--csv"},
        "files": {"--host-file"},
    },
    "subfinder": {
        "block": {"-o", "-output", "-oD", "-output-dir", "-config", "-pc", "-provider-config"},
        "files": {"-dL", "-list", "-rL"},
    },
    "rustscan": {
        "block": {"--scripts", "--config-path"},
        "maybe_files": {"-a", "--addresses"},
    },
    "enum4linux": {},
}


def split_args(value: str) -> Tuple[List[str], Optional[str]]:
    """Split a flag string into words. Returns (words, error)."""
    if value is None:
        return [], None
    s = str(value)
    if len(s) > MAX_ARGS_LENGTH:
        return [], f"parameters are too long (max {MAX_ARGS_LENGTH} characters)"
    if any(c in s for c in "\n\r\x00"):
        return [], "parameters may not contain line breaks"
    try:
        return shlex.split(s), None
    except ValueError as e:
        return [], f"parameters could not be parsed ({e}); check the quotes"


def _looks_like_path(value: str) -> bool:
    return any(c in value for c in "/\\") or value.startswith(("~", ".")) or ".nse" in value.lower()


def _is_abs_path(value: str) -> bool:
    return value.startswith(("/", "~", "\\")) or ".." in value


def _john_option(word: str, names) -> Tuple[Optional[str], str]:
    """Match a john option against `names` (without dashes) the way john does:
    any prefix, one or two dashes, value after "=" or ":". Returns (name, value)."""
    m = re.match(r'^--?([A-Za-z][\w-]*)(?:[=:](.*))?$', word)
    if not m:
        return None, ""
    given = m.group(1).lower()
    for name in names:
        if name.startswith(given):
            return name, m.group(2) or ""
    return None, ""


def _check_john(rules: Dict, words: List[str]) -> Optional[str]:
    block = [f.lstrip("-") for f in rules.get("block", ())]
    for word in words:
        name, _ = _john_option(word, block)
        if name:
            return f"'{word}' is not allowed for john (--{name} writes or reads local files)"
    return None


def check_flags(tool: str, words: List[str]) -> Optional[str]:
    """Return an error if a word is a flag this tool must not get, else None."""
    rules = _RULES.get((tool or "").lower())
    if not rules:
        return None
    if rules.get("john_style"):
        return _check_john(rules, words)
    nocase = rules.get("nocase", False)
    norm = (lambda x: x.lower()) if nocase else (lambda x: x)
    block = {norm(f) for f in rules.get("block", ())}
    block_path = {norm(f) for f in rules.get("block_path", ())}
    block_abspath = {norm(f) for f in rules.get("block_abspath", ())}
    prefixes = rules.get("prefixes", ())

    for i, word in enumerate(words):
        if not word.startswith("-"):
            continue
        flag, eq, inline = word.partition("=")
        flag_n = norm(flag)
        if flag_n in block:
            return f"'{flag}' is not allowed for {tool} (runs code or writes/reads local files)"
        if not flag.startswith("--") and any(flag.startswith(p) and len(flag) > len(p)
                                             for p in prefixes):
            return f"'{flag}' is not allowed for {tool} (writes output files on the server)"
        if flag_n in block_path or flag_n in block_abspath:
            value = inline if eq else (words[i + 1] if i + 1 < len(words) else "")
            bad = _looks_like_path if flag_n in block_path else _is_abs_path
            if value and bad(value):
                return f"'{flag}' with a local path is not allowed for {tool}"
    return None


def _path_like(value: str) -> bool:
    return value.startswith(("/", "~", ".", "\\"))


def file_values(tool: str, words: List[str]) -> List[Tuple[str, str]]:
    """(flag, path) for every file this tool would read because of `words`.

    The server checks each path against its allowed folders. Run check_flags()
    first: blocked flags are not listed here.
    """
    rules = _RULES.get((tool or "").lower())
    if not rules:
        return []
    if rules.get("john_style"):
        # john takes values only after = or :, so every bare word is a hash file
        names = [f.lstrip("-") for f in rules.get("files", ())]
        out = []
        for word in words:
            if not word.startswith("-"):
                out.append(("(file)", word))
                continue
            name, value = _john_option(word, names)
            if name and value:
                out.append((f"--{name}", value))
        return out
    norm = (lambda x: x.lower()) if rules.get("nocase") else (lambda x: x)
    files = {norm(f) for f in rules.get("files", ())}
    maybe = {norm(f) for f in rules.get("maybe_files", ())}
    out: List[Tuple[str, str]] = []
    skip = False
    for i, word in enumerate(words):
        if skip:
            skip = False
            continue
        if not word.startswith("-") or word == "-":
            continue
        flag, eq, inline = word.partition("=")
        flag_n = norm(flag)
        takes_next = not eq and i + 1 < len(words)
        if flag_n in files or flag_n in maybe:
            value = inline if eq else (words[i + 1] if takes_next else "")
            skip = takes_next
            if value and tool == "ffuf" and flag_n == "-w":
                value = re.sub(r':[A-Za-z0-9_]+$', '', value)   # -w list.txt:FUZZ
            if value and (flag_n in files or _path_like(value)):
                out.append((flag, value))
    return out


def safe_args(tool: str, value: str) -> Tuple[str, Optional[str]]:
    """Validate and quote a flag string for `tool`. Returns (shell-safe string, error)."""
    words, err = split_args(value)
    if err:
        return "", err
    err = check_flags(tool, words)
    if err:
        return "", err
    return " ".join(shlex.quote(w) for w in words), None

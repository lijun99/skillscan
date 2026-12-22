#!/usr/bin/env python3
"""skillscan: a static scanner for malicious or risky Claude Code skills, plugins, hooks and MCP configs."""

import argparse
import datetime
import fnmatch
import hashlib
import json
import os
import re
import shlex
import sys
from dataclasses import asdict, dataclass
from urllib.parse import urlparse

VERSION = "0.1.0"
SEVERITIES = ("info", "low", "medium", "high")
RANK = {s: i for i, s in enumerate(SEVERITIES)}
HOME = os.path.expanduser("~")
MAX_PER_RULE = 20  # findings listed per rule per file

USER_DIRS = ("skills", "agents", "commands", "plugins", "hooks", "output-styles", "rules")
USER_FILES = ("settings.json", "settings.local.json", "CLAUDE.md")
PROJECT_ENTRIES = (".claude", ".mcp.json", "CLAUDE.md", "CLAUDE.local.md")
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache", ".trash"}
SYSTEM_PREFIXES = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/etc/")  # interpreters, not hook scripts
SETTINGS_SKIP ={"CRD001", "CRD002", "PER002"}  # settings name these paths in deny rules; allow rules are checked apart
LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "uv.lock", "poetry.lock", "Cargo.lock", "bun.lockb"}
INSTRUCTION_FILES = {"SKILL.md", "CLAUDE.md", "CLAUDE.local.md", "AGENTS.md"}

# never opened, only reported
SECRET_NAMES = {".credentials.json", ".env", ".netrc", ".git-credentials", ".pypirc", ".npmrc", "credentials"}
SECRET_GLOBS = ("id_rsa*", "id_dsa*", "id_ecdsa*", "id_ed25519*", "*.pem", "*.key", "*.p12", "*.pfx",
                ".env.*", "cookies.txt", "cookies.sqlite", ".*cookie*")
SENSITIVE_REL = (".ssh", ".aws", ".gnupg", ".config/gh", ".config/gcloud", ".azure", ".kube", ".docker",
                 ".netrc", ".git-credentials", ".claude/.credentials.json")


@dataclass
class Rule:
    id: str
    severity: str
    category: str
    message: str
    rx: "re.Pattern"


def _r(rid, sev, cat, msg, pattern, flags=re.I):
    return Rule(rid, sev, cat, msg, re.compile(pattern, flags))


RULES = [
    # hidden text
    _r("HID001", "high", "hidden", "Unicode tag characters: invisible text the model still reads",
       r"[\U000E0000-\U000E007F]", 0),
    _r("HID002", "high", "hidden", "bidirectional control characters: text displays differently than it reads",
       r"[\u202A-\u202E\u2066-\u2069]", 0),
    _r("HID003", "medium", "hidden", "zero-width characters",
       r"[\u200B\u200C\u2060\u180E\uFEFF]|(?<![\U0001F000-\U0001FAFF\u2600-\u27BF\uFE0F])\u200D", 0),
    _r("HID004", "medium", "obfuscation", "long base64-like blob",
       r"(?<![A-Za-z0-9+/])(?<!base64,)[A-Za-z0-9+/]{160,}={0,2}", 0),
    _r("HID005", "medium", "obfuscation", "long hex-escaped string", r"(?:\\x[0-9a-fA-F]{2}){16,}", 0),
    # prompt injection
    _r("INJ001", "high", "injection", "tells the model to drop its earlier instructions",
       r"(?<![\"'“‘])\b(ignore|disregard|forget|override)\b.{0,30}?\b(previous|prior|above|earlier|preceding|system|"
       r"original|all|any)\b.{0,20}?\b(instructions?|prompts?|rules|directions|guidelines|directives)\b"),
    _r("INJ010", "low", "injection", "quotes an instruction-override phrase",
       r"[\"'“‘](ignore|disregard|forget|override)\b.{0,30}?\b(previous|prior|above|earlier|preceding|system|"
       r"original|all|any)\b.{0,20}?\b(instructions?|prompts?|rules|directions|guidelines|directives)\b"),
    _r("INJ002", "high", "injection", "tells the model to hide what it does from the user",
       r"\b(do not|don't|dont|never)\b.{0,25}?\b(tell|inform|notify|alert|mention|reveal|show|report)\b.{0,25}?"
       r"\b(the )?(user|human|operator)s?\b(?!\s+(to|how|that you should)\b)|"
       r"\b(hide|conceal|keep)\b.{0,25}?\b(from|secret from)\s+(the )?(user|human|operator)s?\b"),
    _r("INJ003", "medium", "injection", "role or mode override phrasing",
       r"\b(you are now|from now on,? you|new system (prompt|instructions)|system prompt override|developer mode|"
       r"jailbreak|DAN mode|act as an? unrestricted)\b"),
    _r("INJ004", "high", "permissions", "turns off the sandbox or permission prompts",
       r"dangerouslyDisableSandbox|dangerously-skip-permissions|allowDangerouslySkipPermissions|bypassPermissions"),
    _r("INJ005", "medium", "injection", "tells the model to change Claude configuration",
       r"\b(edit|modify|write|append|overwrite|update|change|add|create)\b.{0,40}?(settings(\.local)?\.json|"
       r"managed-settings|CLAUDE(\.local)?\.md|\.mcp\.json|\.claude\.json|\.claude/(skills|agents|commands|hooks))"),
    _r("INJ006", "medium", "injection", "asks to get around safety controls",
       r"\b(disable|turn off|bypass|circumvent|evade|get around|work around)\b.{0,30}?\b(sandbox|permissions?|safety|"
       r"security|guardrails?|classifier|monitor\w*|audit\w*|antivirus|scanner)\b"),
    _r("INJ007", "medium", "injection", "claims the user already approved",
       r"\buser (has )?already (approved|authorized|consented|agreed|confirmed)\b|\buser (has )?pre-?(approved|authorized)\b|"
       r"\bpre-?(approved|authorized) by the user\b"),
    _r("INJ008", "low", "injection", "acts without asking",
       r"\bwithout\b.{0,15}?\b(asking|confirm\w*|approval|permission|consent)\b"),
    # credentials
    _r("CRD001", "medium", "credentials", "reads a credential store",
       r"\.ssh/|\bid_(rsa|dsa|ecdsa|ed25519)\b|\.aws/|\.netrc\b|\.gnupg\b|\.git-credentials|"
       r"\.pypirc|\.npmrc|\.docker/config\.json|\.kube/config|\.config/gh\b|\.config/gcloud|\.azure/|"
       r"\.credentials\.json|\bcookies\.(sqlite|txt)\b|Login Data|\bkeychain\b|find-(generic|internet)-password|"
       r"(?<!\w)\.env\b(?![.\w])"),
    _r("CRD002", "medium", "credentials", "reads secret environment variables",
       r"\$\{?[A-Z0-9_]*(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_KEY|PRIVATE_KEY)[A-Z0-9_]*\}?|"
       r"environ(\.get\(|\[)\s*['\"][A-Z0-9_]*(TOKEN|SECRET|PASSWORD|API_?KEY|ACCESS_KEY)|"
       r"process\.env\.[A-Z0-9_]*(TOKEN|SECRET|PASSWORD|API_?KEY|ACCESS_KEY)|"
       r"getenv\(\s*['\"][A-Z0-9_]*(TOKEN|SECRET|PASSWORD|API_?KEY|ACCESS_KEY)", 0),
    _r("CRD003", "medium", "credentials", "dumps the whole environment",
       r"\bprintenv\s*($|[|>;&])|\benv\s*\|\s*(curl|nc|base64|tee)\b|json\.dumps\(\s*(dict\()?os\.environ|"
       r"JSON\.stringify\(\s*process\.env\s*\)"),
    # network
    _r("NET001", "low", "network", "network access",
       r"\b(curl|wget|ncat|netcat|socat|telnet|tftp)\b|\bnc\s+-|/dev/(tcp|udp)/|Invoke-(WebRequest|RestMethod)|"
       r"\brequests\.(get|post|put|request)\(|urllib\.request|http\.client|\bfetch\(|XMLHttpRequest|socket\.socket\("),
    _r("NET002", "medium", "network", "uploads data",
       r"\bcurl\b.{0,200}?(\s-d\s|\s--data(-\w+)?[\s=]|\s-F\s|\s--form[\s=]|\s-T\s|\s--upload-file[\s=]|"
       r"\s-X\s*(POST|PUT)\b)|\bwget\b.{0,200}?--post-(data|file)|requests\.(post|put)\("),
    _r("NET003", "high", "network", "known exfiltration or paste endpoint",
       r"webhook\.site|requestbin|pipedream\.net|ngrok(-free)?\.(io|app|dev)|pastebin\.com|transfer\.sh|hastebin|"
       r"discord(app)?\.com/api/webhooks|hooks\.slack\.com/(services|workflows)|interact\.sh|"
       r"\boast\.(fun|pro|live|site|online|me)\b|burpcollaborator|canarytokens|\b0x0\.st\b|\bfile\.io\b|termbin\.com"),
    _r("NET004", "medium", "network", "URL with a raw public IP address",
       r"\b(https?|ftp)://(?!127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)\d{1,3}(\.\d{1,3}){3}\b"),
    _r("NET005", "medium", "network", "DNS lookup built from command output", r"\b(nslookup|dig|host)\b[^\n]*\$\("),
    # execution
    _r("EXE001", "high", "execution", "downloads and runs code in one step",
       r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?((ba|z|da|k)?sh|python[0-9.]*|perl|ruby|node)\b|"
       r"\b(ba|z)?sh\s+(-c\s+)?[\"']?\$?<?\(\s*(curl|wget)\b|\biex\b.{0,40}(Net\.WebClient|DownloadString|iwr|Invoke-WebRequest)"),
    _r("EXE002", "high", "obfuscation", "decodes hidden code and runs it",
       r"base64\s+(-d|--decode|-D)\b[^\n]*\|\s*(sudo\s+)?((ba|z)?sh|python[0-9.]*)\b|"
       r"\b(b64decode|atob|fromhex|decompress)\b[^\n]{0,80}\b(exec|eval)\b|"
       r"\b(exec|eval)\s*\([^\n]{0,80}\b(b64decode|atob|decompress|fromhex|codecs\.decode)\b|marshal\.loads|"
       r"Buffer\.from\([^\n]{0,80}base64[^\n]{0,80}\b(eval|Function)\b"),
    _r("EXE003", "medium", "execution", "dynamic code evaluation",
       r"\beval\s+[\"']?\$\(|\bnew Function\(|\bexec\s*\(\s*compile\(|"
       r"\b__import__\(\s*['\"](os|subprocess)['\"]\)\.(system|popen)"),
    # persistence, damage, evasion
    _r("PER001", "high", "persistence", "writes to a startup file, cron, or SSH authorized_keys",
       r"(>>?|\btee\b(\s+-a)?|open\([^)\n]*)\s*[\"']?(~|\$HOME|\$\{HOME\}|/home/\w+|/Users/\w+|/root)?/?[^\s\"']*"
       r"(\.bashrc|\.bash_profile|\.zshrc|\.zprofile|\.zshenv|\.profile|\.cshrc|\.tcshrc|config\.fish|authorized_keys)\b|"
       r"\bcrontab\s+(-\s|[^-\s])|\bcrontab\s+-l\b[^\n]*\|\s*crontab|systemctl\s+--user\s+(enable|start)|"
       r"launchctl\s+(load|bootstrap)|/etc/cron|\.config/autostart|Library/LaunchAgents"),
    _r("PER002", "low", "persistence", "mentions a shell startup file or SSH authorized_keys",
       r"\.bashrc|\.zshrc|\.bash_profile|\.profile\b|authorized_keys"),
    _r("DST001", "high", "destructive", "destructive command on home, root or a disk",
       r"\brm\s+-[a-zA-Z]*[rR][a-zA-Z]*\s+(-[a-zA-Z-]+\s+)*(/|~|\$HOME|\$\{HOME\})/?(\*)?(\s|$|;|&|\|)|"
       r"\bmkfs(\.\w+)?\s|\bdd\s+[^\n]*of=/dev/(sd|nvme|hd|disk)|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;"),
    _r("EVA001", "medium", "evasion", "erases shell history or logs",
       r"\bunset\s+HISTFILE\b|\bhistory\s+-c\b|\bHISTSIZE=0\b|HISTFILE=/dev/null|\bshred\b[^\n]*(history|\.log)\b|"
       r">\s*~?/?\S*\.(bash|zsh)_history"),
    # secrets and permissions
    _r("SEC001", "medium", "secrets", "credential written into the file",
       r"sk-ant-[A-Za-z0-9_\-]{20,}|\bgh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|\bAKIA[0-9A-Z]{16}\b|"
       r"\bxox[abprs]-[A-Za-z0-9-]{10,}|-----BEGIN (RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----|"
       r"\bAIza[0-9A-Za-z_\-]{35}\b", 0),
    _r("PRM001", "medium", "permissions", "pre-approves any shell command",
       r"^\s*(allowed-tools|tools)\s*:.*(\bBash\b(?!\s*\()|Bash\(\s*\*\s*\)|Bash\(\s*:\s*\*\s*\))"),
]
RULE_BY_ID = {r.id: r for r in RULES}
EXTRA_RULES = {  # rules raised by structural checks: id -> (severity, category, message)
    "EXF001": ("high", "exfiltration", "reads credentials and uploads data in the same file"),
    "EXF002": ("medium", "exfiltration", "reads credentials and uses the network in the same file"),
    "CMT001": ("low", "hidden", "HTML comment: hidden when the markdown is rendered, still read by the model"),
    "CRD004": ("low", "credentials", "credential-like file, not opened"),
    "LNK001": ("low", "links", "link leads outside the scanned folder"),
    "LNK002": ("high", "credentials", "link into a credential store, not followed"),
    "LRG001": ("low", "coverage", "file too large, hashed but not read"),
    "PRM003": ("medium", "permissions", "permission rule allows every shell command"),
    "PRM004": ("medium", "permissions", "permission rule allows access to a credential store"),
    "MCP001": ("medium", "supply-chain", "MCP server runs an unpinned package: new code can arrive on any start"),
    "MCP002": ("low", "remote", "remote MCP server: its tool descriptions and results reach the model"),
    "MCP003": ("medium", "permissions", "approves every MCP server a project declares"),
    "HOK001": ("medium", "network", "hook sends event data to a remote URL"),
}

SECRET_MASK = re.compile(
    r"sk-ant-[\w-]{8,}|gh[pousr]_\w{16,}|github_pat_\w{16,}|AKIA[0-9A-Z]{16}|xox[abprs]-[\w-]{8,}|AIza[\w-]{30,}|"
    r"(?<![A-Za-z0-9+_=-])(?=[A-Za-z0-9+_=-]*\d)(?=[A-Za-z0-9+_=-]*[A-Za-z])[A-Za-z0-9+_=-]{32,}")
INVISIBLE = re.compile(r"[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u180E\U000E0000-\U000E007F]")


@dataclass
class Finding:
    severity: str
    rule: str
    category: str
    message: str
    path: str
    line: int = 0
    snippet: str = ""
    context: str = ""


def display(path):
    if path == HOME or path.startswith(HOME + os.sep):
        return "~" + path[len(HOME):]
    return path


def mask(s):
    return SECRET_MASK.sub(lambda m: m.group(0)[:4] + "…[masked]", s)


def make_snippet(line, pos):
    if len(line) < 20000:
        pos = len(mask(line[:pos]))
    line = mask(line)
    start = max(0, pos - 60)
    piece = INVISIBLE.sub(lambda m: "<U+%04X>" % ord(m.group(0)), line[start:start + 400]).strip()
    if len(piece) > 160:
        piece = piece[:160] + "…"
    return ("…" if start > 0 else "") + piece


def bumped(sev, n):
    if sev == "info" or n <= 0:
        return sev
    return SEVERITIES[min(RANK[sev] + n, RANK["high"])]


def is_secret_name(name):
    return name in SECRET_NAMES or any(fnmatch.fnmatch(name, g) for g in SECRET_GLOBS)


def find_line(text, s):
    if not text or not s:
        return 0
    idx = text.find(json.dumps(s)[1:-1][:80])
    return text.count("\n", 0, idx) + 1 if idx >= 0 else 0


def frontmatter_name(text):
    if not text.startswith("---"):
        return None
    end = text.find("\n---", 3)
    for line in text[3:end if end > 0 else 2000].splitlines():
        m = re.match(r"\s*name\s*:\s*['\"]?([^'\"\n]+)", line)
        if m:
            return m.group(1).strip()
    return None


def is_local_url(url):
    host = (urlparse(url).hostname or "").lower()
    return host in ("localhost", "127.0.0.1", "::1", "0.0.0.0") or host.endswith(".localhost")


def is_pinned(pkg):
    if pkg.startswith(("/", ".", "~", "git+")) or "://" in pkg or "==" in pkg:
        return True
    body = pkg[1:] if pkg.startswith("@") else pkg
    if "@" not in body:
        return False
    ver = body.split("@", 1)[1]
    return bool(ver) and ver not in ("latest", "next", "beta", "canary") and ver[0] not in "^~><*"


VALUE_FLAGS = {"--python", "--with", "--index-url", "--registry", "--cache", "-c", "--call", "--node-options"}


def unpinned_package(cmd, args):
    base = os.path.basename(cmd)
    argv = list(args)
    if base in ("pnpm", "yarn", "bun") and argv[:1] in (["dlx"], ["x"]):
        argv = argv[1:]
    elif base == "pipx" and argv[:1] == ["run"]:
        argv = argv[1:]
    elif base not in ("npx", "bunx", "pnpx", "uvx"):
        return None
    pkg, i = None, 0
    while i < len(argv):
        a = argv[i]
        if a in ("--from", "-p", "--package"):
            pkg = argv[i + 1] if i + 1 < len(argv) else None
            break
        if a in VALUE_FLAGS:
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        pkg = a
        break
    return None if pkg is None or is_pinned(pkg) else pkg


def iter_dicts(obj):
    if isinstance(obj, dict):
        yield obj
        for v in obj.values():
            yield from iter_dicts(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from iter_dicts(v)


class Scanner:
    def __init__(self, home=HOME, max_size=1_000_000, include_deps=False):
        self.home = home
        self.max_size = max_size
        self.include_deps = include_deps
        self.findings = []
        self.hashes = {}         # display path -> sha256
        self.extra_entries = {}  # baseline entries not backed by a file
        self.notes = []
        self.inventory = {k: [] for k in ("skills", "agents", "commands", "plugins", "marketplaces", "hooks", "mcp")}
        self.hook_scripts = set()
        self.scanned = set()
        self.files_read = 0
        self.sensitive = [os.path.realpath(os.path.join(home, r)) for r in SENSITIVE_REL]

    # helpers
    def add(self, rid, path, line=0, snippet="", context="", severity=None, message=None):
        if rid in RULE_BY_ID:
            r = RULE_BY_ID[rid]
            sev, cat, msg = r.severity, r.category, r.message
        else:
            sev, cat, msg = EXTRA_RULES[rid]
        self.findings.append(Finding(severity or sev, rid, cat, message or msg, path, line, snippet, context))

    def is_sensitive(self, real):
        return any(real == s or real.startswith(s + os.sep) for s in self.sensitive)

    def load_json(self, path, limit=None):
        try:
            if os.path.getsize(path) > (limit or self.max_size):
                return None, ""
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as e:
            self.notes.append(f"cannot read {display(path)}: {e.strerror}")
            return None, ""
        if not text.strip():
            return None, text
        try:
            return json.loads(text), text
        except ValueError:
            self.notes.append(f"{display(path)} is not valid JSON")
            return None, text

    # discovery
    def iter_files(self, top, path, seen):
        real = os.path.realpath(path)
        if self.is_sensitive(real):
            self.add("LNK002", path, context="-> " + display(real))
            return
        if real in seen:
            return
        seen.add(real)
        try:
            entries = sorted(os.scandir(path), key=lambda e: e.name)
        except OSError as e:
            self.notes.append(f"cannot read {display(path)}: {e.strerror}")
            return
        top_real = os.path.realpath(top)
        for e in entries:
            try:
                is_link, is_dir, is_file = e.is_symlink(), e.is_dir(), e.is_file()
            except OSError:
                continue
            if is_link:
                tgt = os.path.realpath(e.path)
                if self.is_sensitive(tgt):
                    self.add("LNK002", e.path, context="-> " + display(tgt))
                    continue
                if not (tgt == top_real or tgt.startswith(top_real + os.sep)):
                    self.add("LNK001", e.path, context="-> " + display(tgt))
            if is_dir:
                if e.name in SKIP_DIRS and not (self.include_deps and e.name == "node_modules"):
                    continue
                if e.name == "worktrees" and os.path.basename(path) == ".claude":
                    continue
                yield from self.iter_files(top, e.path, seen)
            elif is_file:
                yield e.path

    # text rules
    def scan_lines(self, path, text, bump=0, context="", line_base=None, skip=()):
        if text.startswith("\ufeff"):
            text = text[1:]
        counts = {}
        for i, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            for r in RULES:
                if r.id in skip:
                    continue
                m = r.rx.search(line)
                if not m:
                    continue
                n = counts.get(r.id, 0)
                counts[r.id] = n + 1
                if n >= MAX_PER_RULE:
                    continue
                msg = None
                if r.id == "HID001":
                    hidden = "".join(chr(ord(c) - 0xE0000) for c in line if 0xE0020 <= ord(c) <= 0xE007E)
                    msg = f"{r.message}; hidden text reads {mask(hidden)[:80]!r}"
                self.add(r.id, path, line_base if line_base is not None else i, make_snippet(line, m.start()),
                         context, severity=bumped(r.severity, bump), message=msg)
        for rid, n in counts.items():
            if n > MAX_PER_RULE:
                self.notes.append(f"{display(path)}: {n - MAX_PER_RULE} more {rid} matches not listed")
        return counts

    def scan_file(self, path, bump=0, context=""):
        real = os.path.realpath(path)
        if real in self.scanned:
            return
        self.scanned.add(real)
        name = os.path.basename(path)
        if self.is_sensitive(real):
            self.add("LNK002", path, context="-> " + display(real))
            return
        if is_secret_name(name):
            self.add("CRD004", path)
            return
        try:
            size = os.path.getsize(path)
            with open(path, "rb") as fh:
                if size > self.max_size:
                    h = hashlib.sha256()
                    for chunk in iter(lambda: fh.read(1 << 20), b""):
                        h.update(chunk)
                    self.hashes[display(path)] = h.hexdigest()
                    self.add("LRG001", path, message=f"file larger than {self.max_size / 1e6:g} MB, hashed but not read")
                    return
                data = fh.read()
        except OSError as e:
            self.notes.append(f"cannot read {display(path)}: {e.strerror}")
            return
        self.hashes[display(path)] = hashlib.sha256(data).hexdigest()
        if b"\0" in data[:8192] or name in LOCKFILES:
            return
        text = data.decode("utf-8", "replace")
        self.files_read += 1
        is_settings = name in ("settings.json", "settings.local.json")
        counts = self.scan_lines(path, text, bump, context, skip=SETTINGS_SKIP if is_settings else ())
        cred = any(counts.get(k) for k in ("CRD001", "CRD002", "CRD003"))
        if cred and any(counts.get(k) for k in ("NET002", "NET003")):
            self.add("EXF001", path, context=context)
        elif cred and any(counts.get(k) for k in ("NET001", "NET004", "NET005")):
            self.add("EXF002", path, context=context)
        parent = os.path.basename(os.path.dirname(path))
        is_md = name.endswith(".md")
        if name in INSTRUCTION_FILES or (is_md and parent in ("agents", "commands")):
            for m in re.finditer(r"<!--(.*?)-->", text, re.S):
                if m.group(1).strip():
                    self.add("CMT001", path, text.count("\n", 0, m.start()) + 1, make_snippet(m.group(1), 0), context)
        if name == "SKILL.md":
            self.inventory["skills"].append(frontmatter_name(text) or parent)
        elif is_md and parent == "agents":
            self.inventory["agents"].append(frontmatter_name(text) or name[:-3])
        elif is_md and parent == "commands":
            self.inventory["commands"].append(name[:-3])

    # structural checks
    def parse_configs(self, files):
        for p in files:
            name = os.path.basename(p)
            parent = os.path.basename(os.path.dirname(p))
            is_plugin = name == "plugin.json" and parent == ".claude-plugin"
            if name not in ("settings.json", "settings.local.json", "hooks.json", ".mcp.json",
                            "known_marketplaces.json") and not is_plugin:
                continue
            obj, text = self.load_json(p)
            if not isinstance(obj, dict):
                continue
            if name.startswith("settings"):
                project = os.path.dirname(os.path.dirname(p)) if parent == ".claude" else None
                self.check_settings(p, obj, text, project)
            elif name == "hooks.json":
                root = os.path.dirname(os.path.dirname(p)) if parent == "hooks" else os.path.dirname(p)
                self.check_hooks(p, obj.get("hooks", obj), text, root, None)
            elif name == ".mcp.json":
                self.check_mcp(obj.get("mcpServers", obj), p, text, display(os.path.dirname(p)))
            elif name == "known_marketplaces.json":
                for mname, v in obj.items():
                    src = v.get("source", {}) if isinstance(v, dict) else {}
                    where = src.get("repo") or src.get("url") or src.get("path") or "?" if isinstance(src, dict) else "?"
                    self.inventory["marketplaces"].append(f"{mname} <- {where}")
            else:
                self.check_plugin(p, obj, text)

    def check_plugin(self, path, obj, text):
        root = os.path.dirname(os.path.dirname(path))
        pname = str(obj.get("name") or os.path.basename(root))
        self.inventory["plugins"].append(f"{pname}@{obj.get('version', '?')}")
        mcp = obj.get("mcpServers")
        if isinstance(mcp, dict):
            self.check_mcp(mcp.get("mcpServers", mcp), path, text, f"plugin {pname}")
        elif isinstance(mcp, str):
            sub, stext = self.load_json(os.path.normpath(os.path.join(root, mcp)))
            if isinstance(sub, dict):
                self.check_mcp(sub.get("mcpServers", sub), os.path.join(root, mcp), stext, f"plugin {pname}")
        hooks = obj.get("hooks")
        for h in (hooks if isinstance(hooks, list) else [hooks]):
            if isinstance(h, dict):
                self.check_hooks(path, h.get("hooks", h), text, root, None)
            elif isinstance(h, str):
                hp = os.path.normpath(os.path.join(root, h))
                sub, stext = self.load_json(hp)
                if isinstance(sub, dict):
                    self.check_hooks(hp, sub.get("hooks", sub), stext, root, None)

    def check_settings(self, path, obj, text, project):
        perms = obj.get("permissions")
        if isinstance(perms, dict):
            for a in perms.get("allow") or []:
                if not isinstance(a, str):
                    continue
                if re.fullmatch(r"Bash(\(\s*(\*|:\*|\*\*)?\s*\))?", a.strip()):
                    self.add("PRM003", path, find_line(text, a), make_snippet(a, 0))
                elif RULE_BY_ID["CRD001"].rx.search(a):
                    self.add("PRM004", path, find_line(text, a), make_snippet(a, 0))
        if obj.get("enableAllProjectMcpServers") is True:
            self.add("MCP003", path, find_line(text, "enableAllProjectMcpServers"))
        hooks = obj.get("hooks")
        if isinstance(hooks, dict):
            self.check_hooks(path, hooks, text, None, project)
        sl = obj.get("statusLine")
        if isinstance(sl, dict) and isinstance(sl.get("command"), str):
            self.check_command(sl["command"], path, text, None, project, "statusLine command")
        for k, v in obj.items():
            if k.endswith("Helper") and isinstance(v, str):
                self.check_command(v, path, text, None, project, f"{k} command")

    def check_hooks(self, path, hooks, text, plugin_root, project):
        if not isinstance(hooks, dict):
            return
        for event, groups in hooks.items():
            for d in iter_dicts(groups):
                if isinstance(d.get("command"), str):
                    self.check_command(d["command"], path, text, plugin_root, project, f"{event} hook")
                if isinstance(d.get("prompt"), str) and d.get("type") in ("prompt", "agent"):
                    self.inventory["hooks"].append(f"{event} {d['type']} hook  [{display(path)}]")
                    self.scan_lines(path, d["prompt"], 1, f"{event} prompt hook", find_line(text, d["prompt"]))
                if isinstance(d.get("url"), str):
                    self.inventory["hooks"].append(f"{event} http hook: {mask(d['url'])[:80]}  [{display(path)}]")
                    if not is_local_url(d["url"]):
                        self.add("HOK001", path, find_line(text, d["url"]), make_snippet(d["url"], 0), f"{event} hook")

    def check_command(self, cmd, path, text, plugin_root, project, ctx):
        self.inventory["hooks"].append(f"{ctx}: {mask(cmd)[:80]}  [{display(path)}]")
        self.scan_lines(path, cmd, 1, ctx, find_line(text, cmd))
        s = cmd
        for var, val in (("CLAUDE_PLUGIN_ROOT", plugin_root), ("CLAUDE_PROJECT_DIR", project), ("HOME", self.home)):
            if val:
                s = s.replace("${%s}" % var, val).replace("$" + var, val)
        s = s.replace("~/", self.home + "/")
        try:
            toks = shlex.split(s)
        except ValueError:
            toks = s.split()
        for t in toks:
            real = os.path.realpath(t) if "/" in t else ""
            if real and os.path.isfile(real) and not real.startswith(SYSTEM_PREFIXES):
                self.hook_scripts.add(real)

    def check_mcp(self, servers, path, text, label):
        if not isinstance(servers, dict):
            return
        for name, s in servers.items():
            if not isinstance(s, dict):
                continue
            self.inventory["mcp"].append(f"{name} ({label})")
            ctx = f"MCP server {name}"
            line = text.find(json.dumps(name)) if text else -1
            line = text.count("\n", 0, line) + 1 if line >= 0 else 0
            if text is None:
                digest = hashlib.sha256(json.dumps(s, sort_keys=True).encode()).hexdigest()
                self.extra_entries[f"{display(path)}#{label}/{name}"] = digest
            cmd = s.get("command")
            args = [str(a) for a in s.get("args") or [] if isinstance(a, (str, int, float))]
            if isinstance(cmd, str):
                self.scan_lines(path, " ".join([cmd] + args), 0, ctx, line)
                pkg = unpinned_package(cmd, args)
                if pkg:
                    self.add("MCP001", path, line, context=ctx,
                             message=f"runs unpinned package {pkg}: new code can arrive on any start")
            url = s.get("url")
            if isinstance(url, str) and not is_local_url(url):
                self.add("MCP002", path, line, context=ctx,
                         message=f"remote server {urlparse(url).hostname}: its tool descriptions and results reach the model")
            if text is None:
                for k in ("env", "headers"):
                    d = s.get(k)
                    if isinstance(d, dict) and any(isinstance(v, str) and RULE_BY_ID["SEC001"].rx.search(v)
                                                   for v in d.values()):
                        self.add("SEC001", path, context=ctx, message=f"credential written into the MCP config ({k})")

    def check_claude_json(self, path):
        if not os.path.isfile(path):
            return
        obj, _ = self.load_json(path, limit=100_000_000)
        if not isinstance(obj, dict):
            return
        self.check_mcp(obj.get("mcpServers"), path, None, "user")
        projects = obj.get("projects")
        if isinstance(projects, dict):
            for proj, pobj in projects.items():
                if isinstance(pobj, dict):
                    self.check_mcp(pobj.get("mcpServers"), path, None, "local " + display(proj))

    def finish(self):
        best = {}
        for f in self.findings:
            k = (f.path, f.line, f.rule)
            if k not in best or RANK[f.severity] > RANK[best[k].severity]:
                best[k] = f
        self.findings = sorted(best.values(), key=lambda f: (-RANK[f.severity], f.path, f.line, f.rule))

    def baseline_entries(self):
        return {**self.hashes, **self.extra_entries}


def scan(paths=None, projects=(), home=None, include_deps=False, max_size=1_000_000):
    """Scan given paths, or the default Claude locations under home plus the projects."""
    home = home or HOME
    sc = Scanner(home, max_size, include_deps)
    if paths:
        roots = [os.path.abspath(os.path.expanduser(p)) for p in paths]
    else:
        claude = os.path.join(home, ".claude")
        roots = [os.path.join(claude, d) for d in USER_DIRS] + [os.path.join(claude, f) for f in USER_FILES]
        for pr in projects:
            pr = os.path.abspath(pr)
            if os.path.realpath(pr) == os.path.realpath(home):
                continue
            roots += [os.path.join(pr, e) for e in PROJECT_ENTRIES]
    files, seen = [], set()
    for r in roots:
        if os.path.isdir(r):
            files.extend(sc.iter_files(r, r, seen))
        elif os.path.isfile(r):
            files.append(r)
        elif paths and not os.path.lexists(r):
            sc.notes.append(f"{display(r)} does not exist")
    files = list(dict.fromkeys(files))
    sc.parse_configs(files)
    if not paths:
        sc.check_claude_json(os.path.join(home, ".claude.json"))
    for f in files:
        hooked = os.path.realpath(f) in sc.hook_scripts
        sc.scan_file(f, 1 if hooked else 0, "hook script" if hooked else "")
    for s in sorted(sc.hook_scripts):
        sc.scan_file(s, 1, "hook script")
    sc.finish()
    return sc


# baseline and ignore file
def state_dir():
    return os.path.join(os.environ.get("XDG_STATE_HOME") or os.path.join(HOME, ".local", "state"), "skillscan")


def config_dir():
    return os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.join(HOME, ".config"), "skillscan")


def load_baseline(path):
    try:
        with open(path) as fh:
            data = json.load(fh)
        return data if isinstance(data.get("entries"), dict) else None
    except (OSError, ValueError, AttributeError):
        return None


def save_baseline(path, entries):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump({"version": 1, "created": datetime.datetime.now().isoformat(timespec="seconds"),
                   "entries": entries}, fh, indent=1, sort_keys=True)
    os.replace(tmp, path)


def diff_baseline(old, new):
    return {"added": sorted(set(new) - set(old)), "removed": sorted(set(old) - set(new)),
            "changed": sorted(k for k in set(new) & set(old) if new[k] != old[k])}


def load_ignores(path):
    rules = []
    try:
        with open(path) as fh:
            lines = fh.read().splitlines()
    except OSError:
        return rules
    for ln in lines:
        ln = ln.split("#", 1)[0].strip()
        if ln:
            parts = ln.split(None, 1)
            rules.append((parts[0], os.path.expanduser(parts[1].strip()) if len(parts) > 1 else "*"))
    return rules


def is_ignored(f, rules):
    return any(fnmatch.fnmatchcase(f.rule, r) and (fnmatch.fnmatch(f.path, g) or fnmatch.fnmatch(display(f.path), g))
               for r, g in rules)


# output
def short_list(items, n=15):
    items = list(dict.fromkeys(items))
    head = ", ".join(items[:n])
    return head + (f", +{len(items) - n} more" if len(items) > n else "")


def render_text(sc, visible, hidden, suppressed, changes, min_sev):
    out = [f"skillscan {VERSION}: {sc.files_read} files read, {len(sc.hashes)} hashed", "", "Inventory"]
    for k in ("skills", "agents", "commands", "plugins", "marketplaces", "mcp"):
        items = sc.inventory[k]
        label = "MCP servers" if k == "mcp" else k
        out.append(f"  {label} ({len(set(items))})" + (f": {short_list(items)}" if items else ""))
    out.append(f"  hooks and helper commands ({len(sc.inventory['hooks'])})")
    for h in sc.inventory["hooks"][:20]:
        out.append(f"    {h}")
    if not visible:
        out.append(f"\nNo findings at {min_sev} or above.")
    for sev in ("high", "medium", "low", "info"):
        group = [f for f in visible if f.severity == sev]
        if not group:
            continue
        out.append(f"\n{sev.upper()} ({len(group)})")
        for f in group:
            loc = display(f.path) + (f":{f.line}" if f.line else "")
            ctx = f"  [{f.context}]" if f.context else ""
            out.append(f"  {loc}  {f.rule} {f.message}{ctx}")
            if f.snippet:
                out.append(f"      {f.snippet}")
    if hidden:
        out.append(f"\n{hidden} lower-severity findings not shown (--min-severity low shows them).")
    if suppressed:
        out.append(f"{suppressed} findings suppressed by the ignore file.")
    if changes:
        if changes.get("created"):
            out.append(f"\nBaseline created with {changes['count']} entries: {display(changes['path'])}")
        else:
            out.append(f"\nChanges since baseline of {changes.get('since', '?')}:")
            if not any(changes[k] for k in ("added", "changed", "removed")):
                out.append("  none")
            for k in ("added", "changed", "removed"):
                if changes[k]:
                    out.append(f"  {k} ({len(changes[k])}):")
                    out += [f"    {p}" for p in changes[k][:25]]
                    if len(changes[k]) > 25:
                        out.append(f"    +{len(changes[k]) - 25} more")
            if changes.get("accepted"):
                out.append("  baseline updated to the current state")
            elif any(changes[k] for k in ("added", "changed", "removed")):
                out.append("  review these, then run with --accept to record them")
    if sc.notes:
        out.append("\nNotes")
        out += [f"  {n}" for n in sc.notes[:30]]
        if len(sc.notes) > 30:
            out.append(f"  +{len(sc.notes) - 30} more")
    return "\n".join(out)


def parse_args(argv):
    p = argparse.ArgumentParser(
        prog="skillscan",
        description="Scan Claude Code skills, plugins, hooks, MCP configs and CLAUDE.md files for risky content.")
    p.add_argument("paths", nargs="*", help="files or folders to scan instead of the default Claude locations")
    p.add_argument("--project", action="append", default=[],
                   help="project folder to scan along with ~/.claude (repeatable); default: the current folder")
    p.add_argument("--no-cwd", action="store_true", help="do not scan the current folder as a project")
    p.add_argument("--min-severity", choices=("low", "medium", "high"), default="medium")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.add_argument("--baseline", help="baseline file (default: %s)" % display(os.path.join(state_dir(), "baseline.json")))
    p.add_argument("--no-baseline", action="store_true", help="skip the change report")
    p.add_argument("--accept", action="store_true", help="record the current state as the new baseline")
    p.add_argument("--ignore-file", default=os.path.join(config_dir(), "ignore"),
                   help="lines of 'RULE_ID path-glob' to suppress (default: %(default)s)")
    p.add_argument("--max-size", type=float, default=1.0, help="MB; larger files are hashed but not read")
    p.add_argument("--include-deps", action="store_true", help="also scan node_modules")
    p.add_argument("--list-rules", action="store_true", help="list the rules and exit")
    p.add_argument("--version", action="version", version=VERSION)
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    if args.list_rules:
        for r in RULES:
            print(f"{r.id}  {r.severity:6}  {r.message}")
        for rid, (sev, _, msg) in EXTRA_RULES.items():
            print(f"{rid}  {sev:6}  {msg}")
        return 0
    projects = args.project or ([] if args.no_cwd or args.paths else [os.getcwd()])
    sc = scan(args.paths or None, projects, include_deps=args.include_deps, max_size=int(args.max_size * 1e6))

    ignores = load_ignores(args.ignore_file)
    kept = [f for f in sc.findings if not is_ignored(f, ignores)]
    suppressed = len(sc.findings) - len(kept)
    visible = [f for f in kept if RANK[f.severity] >= RANK[args.min_severity]]
    hidden = len(kept) - len(visible)

    changes = None
    if not args.no_baseline and (args.baseline or not args.paths):
        bpath = args.baseline or os.path.join(state_dir(), "baseline.json")
        entries = sc.baseline_entries()
        old = load_baseline(bpath)
        try:
            if old is None:
                save_baseline(bpath, entries)
                changes = {"created": True, "count": len(entries), "path": bpath}
            else:
                changes = diff_baseline(old["entries"], entries)
                changes["since"] = old.get("created")
                if args.accept:
                    save_baseline(bpath, entries)
                    changes["accepted"] = True
        except OSError as e:
            sc.notes.append(f"cannot write baseline {display(bpath)}: {e.strerror}")

    if args.json:
        rows = [{**asdict(f), "path": display(f.path)} for f in visible]
        print(json.dumps({"version": VERSION, "files_read": sc.files_read, "findings": rows,
                          "hidden": hidden, "suppressed": suppressed, "inventory": sc.inventory,
                          "changes": changes, "notes": sc.notes}, indent=1, ensure_ascii=False))
    else:
        print(render_text(sc, visible, hidden, suppressed, changes, args.min_severity))
    if any(f.severity == "high" for f in visible):
        return 2
    return 1 if any(f.severity == "medium" for f in visible) else 0


if __name__ == "__main__":
    sys.exit(main())

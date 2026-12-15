"""Detection rules. Tune the thresholds to match your environment."""
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from urllib.parse import unquote_plus

SEVERITY = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

SIGNATURES = {
    "SQL injection": r"union(\s|/\*\*/)+(all\s+)?select|'\s*or\s+'?\d+'?\s*=\s*'?\d+|sleep\(\d+\)|information_schema",
    "Cross-site scripting": r"<script|javascript:|onerror\s*=|onload\s*=",
    "Path traversal": r"\.\./|\.\.\\|/etc/passwd",
    "Command injection / RCE": r"\$\{jndi:|[;|]\s*(cat|wget|curl|whoami|uname|id)(?![=\w])",
    "Sensitive file probe": r"/\.env\b|/\.git/|/\.aws/|wp-config\.php|/phpmyadmin",
}
SIGNATURES = {k: re.compile(v, re.I) for k, v in SIGNATURES.items()}
SCANNERS = re.compile(r"sqlmap|nikto|nmap|masscan|gobuster|dirbuster|wpscan|nuclei", re.I)


@dataclass
class Finding:
    severity: str
    type: str
    ip: str
    count: int
    first: datetime
    last: datetime
    detail: str
    location: str = ""


def _burst(events, threshold, window):
    """True if `threshold` events fall inside any `window` (events sorted)."""
    return any(events[i + threshold - 1].time - events[i].time <= window
               for i in range(len(events) - threshold + 1))


def _finding(severity, kind, events, detail):
    return Finding(severity, kind, events[0].ip, len(events),
                   events[0].time, events[-1].time, detail)


def detect(events, threshold=5, window_minutes=5):
    window = timedelta(minutes=window_minutes)
    by_ip = defaultdict(list)
    for e in sorted(events, key=lambda e: e.time):
        by_ip[e.ip].append(e)

    findings = []
    for group in by_ip.values():
        fails = [e for e in group if e.kind == "ssh_fail"]
        if _burst(fails, threshold, window):
            findings.append(_finding("HIGH", "SSH brute force", fails,
                                     f"{len(fails)} failed logins"))

        for ok in (e for e in group if e.kind == "ssh_ok"):
            before = [f for f in fails
                      if timedelta(0) <= ok.time - f.time <= timedelta(hours=1)]
            if len(before) >= threshold:
                findings.append(_finding(
                    "CRITICAL", "Login after brute force", before + [ok],
                    f"'{ok.user}' logged in after {len(before)} failures"))

        tried = [e for e in group if e.kind in ("ssh_fail", "ssh_invalid")]
        users = sorted({e.user for e in tried})
        if len(users) >= threshold:
            findings.append(_finding("MEDIUM", "Username enumeration", tried,
                                     "tried: " + ", ".join(users[:8])))

        web = [e for e in group if e.kind == "web"]
        hits = defaultdict(list)
        for e in web:
            url = unquote_plus(unquote_plus(e.path))
            text = f"{url} {e.agent}"
            for name, rule in SIGNATURES.items():
                if rule.search(text if "jndi" in text.lower() else url):
                    hits[name].append(e)
            if SCANNERS.search(e.agent):
                hits["Scanner user agent"].append(e)
        for name, matched in hits.items():
            ok = [e for e in matched if 200 <= e.status < 300]
            sample = (ok or matched)[0]
            note = f"{len(ok)} got a 2xx, check these" if ok else "no 2xx responses"
            extra = sample.agent if name == "Scanner user agent" else sample.path
            findings.append(_finding("HIGH" if ok else "MEDIUM", name, matched,
                                     f"{note}; e.g. {extra[:120]}"))

        missing = [e for e in web if e.status == 404]
        if _burst(missing, threshold * 4, timedelta(minutes=1)):
            findings.append(_finding("MEDIUM", "Directory scanning", missing,
                                     f"{len(missing)} not-found responses"))

        denied = [e for e in web if e.status in (401, 403)]
        if _burst(denied, threshold * 2, window):
            findings.append(_finding("MEDIUM", "Web auth brute force", denied,
                                     f"{len(denied)} 401/403 responses"))

    return sorted(findings, key=lambda f: (SEVERITY[f.severity], -f.count))


# gta 6 got released im gonna ditch this to play it lol


# COPYRIGHT SOBHAN K 2026

# THIS CODE IS PROTECTED BY THE GNU GENERAL PUBLIC LICENSE v3.0

# IF YOU USE/COPY THIS CODE YOU MUST INCLUDE CREDIT, MAKE YOUR CODE PUBLIC, AND INCLUDE THIS COPYRIGHT NOTICE.
# stealing is bad
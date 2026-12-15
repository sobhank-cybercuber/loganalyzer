import gzip
import re
from dataclasses import dataclass
from datetime import datetime


@dataclass
class Event:
    time: datetime
    ip: str
    kind: str          # ssh_fail, ssh_invalid, ssh_ok, web
    user: str = ""
    method: str = ""
    path: str = ""
    status: int = 0
    agent: str = ""


SSH = re.compile(
    r"^(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d|[A-Z][a-z]{2} +\d+ \d\d:\d\d:\d\d)"
    r"\S* +\S+ +sshd(?:-session)?(?:\[\d+\])?: (?P<msg>.*)$")
REPEAT = re.compile(r"message repeated (\d+) times: \[ ?(.*)\]$")
# Greedy (.*) takes the LAST "from", so a crafted username can't fake the IP
SSH_RULES = [
    ("ssh_fail", re.compile(r"Failed (?:password|keyboard-interactive/pam) for (?:invalid user )?(.*) from (\S+) port \d+")),
    ("ssh_ok", re.compile(r"Accepted \S+ for (.*) from (\S+) port \d+")),
    ("ssh_invalid", re.compile(r"Invalid user (.*) from (\S+)")),
]
WEB = re.compile(
    r'^(\S+) \S+ (\S+) \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) \S+'
    r'(?: "(?:[^"\\]|\\.)*" "((?:[^"\\]|\\.)*)")?')


def _syslog_time(ts):
    if "T" in ts:
        return datetime.fromisoformat(ts)
    # Classic syslog has no year so assume its from the current year, unless for some reason you got this thingy magicky from the future
    now = datetime.now()
    t = datetime.strptime(f"{now.year} {ts}", "%Y %b %d %H:%M:%S")
    return t.replace(year=now.year - 1) if t > now else t


def parse_line(line):
    try:
        if m := SSH.match(line):
            msg, count = m["msg"], 1
            if r := REPEAT.match(msg):
                count, msg = int(r[1]), r[2]
            for kind, rule in SSH_RULES:
                if hit := rule.match(msg):
                    event = Event(_syslog_time(m["ts"]), hit[2], kind, user=hit[1])
                    return [event] * count
        elif m := WEB.match(line):
            ip, user, ts, request, status, agent = m.groups()
            parts = request.split(" ")
            method = parts[0] if len(parts) > 1 else ""
            if len(parts) > 2:
                path = " ".join(parts[1:-1])
            else:
                path = parts[-1]
            t = datetime.strptime(ts, "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)
            return [Event(t, ip, "web", "" if user == "-" else user,
                          method, path, int(status), agent or "")]
    except ValueError:
        pass
    return []


def parse_file(path):
    opener = gzip.open if str(path).endswith(".gz") else open
    events, total, skipped = [], 0, 0
    with opener(path, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            total += 1
            found = parse_line(line.rstrip("\r\n"))
            events.extend(found)
            skipped += not found
    return events, total, skipped

# god help me


# COPYRIGHT SOBHAN K 2026

# THIS CODE IS PROTECTED BY THE GNU GENERAL PUBLIC LICENSE v3.0

# IF YOU USE/COPY THIS CODE YOU MUST INCLUDE CREDIT, MAKE YOUR CODE PUBLIC, AND INCLUDE THIS COPYRIGHT NOTICE.
# stealing is bad
# code to save logs as .html, .css, .json or .txt

import csv
import html
import json
from dataclasses import asdict

FIELDS = ["severity", "type", "ip", "location", "count", "first", "last", "detail"]
FORMATS = ("html", "json", "csv", "txt")


def _clean(value):
    # Strips terminal escape codes and other control characters
    return "".join(c if c.isprintable() else "?" for c in str(value))


def _rows(findings):
    return [{k: _clean(asdict(f)[k]) for k in FIELDS} for f in findings]


def _text(rows):
    if not rows:
        return "No findings.\n"
    out = [f"{len(rows)} finding(s):\n"]
    for r in rows:
        out.append(f"[{r['severity']}] {r['type']} from {r['ip']} ({r['location']})\n"
                   f"    {r['count']} events, {r['first']} to {r['last']}\n"
                   f"    {r['detail']}\n")
    return "\n".join(out)


def print_report(findings):
    print("\n" + _text(_rows(findings)))


def save_report(findings, path):
    rows = _rows(findings)
    ext = path.lower().rsplit(".", 1)[-1]
    if ext not in FORMATS:
        raise SystemExit("--out must end in .html, .json, .csv or .txt")
    with open(path, "w", encoding="utf-8", newline="") as f:
        if ext == "json":
            json.dump(rows, f, indent=2)
        elif ext == "txt":
            f.write(_text(rows))
        elif ext == "csv":
            writer = csv.DictWriter(f, FIELDS)
            writer.writeheader()
            for r in rows:  # block spreadsheet formula injection
                writer.writerow({k: "'" + v if v.startswith(("=", "+", "-", "@")) else v
                                 for k, v in r.items()})
        else:
            head = "".join(f"<th>{k}</th>" for k in FIELDS)
            body = "".join(
                "<tr>" + "".join(f"<td>{html.escape(r[k])}</td>" for k in FIELDS) + "</tr>"
                for r in rows)
            f.write("<!doctype html><meta charset='utf-8'><title>Log report</title>"
                    "<style>body{font-family:sans-serif}table{border-collapse:collapse}"
                    "td,th{border:1px solid #999;padding:6px;text-align:left}</style>"
                    f"<h1>Log analysis report</h1><table><tr>{head}</tr>{body}</table>")

# COPYRIGHT SOBHAN K 2026

# THIS CODE IS PROTECTED BY THE GNU GENERAL PUBLIC LICENSE v3.0

# IF YOU USE/COPY THIS CODE YOU MUST INCLUDE CREDIT, MAKE YOUR CODE PUBLIC, AND INCLUDE THIS COPYRIGHT NOTICE.
# stealing is bad
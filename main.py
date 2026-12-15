import argparse
import ipaddress

from detector import detect
from geoip import GeoIP
from parser import parse_file
from reportgen import print_report, save_report


def allowed(ip, networks):
    try:
        return any(ipaddress.ip_address(ip) in n for n in networks)
    except ValueError:
        return False


def main():
    ap = argparse.ArgumentParser(description="Find attacks in SSH and web logs.")
    ap.add_argument("logs", nargs="+", help="log files (.gz is fine)")
    ap.add_argument("--geoip", help="path to a GeoLite2 .mmdb file")
    ap.add_argument("--out", help="save report as .html, .json or .csv")
    ap.add_argument("--threshold", type=int, default=5, help="default: 5")
    ap.add_argument("--window", type=int, default=5, help="minutes, default: 5")
    ap.add_argument("--ignore", action="append", default=[],
                    help="trusted IP or CIDR, repeatable")
    args = ap.parse_args()
    if args.threshold < 1:
        ap.error("--threshold must be at least 1")

    events = []
    for path in args.logs:
        try:
            found, total, skipped = parse_file(path)
        except OSError as err:
            ap.error(f"cannot read {path}: {err}")
        print(f"{path}: {total} lines, {total - skipped} parsed, {skipped} skipped")
        events += found

    networks = [ipaddress.ip_network(n, strict=False) for n in args.ignore]
    events = [e for e in events if not allowed(e.ip, networks)]

    findings = detect(events, args.threshold, args.window)
    geo = GeoIP(args.geoip)
    for f in findings:
        f.location = geo.lookup(f.ip)

    print_report(findings)
    if args.out:
        save_report(findings, args.out)
        print(f"Saved {args.out}")


if __name__ == "__main__":
    main()
# COPYRIGHT SOBHAN K 2026

# THIS CODE IS PROTECTED BY THE GNU GENERAL PUBLIC LICENSE v3.0

# IF YOU USE/COPY THIS CODE YOU MUST INCLUDE CREDIT, MAKE YOUR CODE PUBLIC, AND INCLUDE THIS COPYRIGHT NOTICE.
# stealing is bad
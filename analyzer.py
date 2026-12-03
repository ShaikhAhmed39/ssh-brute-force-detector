"""
SSH Brute Force Detector
------------------------
Reads an SSH auth log, finds failed login attempts, and flags IP addresses
that look like brute-force attacks.

Usage:
    python analyzer.py                 (uses auth.log in this folder)
    python analyzer.py path/to/auth.log
"""

import re
import sys
import csv
from datetime import datetime, timedelta

# ---------- Settings (change these as you like) ----------
LOG_FILE = "auth.log"
REPORT_FILE = "report.csv"
MAX_FAILS = 5            # this many failed logins...
WINDOW_MINUTES = 5       # ...inside this many minutes = brute force
SLOW_ATTACK_TOTAL = 5    # this many failures in total = slow attack
LOG_YEAR = 2026          # auth.log lines do not contain the year

# ---------- Patterns to find in each log line ----------
# Example line:
# Dec  3 10:15:01 server sshd[1234]: Failed password for root from 203.0.113.45 port 52344 ssh2
TIME_PATTERN = re.compile(r"^(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})")
FAILED_PATTERN = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)")
ACCEPTED_PATTERN = re.compile(r"Accepted password for (\S+) from (\d+\.\d+\.\d+\.\d+)")


def get_time(line):
    """Pull the timestamp out of a log line and turn it into a datetime."""
    match = TIME_PATTERN.match(line)
    if not match:
        return None
    text = match.group(1)
    return datetime.strptime(f"{LOG_YEAR} {text}", "%Y %b %d %H:%M:%S")


def read_log(path):
    """Read the log and collect failed and successful logins per IP."""
    failed = {}      # ip -> list of (time, username)
    accepted = {}    # ip -> list of (time, username)

    with open(path) as f:
        for line in f:
            when = get_time(line)
            if when is None:
                continue

            fail = FAILED_PATTERN.search(line)
            if fail:
                user, ip = fail.group(1), fail.group(2)
                failed.setdefault(ip, []).append((when, user))
                continue

            ok = ACCEPTED_PATTERN.search(line)
            if ok:
                user, ip = ok.group(1), ok.group(2)
                accepted.setdefault(ip, []).append((when, user))

    return failed, accepted


def fastest_burst(times):
    """Return the most failures that happened inside one time window."""
    window = timedelta(minutes=WINDOW_MINUTES)
    times = sorted(times)
    best = 0
    start = 0
    for end in range(len(times)):
        while times[end] - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def analyze(failed, accepted):
    """Check every IP and decide if it looks suspicious."""
    results = []

    for ip, attempts in failed.items():
        times = [t for t, _ in attempts]
        users = {u for _, u in attempts}
        burst = fastest_burst(times)

        if burst >= MAX_FAILS:
            status = "BRUTE FORCE"
        elif len(attempts) >= SLOW_ATTACK_TOTAL:
            status = "SLOW ATTACK"
        else:
            status = "ok"

        # Did a suspicious IP get in after failing? That is the dangerous case.
        # (A normal user who mistyped a password once is not an alert.)
        last_fail = max(times)
        got_in = False
        if status != "ok":
            got_in = any(t > last_fail for t, _ in accepted.get(ip, []))

        results.append({
            "ip": ip,
            "failed_logins": len(attempts),
            "max_in_window": burst,
            "usernames_tried": len(users),
            "first_seen": min(times).strftime("%H:%M:%S"),
            "last_seen": last_fail.strftime("%H:%M:%S"),
            "status": status,
            "login_after_failures": "YES" if got_in else "no",
        })

    # Worst offenders first
    results.sort(key=lambda r: r["failed_logins"], reverse=True)
    return results


def print_report(results):
    print("=" * 78)
    print(" SSH LOG ANALYSIS REPORT")
    print("=" * 78)
    print(f" Rule: {MAX_FAILS}+ failures within {WINDOW_MINUTES} minutes = brute force")
    print(f"       {SLOW_ATTACK_TOTAL}+ failures in total = slow attack")
    print("-" * 78)
    print(f"{'IP':<16}{'FAILS':<7}{'BURST':<7}{'USERS':<7}{'STATUS':<13}{'LOGIN AFTER FAILS'}")
    print("-" * 78)
    for r in results:
        print(f"{r['ip']:<16}{r['failed_logins']:<7}{r['max_in_window']:<7}"
              f"{r['usernames_tried']:<7}{r['status']:<13}{r['login_after_failures']}")
    print("-" * 78)

    for r in results:
        if r["status"] != "ok":
            print(f"[ALERT] {r['ip']} - {r['status']}: {r['failed_logins']} failed logins "
                  f"between {r['first_seen']} and {r['last_seen']}, "
                  f"usernames tried: {r['usernames_tried']}")
        if r["login_after_failures"] == "YES":
            print(f"[CRITICAL] {r['ip']} logged in successfully AFTER failing - "
                  f"account may be compromised. Investigate now!")
    print()


def save_csv(results, path):
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(results[0].keys()))
        writer.writeheader()
        writer.writerows(results)
    print(f"Report saved to {path}")


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else LOG_FILE

    try:
        failed, accepted = read_log(path)
    except FileNotFoundError:
        print(f"Could not find log file: {path}")
        return

    if not failed:
        print("No failed logins found. Nothing to report.")
        return

    results = analyze(failed, accepted)
    print_report(results)
    save_csv(results, REPORT_FILE)


if __name__ == "__main__":
    main()
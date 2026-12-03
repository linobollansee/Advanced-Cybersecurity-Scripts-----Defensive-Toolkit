# Advanced Cybersecurity Scripts --- Defensive Toolkit

> **Scope and safety:** This collection focuses on defensive security
> engineering, detection, auditing, and incident response. Run it only
> on systems, files, logs, and domains you own or are explicitly
> authorized to assess. The scripts do not exploit vulnerabilities,
> steal credentials, evade monitoring, or disrupt services. Test in a
> lab before operational use.

## Contents

1.  [Authentication log threat
    detector](#1-authentication-log-threat-detector)
2.  [File integrity monitoring with
    SHA-256](#2-file-integrity-monitoring-with-sha-256)
3.  [TLS certificate and configuration
    auditor](#3-tls-certificate-and-configuration-auditor)
4.  [HTTP security-header auditor](#4-http-security-header-auditor)
5.  [How to operationalize the
    toolkit](#5-how-to-operationalize-the-toolkit)

------------------------------------------------------------------------

## 1. Authentication log threat detector

**Purpose:** Parse Linux-style SSH authentication logs, identify
repeated failed logins, successful logins following failures, and
unusual activity by source IP.

**Why it is useful:** Password spraying and brute-force attempts often
create clusters of failed authentication events. A successful login
after a burst of failures deserves investigation, but is not proof of
compromise.

**Requirements:** Python 3.10+; no third-party packages.

Save as `auth_log_detector.py`.

``` python
#!/usr/bin/env python3
"""Defensive SSH authentication log analyzer."""

from __future__ import annotations

import argparse
import collections
import json
import re
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional

FAILED = re.compile(
    r"(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) "
    r"(?P<time>\d{2}:\d{2}:\d{2}).*?"
    r"Failed password for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F:.]+)"
)
ACCEPTED = re.compile(
    r"(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) "
    r"(?P<time>\d{2}:\d{2}:\d{2}).*?"
    r"Accepted \S+ for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)"
)

MONTHS = {name: number for number, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1
)}

@dataclass
class Event:
    timestamp: str
    kind: str
    username: str
    source_ip: str

def parse_timestamp(month: str, day: str, clock: str, year: int) -> str:
    """Convert syslog's year-less timestamp using the supplied year."""
    dt = datetime.strptime(
        f"{year} {MONTHS[month]} {int(day)} {clock}",
        "%Y %m %d %H:%M:%S"
    )
    return dt.isoformat()

def parse_line(line: str, year: int) -> Optional[Event]:
    for pattern, kind in ((FAILED, "failure"), (ACCEPTED, "success")):
        match = pattern.search(line)
        if match:
            fields = match.groupdict()
            try:
                timestamp = parse_timestamp(
                    fields["month"], fields["day"], fields["time"], year
                )
            except (KeyError, ValueError):
                return None
            return Event(timestamp, kind, fields["user"], fields["ip"])
    return None

def analyze(events: list[Event], threshold: int, window_minutes: int) -> dict:
    failures_by_ip = collections.defaultdict(list)
    failures_by_account = collections.defaultdict(int)
    successes_by_ip = collections.defaultdict(list)

    for event in events:
        if event.kind == "failure":
            failures_by_ip[event.source_ip].append(event)
            failures_by_account[event.username] += 1
        else:
            successes_by_ip[event.source_ip].append(event)

    alerts = []
    for ip, failures in failures_by_ip.items():
        failures.sort(key=lambda e: e.timestamp)
        # Sliding window avoids flagging a source solely for activity spread
        # across a long period.
        left = 0
        longest_burst = 0
        for right, event in enumerate(failures):
            current = datetime.fromisoformat(event.timestamp)
            while left <= right:
                earlier = datetime.fromisoformat(failures[left].timestamp)
                if (current - earlier).total_seconds() <= window_minutes * 60:
                    break
                left += 1
            longest_burst = max(longest_burst, right - left + 1)

        if longest_burst >= threshold:
            alerts.append({
                "type": "possible_brute_force",
                "source_ip": ip,
                "failed_attempts_in_window": longest_burst,
                "window_minutes": window_minutes,
                "severity": "high" if longest_burst >= threshold * 2 else "medium"
            })

        if successes_by_ip.get(ip):
            alerts.append({
                "type": "source_has_both_failed_and_successful_logins",
                "source_ip": ip,
                "failed_attempts": len(failures),
                "successful_logins": len(successes_by_ip[ip]),
                "severity": "investigate"
            })

    return {
        "event_count": len(events),
        "failed_attempts_by_account": dict(failures_by_account),
        "alerts": alerts
    }

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logfile", type=Path)
    parser.add_argument("--year", type=int, default=datetime.now().year)
    parser.add_argument("--threshold", type=int, default=8)
    parser.add_argument("--window-minutes", type=int, default=10)
    parser.add_argument("--json-out", type=Path, default=Path("auth_report.json"))
    args = parser.parse_args()

    events = []
    with args.logfile.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            event = parse_line(line, args.year)
            if event:
                events.append(event)

    report = analyze(events, args.threshold, args.window_minutes)
    args.json_out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))

if __name__ == "__main__":
    main()
```

**Run it:**

``` bash
python3 auth_log_detector.py /var/log/auth.log --threshold 8 --window-minutes 10
```

**How it works:**

-   Uses regular expressions to extract SSH failures and accepted
    logins.
-   Groups events by source IP and account name.
-   Uses a sliding time window to detect concentrated failures.
-   Flags IPs that have both failures and successes for manual review.
-   Writes a JSON report for ingestion into a SIEM or later analysis.

**Limitations:** Syslog timestamps do not include a year or timezone.
Supply the correct year, and normalize timestamps before comparing logs
from different hosts. NAT, VPNs, shared jump hosts, and vulnerability
scanners can produce false positives. Correlate with identity-provider,
endpoint, and network telemetry.

------------------------------------------------------------------------

## 2. File integrity monitoring with SHA-256

**Purpose:** Create a baseline of file hashes and later identify added,
removed, or modified files in a directory tree.

**Why it is useful:** Unexpected changes to application binaries,
configuration files, startup scripts, or sensitive directories can
indicate tampering. Hash monitoring is a basic but valuable
host-detection control.

**Requirements:** Python 3.10+; no third-party packages.

Save as `integrity_monitor.py`.

``` python
#!/usr/bin/env python3
"""Create or verify a SHA-256 file-integrity baseline."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
from pathlib import Path

CHUNK_SIZE = 1024 * 1024

def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()

def inventory(root: Path) -> dict[str, dict]:
    root = root.resolve()
    result = {}

    for current, dirs, files in os.walk(root, followlinks=False):
        # Avoid traversing symlinked directories.
        dirs[:] = [
            name for name in dirs
            if not (Path(current) / name).is_symlink()
        ]

        for name in files:
            path = Path(current) / name
            try:
                metadata = path.lstat()
                if not stat.S_ISREG(metadata.st_mode):
                    continue
                relative = str(path.relative_to(root))
                result[relative] = {
                    "sha256": sha256_file(path),
                    "size": metadata.st_size,
                    "mode": oct(stat.S_IMODE(metadata.st_mode))
                }
            except (OSError, PermissionError) as exc:
                result[str(path.relative_to(root))] = {
                    "error": type(exc).__name__
                }

    return result

def compare(old: dict, new: dict) -> dict:
    old_paths, new_paths = set(old), set(new)
    added = sorted(new_paths - old_paths)
    removed = sorted(old_paths - new_paths)
    changed = []

    for path in sorted(old_paths & new_paths):
        if old[path] != new[path]:
            changed.append({
                "path": path,
                "before": old[path],
                "after": new[path]
            })

    return {"added": added, "removed": removed, "changed": changed}

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    create = sub.add_parser("baseline")
    create.add_argument("directory", type=Path)
    create.add_argument("--output", type=Path, default=Path("baseline.json"))

    verify = sub.add_parser("verify")
    verify.add_argument("directory", type=Path)
    verify.add_argument("--baseline", type=Path, default=Path("baseline.json"))

    args = parser.parse_args()

    if args.command == "baseline":
        data = inventory(args.directory)
        args.output.write_text(json.dumps(data, indent=2), encoding="utf-8")
        print(f"Baseline saved: {len(data)} entries")
    else:
        baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
        current = inventory(args.directory)
        report = compare(baseline, current)
        print(json.dumps(report, indent=2))

        if any(report.values()):
            raise SystemExit(2)

if __name__ == "__main__":
    main()
```

**Run it:**

``` bash
# Create a baseline
python3 integrity_monitor.py baseline ./important-config --output baseline.json

# Check for changes later
python3 integrity_monitor.py verify ./important-config --baseline baseline.json
```

**How it works:**

-   Walks a directory tree without following symlinked directories.
-   Computes SHA-256 in chunks, so large files do not need to be loaded
    into memory.
-   Records file size and permission bits alongside the hash.
-   Compares current state with a previously created baseline.
-   Returns exit code `2` if changes are found, making it suitable for
    scheduled checks.

**Hardening recommendations:** Store the baseline somewhere the
monitored account cannot modify, ideally in a signed or
access-controlled central location. A local attacker who can alter both
files and baseline can conceal tampering. For production, add
authenticated baseline signing, alert delivery, exclusions, and a policy
for transient files.

------------------------------------------------------------------------

## 3. TLS certificate and configuration auditor

**Purpose:** Inspect a TLS endpoint's presented certificate, validate
its hostname and trust chain using the local certificate store, and
report certificate expiry.

**Why it is useful:** Expired, mismatched, or untrusted certificates can
cause outages and expose users to interception risks.

**Requirements:** Python 3.10+; no third-party packages.

Save as `tls_auditor.py`.

``` python
#!/usr/bin/env python3
"""Audit the TLS certificate presented by an authorized host."""

from __future__ import annotations

import argparse
import socket
import ssl
from datetime import datetime, timezone

def audit(host: str, port: int, timeout: float) -> dict:
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED

    result = {
        "host": host,
        "port": port,
        "verified": False
    }

    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert()
                expiry = datetime.strptime(
                    cert["notAfter"], "%b %d %H:%M:%S %Y %Z"
                ).replace(tzinfo=timezone.utc)
                now = datetime.now(timezone.utc)

                result.update({
                    "verified": True,
                    "tls_version": tls.version(),
                    "cipher": tls.cipher()[0] if tls.cipher() else None,
                    "subject": cert.get("subject"),
                    "issuer": cert.get("issuer"),
                    "expires_utc": expiry.isoformat(),
                    "days_until_expiry": (expiry - now).days,
                    "certificate_expired": expiry <= now
                })
    except (OSError, ssl.SSLError, KeyError, ValueError) as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"

    return result

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", help="Hostname you are authorized to assess")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--warn-days", type=int, default=30)
    args = parser.parse_args()

    report = audit(args.host, args.port, args.timeout)
    print(report)

    if not report["verified"]:
        raise SystemExit(2)
    if report.get("days_until_expiry", 99999) <= args.warn_days:
        raise SystemExit(1)

if __name__ == "__main__":
    main()
```

**Run it against an authorized service:**

``` bash
python3 tls_auditor.py example.internal --port 443 --warn-days 30
```

**How it works:**

-   Creates a default TLS client context using the operating system's
    trusted certificate authorities.
-   Requires certificate verification and hostname validation.
-   Uses SNI (`server_hostname`) so virtual-hosted services present the
    intended certificate.
-   Reports negotiated TLS version, cipher, issuer, subject, and expiry.
-   Uses exit codes to distinguish verification failure (`2`) from an
    approaching expiry (`1`).

**Limitations:** This checks the certificate presented to this client
and the local trust store. It is not a full TLS configuration assessment
and does not enumerate every protocol, cipher, or certificate-chain
deployment issue. Avoid disabling verification in production checks.

------------------------------------------------------------------------

## 4. HTTP security-header auditor

**Purpose:** Request a URL and report whether several important browser
security headers are present.

**Why it is useful:** Headers such as Content-Security-Policy and
Strict-Transport-Security help reduce the impact of common web attacks
when configured correctly.

**Requirements:** Python 3.10+; no third-party packages.

Save as `header_auditor.py`.

``` python
#!/usr/bin/env python3
"""Inspect security headers on a web application you are authorized to test."""

from __future__ import annotations

import argparse
import urllib.error
import urllib.request

RECOMMENDED = {
    "content-security-policy":
        "Define a restrictive policy appropriate to the application.",
    "strict-transport-security":
        "Enable HSTS only after confirming HTTPS works across the domain.",
    "x-content-type-options":
        "Usually set to nosniff.",
    "referrer-policy":
        "Choose a policy that limits unnecessary referrer disclosure.",
    "permissions-policy":
        "Disable browser features the application does not need."
}

def inspect(url: str, timeout: float) -> dict:
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "DefensiveHeaderAudit/1.0"},
        method="GET"
    )

    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            headers = {
                key.lower(): value for key, value in response.headers.items()
            }
            return {
                "url": response.geturl(),
                "status": response.status,
                "headers": {
                    name: headers.get(name) for name in RECOMMENDED
                },
                "missing": [
                    name for name in RECOMMENDED if name not in headers
                ],
                "recommendations": {
                    name: RECOMMENDED[name]
                    for name in RECOMMENDED if name not in headers
                }
            }
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        return {"url": url, "error": f"{type(exc).__name__}: {exc}"}

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="Authorized HTTPS URL")
    parser.add_argument("--timeout", type=float, default=8.0)
    args = parser.parse_args()

    if not args.url.lower().startswith("https://"):
        parser.error("Use an HTTPS URL for this audit.")

    report = inspect(args.url, args.timeout)
    print(report)

    if report.get("error"):
        raise SystemExit(2)
    if report["missing"]:
        raise SystemExit(1)

if __name__ == "__main__":
    main()
```

**Run it:**

``` bash
python3 header_auditor.py https://app.example.internal
```

**How it works:**

-   Sends one ordinary HTTP GET request; it does not crawl or fuzz the
    application.
-   Follows normal URL handling provided by Python's standard library.
-   Checks for five common security headers.
-   Prints missing headers and high-level recommendations.

**Important nuance:** A header's presence does not prove it is
configured safely. For example, a Content-Security-Policy containing
`unsafe-inline` may provide weaker protection than intended. Review
values against the application's architecture and test changes before
deployment.

------------------------------------------------------------------------

## 5. How to operationalize the toolkit

### Suggested workflow

1.  **Start in a lab.** Use sample logs and a disposable test directory
    before pointing tools at production systems.
2.  **Establish ownership and scope.** Record which hosts, directories,
    and domains are approved for assessment.
3.  **Protect outputs.** Reports can contain usernames, IP addresses,
    paths, and infrastructure details. Restrict access and retention.
4.  **Schedule carefully.** Run read-only checks at a sensible interval
    and avoid creating unnecessary load.
5.  **Centralize alerts.** Send structured JSON results to a SIEM or
    monitoring platform using an authenticated transport.
6.  **Tune detections.** Establish normal baselines and document
    exceptions rather than blindly suppressing alerts.
7.  **Preserve evidence.** Keep original logs, timestamps, hashes, and
    tool versions for incident investigations.

### Practical next-level improvements

-   Add unit tests for malformed log lines, IPv4/IPv6 addresses,
    timestamp boundaries, and file permission errors.
-   Emit JSON Lines for streaming ingestion.
-   Sign integrity baselines and verify signatures before comparison.
-   Add structured logging and explicit severity taxonomies.
-   Run the tools with least privilege and read-only access wherever
    possible.
-   Pin dependencies if third-party packages are introduced later, and
    scan those dependencies.
-   Integrate alerts with an incident-response playbook that includes
    validation, containment, eradication, and recovery.

### Safe test data

For the authentication detector, create a small text file containing
representative lines such as:

``` text
Dec  3 03:10:01 server sshd[1001]: Failed password for admin from 192.0.2.10 port 50000 ssh2
Dec  3 03:10:02 server sshd[1002]: Failed password for invalid user guest from 192.0.2.10 port 50001 ssh2
Dec  3 03:10:03 server sshd[1003]: Accepted publickey for operator from 192.0.2.10 port 50002 ssh2
```

The `192.0.2.0/24` range is reserved for documentation and is suitable
for examples; it is not a real public target.

------------------------------------------------------------------------

## Disclaimer

These examples are educational defensive tools, not a substitute for a
formal security assessment. Validate results, obtain authorization, and
adapt thresholds and policies to your environment before relying on
them.

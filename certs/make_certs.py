"""Generate a self-signed development certificate with explicit SANs.

Examples:
    python certs/make_certs.py
    python certs/make_certs.py --ip 192.168.1.50 --dns relay-lab.local

Requires the OpenSSL CLI. Never use this development certificate in
production; Relay clients pin it as the only trusted CA for the lab demo.
"""

import argparse
import ipaddress
import pathlib
import re
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).parent
_DNS_RE = re.compile(
    r"^(?=.{1,253}\.?$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?$"
)


def resolve_openssl() -> str:
    """Return OpenSSL from PATH or a well-known Git for Windows install."""
    executable = shutil.which("openssl")
    if executable:
        return executable

    if sys.platform == "win32":
        candidates = (
            pathlib.Path(r"C:\Program Files\Git\mingw64\bin\openssl.exe"),
            pathlib.Path(r"C:\Program Files\Git\usr\bin\openssl.exe"),
            pathlib.Path(r"C:\Program Files (x86)\Git\mingw64\bin\openssl.exe"),
            pathlib.Path.home() / "AppData/Local/Programs/Git/mingw64/bin/openssl.exe",
        )
        for candidate in candidates:
            if candidate.is_file():
                return str(candidate)

    raise SystemExit(
        "OpenSSL not found. Add openssl to PATH or install Git for Windows "
        "(Windows), or OpenSSL via your system package manager."
    )


def subject_alt_name(dns_names: list[str], ip_addresses: list[str]) -> str:
    """Validate and format OpenSSL subjectAltName entries."""
    entries = []
    for dns_name in dict.fromkeys(dns_names):
        if not _DNS_RE.fullmatch(dns_name):
            raise ValueError(f"invalid DNS name: {dns_name!r}")
        entries.append(f"DNS:{dns_name.rstrip('.')}")
    for address in dict.fromkeys(ip_addresses):
        try:
            normalized = ipaddress.ip_address(address)
        except ValueError as exc:
            raise ValueError(f"invalid IP address: {address!r}") from exc
        entries.append(f"IP:{normalized}")
    if not entries:
        raise ValueError("at least one --dns or --ip value is required")
    return ",".join(entries)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate Relay's self-signed development certificate"
    )
    parser.add_argument("--dns", action="append", default=["localhost"])
    parser.add_argument("--ip", action="append", default=["127.0.0.1"])
    parser.add_argument("--days", type=int, default=365)
    args = parser.parse_args()
    if not 1 <= args.days <= 825:
        parser.error("--days must be between 1 and 825")
    try:
        san = subject_alt_name(args.dns, args.ip)
    except ValueError as exc:
        parser.error(str(exc))
    common_name = args.dns[-1] if args.dns else args.ip[-1]

    subprocess.run([
        resolve_openssl(), "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", str(HERE / "dev.key"), "-out", str(HERE / "dev.crt"),
        "-days", str(args.days), "-nodes", "-subj", f"/CN={common_name}",
        "-addext", f"subjectAltName={san}",
    ], check=True)
    print(f"wrote certs/dev.key and certs/dev.crt with SANs: {san}")


if __name__ == "__main__":
    main()

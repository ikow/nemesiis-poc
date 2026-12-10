#!/usr/bin/env python3
"""Passive network fingerprinting for classic ASP.NET exposed through IIS.

This scanner does not send the NemesIIS payload and cannot determine whether a
host has installed the OS-specific security update for CVE-2026-142748.
"""

import argparse
import ipaddress
import json
import re
import socket
import ssl
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

DEFAULT_PORTS = [80, 443, 8080, 8443, 8530, 8531]
HTTPS_PORTS = {443, 8443, 8531}
ASPNET_HEADER = "X-AspNet-Version"
ASPNET_PATTERN = re.compile(r"^(?:2\.0|4\.0)\.\d+(?:\.\d+)?$")
IIS_PATTERN = re.compile(r"Microsoft-IIS/([\d.]+)", re.I)


def assess_aspnet_version(version_str):
    """Classify runtime exposure without inferring security-update status."""
    if not version_str:
        return "unknown", "No X-AspNet-Version header"
    if ASPNET_PATTERN.fullmatch(version_str):
        return "framework_exposed", "Classic ASP.NET runtime exposed; patch status unknown"
    return "unknown", f"Unrecognized ASP.NET runtime header: {version_str}"


def assess_iis_version(server_header):
    if not server_header:
        return None, "No Server header"
    match = IIS_PATTERN.search(server_header)
    if not match:
        return None, f"No IIS signature in Server header: {server_header}"
    version = match.group(1)
    return version, f"IIS {version} exposed; ASP.NET and patch status unknown"


def _assessment_from_headers(headers):
    server = headers.get("Server", "")
    aspnet = headers.get(ASPNET_HEADER, "")
    powered_by = headers.get("X-Powered-By", "")
    iis_version, iis_detail = assess_iis_version(server)
    if aspnet:
        assessment, detail = assess_aspnet_version(aspnet)
    elif "ASP.NET" in powered_by.upper():
        assessment = "framework_exposed"
        detail = "X-Powered-By exposes classic ASP.NET; patch status unknown"
    elif iis_version:
        assessment = "iis_exposed"
        detail = iis_detail
    else:
        assessment = "unknown"
        detail = iis_detail
    return iis_version, aspnet or None, assessment, detail


def probe_host(host, port, timeout=10, verify_ssl=False):
    scheme = "https" if port in HTTPS_PORTS else "http"
    base_url = f"{scheme}://{host}:{port}"
    result = {
        "host": host,
        "port": port,
        "url": base_url,
        "reachable": False,
        "iis_version": None,
        "aspnet_version": None,
        "assessment": "unknown",
        "detail": None,
        "error": None,
    }
    context = None
    if scheme == "https" and not verify_ssl:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    request = urllib.request.Request(
        base_url,
        headers={"User-Agent": "NemesIIS-Passive-Fingerprint/1.1"},
    )
    try:
        response = urllib.request.urlopen(request, timeout=timeout, context=context)
    except urllib.error.HTTPError as error:
        response = error
    except urllib.error.URLError as error:
        result["error"] = str(error.reason)
        return result
    except socket.timeout:
        result["error"] = "Connection timed out"
        return result
    except Exception as error:
        result["error"] = str(error)
        return result

    result["reachable"] = True
    (
        result["iis_version"],
        result["aspnet_version"],
        result["assessment"],
        result["detail"],
    ) = _assessment_from_headers(response.headers)
    return result


def load_targets(args):
    targets = []
    if args.targets:
        with open(args.targets, encoding="utf-8") as target_file:
            targets.extend(line.strip() for line in target_file if line.strip() and not line.lstrip().startswith("#"))
    if args.cidr:
        targets.extend(str(address) for address in ipaddress.ip_network(args.cidr, strict=False).hosts())
    if args.stdin:
        targets.extend(line.strip() for line in sys.stdin if line.strip() and not line.lstrip().startswith("#"))
    if args.target:
        targets.append(args.target)
    return targets


def main() -> int:
    parser = argparse.ArgumentParser(description="Passive IIS/classic ASP.NET network fingerprinting")
    parser.add_argument("--target", "-t")
    parser.add_argument("--targets", "-T", help="File of hostnames or IP addresses")
    parser.add_argument("--cidr")
    parser.add_argument("--stdin", action="store_true")
    parser.add_argument("--ports", "-p", default=",".join(str(port) for port in DEFAULT_PORTS))
    parser.add_argument("--threads", type=int, default=20)
    parser.add_argument("--timeout", type=int, default=10)
    parser.add_argument("--json", "-j", action="store_true")
    parser.add_argument("--verify-ssl", action="store_true")
    args = parser.parse_args()

    targets = load_targets(args)
    if not targets:
        parser.error("No targets specified")
    ports = [int(port) for port in args.ports.split(",")]
    results = []
    with ThreadPoolExecutor(max_workers=args.threads) as pool:
        futures = [
            pool.submit(probe_host, host, port, args.timeout, args.verify_ssl)
            for host in targets
            for port in ports
        ]
        for future in as_completed(futures):
            result = future.result()
            results.append(result)
            if result["reachable"]:
                print(f"[{result['assessment'].upper()}] {result['url']} — {result['detail']}")

    exposed = sum(result["assessment"] == "framework_exposed" for result in results)
    print(f"Scan complete: {len(results)} probes; {exposed} classic ASP.NET services fingerprinted")
    print("This passive result is not a vulnerability or patch-status determination.")
    if args.json:
        print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

# NemesIIS (CVE-2026-142748): IIS & ASP.NET RCE Detection and Validation

[![CVE](https://img.shields.io/badge/CVE-2026--142748-critical-red)](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
[![CVSS 9.8](https://img.shields.io/badge/CVSS-9.8-critical)](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**NemesIIS** is a defensive toolkit for **CVE-2026-142748**, a
pre-authentication remote code execution vulnerability in Microsoft IIS and
ASP.NET (.NET Framework). It provides an authorized marker-only check, passive
IIS/ASP.NET inventory, Sigma rules, Suricata signatures, ModSecurity rules,
Microsoft Defender hunting queries, and remediation guidance.

Designed for security engineers, SOC teams, incident responders, detection
engineers, vulnerability managers, and Chief Information Security Officers
(CISOs) responding to the Microsoft IIS/ASP.NET RCE risk.

> **Priority:** Treat internet-facing classic ASP.NET applications as urgent
> investigation targets. Install the exact OS/.NET security update from
> Microsoft. Do not use server banners or a negative scan as proof of safety.

## CISO / Executive Summary

| Question | Answer |
|---|---|
| **What is the risk?** | Unauthenticated code execution in an exposed IIS worker process. |
| **Is user interaction required?** | No. The documented chain is request-based and pre-authentication. |
| **What should be prioritized?** | Internet-facing or remotely accessible IIS applications using ASP.NET on .NET Framework. |
| **What is the potential impact?** | Compromise of application data and secrets, persistence, lateral movement, and service disruption within the worker identity's privileges. |
| **What is the primary fix?** | Install the applicable Microsoft CVE-2026-142748 update and complete required restarts. |
| **Can WAF rules replace patching?** | No. Use the supplied rules only as defense in depth. |

The vulnerability is in the classic ASP.NET dynamic-compilation path. Product
names and response headers do not establish exposure by themselves; teams must
verify the Windows build, installed .NET Framework branch, relevant
`System.Web.dll` versions, application configuration, and network reachability.

## Security Engineer Quick Start

### 1. Find candidate IIS/ASP.NET services without exploiting them

```bash
python3 scanner/nemesiis_scan.py --targets authorized-hosts.txt
python3 scanner/nemesiis_scan.py --target host.example --ports 443,8531
```

The network scanner only performs ordinary HTTP requests. Results are
`framework_exposed`, `iis_exposed`, or `unknown`—never vulnerable or patched.

### 2. Inventory an authorized Windows host

From Git Bash/MSYS or WSL:

```bash
bash scanner/nemesiis_scan.sh
```

This records the Windows build, .NET release key, and standard 32-bit/64-bit
`System.Web.dll` versions. Compare every result with the exact OS and Framework
row in Microsoft's advisory.

### 3. Confirm code execution in an isolated or explicitly authorized target

```bash
python3 poc/nemesiis_check.py --target https://host.example:443
```

For a known component folder or custom deployment:

```bash
python3 poc/nemesiis_check.py \
  --target https://host.example:443 \
  --depth 8 \
  --resume-depth 13 \
  --winsxs x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_VERSION_NONE_HASH
```

The checker executes only enough VB.NET on the target to return a random
`X-NemesIIS-Check` header. It does not launch processes, write files, open
sockets, or include reverse-shell/web-shell payloads. It is nevertheless an
**active code-execution test**. A missing marker is **inconclusive**, not proof
that the target is patched.

## CVE-2026-142748 Technical Overview

The documented request chain combines:

1. Cookieless-session rewriting through the `/(X(A))/` request prefix.
2. Legacy .NET path normalization and repeated triple-dot traversal.
3. Traversal into an ASP.NET `aspnet_webadmin` page under Windows WinSxS.
4. Unicode quotation/line-separator injection into generated VB.NET source.
5. Execution from a `Shared Sub New` type initializer during compilation.

Exposure depends on the complete chain, including classic ASP.NET registration,
IIS application mapping, path-handling behavior, dynamic compilation, and an
applicable unpatched Framework build. ASP.NET Core and modern .NET have a
different request/runtime pipeline and are outside this repository's scope.

See `docs/ANALYSIS.md` for the request contract, confidence limits, and
technical validation notes.

## What Each Result Means

| Result or signal | Supported conclusion | Unsupported conclusion |
|---|---|---|
| `CONFIRMED` from the active checker | The random marker code executed on that target. | The full compromise impact or worker privilege level. |
| `NOT CONFIRMED` | No marker was returned for the attempted folders/depths. | Patched, unaffected, or safe. |
| `framework_exposed` | A response advertises classic ASP.NET. | Vulnerable or missing an update. |
| `iis_exposed` | A response advertises IIS. | ASP.NET is installed or vulnerable. |
| Current `System.Web.dll` inventory | Exact local file evidence for advisory comparison. | Complete remediation without checking every applicable package/component. |

## Detection Engineering

| Artifact | Purpose | Fidelity |
|---|---|---|
| `detection/nemesiis.rules` | Suricata detection for the injection prefix, WinSxS traversal, and authorized-check response marker | Network request pattern |
| `detection/modsecurity.conf` | ModSecurity protection using raw and decoded URI collections | WAF mitigation; tune before blocking |
| `detection/nemesiis.yaml` | Sigma rules for IIS logs and Windows process/file telemetry | CVE-specific request plus generic host correlation |
| `detection/nemesiis_hunting.kql` | Microsoft Defender for Endpoint hunting queries | Host investigation |

Start WAF content in detection-only mode. Confirm whether your reverse proxy,
IIS logs, and network sensor retain percent encoding, backslashes, full query
strings, and long request targets. Hunt at the earliest layer that preserves
the raw request.

`w3wp.exe` launching `vbc.exe` can be legitimate dynamic compilation. Higher
confidence comes from correlating a suspicious request with a command
interpreter, executable web file, new outbound connection, or other unexpected
behavior in the same worker/application pool.

## Incident Response and Remediation

1. **Contain:** Restrict exposed IIS endpoints to trusted networks where
   operationally possible. Preserve IIS, reverse-proxy, WAF, EDR, and Windows
   event telemetry before making disruptive changes.
2. **Patch:** Install the exact CVE-2026-142748 package for the Windows and .NET
   Framework combination, then complete Microsoft-required restarts.
3. **Verify:** Record Windows build, update identifier, Framework release key,
   and all relevant `System.Web.dll` versions. Do not accept a wildcard KB
   prefix as evidence.
4. **Hunt:** Review suspicious long/triple-dot requests and correlated activity
   from `w3wp.exe`, especially compiler activity followed by unusual child
   processes or executable file creation.
5. **Recover:** If code execution is confirmed or compromise is suspected,
   rotate application credentials, invalidate sessions, restore trusted web
   content, and follow the organization's host-rebuild/incident process.

Where patching cannot be completed immediately, test the documented temporary
legacy-path compatibility switch in each application:

```xml
<configuration>
  <runtime>
    <AppContextSwitchOverrides value="Switch.System.IO.UseLegacyPathHandling=false" />
  </runtime>
</configuration>
```

Merge it with existing `AppContextSwitchOverrides` values. Treat this switch,
WAF filtering, and network isolation as temporary controls rather than patch
evidence.

## Repository Layout

```text
NemesIIS/
├── poc/          # Marker-only active validation
├── scanner/      # Passive network fingerprint and Windows inventory
├── detection/    # Sigma, Suricata, ModSecurity, and Defender KQL
├── docs/         # Technical analysis and confidence limits
├── lab/          # Safe lab guidance; no vulnerable image
└── tests/        # Request-contract and scanner unit tests
```

## Validate the Repository

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile poc/nemesiis_check.py scanner/nemesiis_scan.py
bash -n poc/run.sh scanner/nemesiis_scan.sh
```

The tests validate the request bytes and decision contract. They do not replace
testing against a correctly inventoried, isolated Windows/IIS target.

## Accuracy and Safe-Use Policy

- This repository does not claim every IIS host or named Microsoft product is
  affected. The Microsoft OS/.NET package matrix is authoritative.
- No credentials or private keys were identified in the current tree during
  the December 9, 2026 publication review.
- Git history can retain deleted content and testing notes. Audit history and
  GitHub issues before placing proprietary material in this public repository.
- Use the active checker only against systems you own or have explicit written
  authorization to test.

## References

- [Microsoft Security Response Center — CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [Searchlight Cyber — NemesIIS technical write-up](https://www.slcyber.io/research/nemesiis-writeup)

## License

MIT. Defensive use, testing authorization, and disclosure obligations remain
the operator's responsibility.

# NemesIIS (CVE-2026-142748) — IIS / ASP.NET Pre-Auth RCE PoC

[![CVE](https://img.shields.io/badge/CVE--2026--142748-NemesIIS-red)](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
[![Exploit](https://img.shields.io/badge/PoC-command%20execution-critical)](exploit/nemesiis_exploit.py)
[![Detection](https://img.shields.io/badge/detection-Sigma%20%7C%20Suricata%20%7C%20WAF-blue)](detection/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**NemesIIS** is a public proof-of-concept and detection repository for
**CVE-2026-142748**, a pre-authentication remote code execution chain in
Microsoft IIS and classic ASP.NET (`System.Web` / .NET Framework).

The repository includes a reflected command-output exploit, a random
marker-only RCE check, IIS/ASP.NET discovery and host inventory, Suricata and
ModSecurity rules, Sigma detections, and Microsoft Defender hunting queries.

## CVE Details

| | |
|---|---|
| **CVE** | CVE-2026-142748 |
| **Name** | NemesIIS |
| **Impact** | Unauthenticated code execution in an IIS worker process |
| **Attack surface** | Network-accessible IIS applications using classic ASP.NET on an affected Windows/.NET Framework build |
| **User interaction** | None |
| **Affected runtime** | ASP.NET (`System.Web`) on .NET Framework; not ASP.NET Core |
| **Remediation** | Install the exact Microsoft update for the host OS and Framework branch |

An IIS or ASP.NET response header alone does not prove exposure. The complete
chain depends on the application mapping, legacy path behavior, dynamic
compilation, target component path, and installed Microsoft updates.

## Attack Chain

1. The cookieless `/(X(A))/` prefix reaches legacy ASP.NET path handling.
2. Repeated triple-dot segments traverse to an `aspnet_webadmin` page in
   `C:\Windows\WinSxS`.
3. The query `\..` sequence restores parser state after the long path suffix.
4. U+201D and U+2028 break out of the generated VB.NET `#ExternalSource`
   directive and inject compiler input.
5. A guarded `Shared Sub New` runs before normal request processing fails.
6. The command PoC launches `cmd.exe` through `WScript.Shell` and reflects its
   output in the HTTP body.

The injection remains entirely in one decoded URL segment. `poc/` and
`exploit/` use raw TCP/TLS so the client does not rewrite backslashes or
normalize the request target.

## Exploits

### Reflected command execution

```bash
python3 exploit/nemesiis_exploit.py \
  --target https://target.example \
  --cmd "whoami"
```

Without `--winsxs`, the exploit first uses the marker-only check to find a
responsive component and then sends **one** command request to that exact
folder. To use a component found through local inventory:

```bash
python3 exploit/nemesiis_exploit.py \
  --target https://target.example \
  --winsxs amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_VERSION_none_HASH \
  --cmd "ipconfig /all"
```

The command is UTF-8/Base64 encoded inside a PowerShell `EncodedCommand`
header. The compact 254-character VB.NET segment reads that header, starts the
command, and returns merged stdout/stderr as Base64 between random response-body
markers. This avoids putting command metacharacters, quotes, or `/` characters
inside the vulnerable URL segment.

PowerShell, `WScript.Shell`, the selected WinSxS page, and command execution
under the application-pool identity must all be available. The command is
limited to 2,048 UTF-8 bytes to stay below common header limits.

> **Validation status:** unit tests validate the corrected request bytes, raw
> transport, 254-character injection budget, encoded command, and output
> parser. This repository does not include a vulnerable Windows image, and this
> exact implementation has not been executed against a live vulnerable target.

### Marker-only RCE check

```bash
python3 poc/nemesiis_check.py --target https://target.example
```

This check only sets a random `X-NemesIIS-Check` response header. It does not
start a process. An exact marker confirms target-side code execution; a missing
marker is inconclusive.

## Detection Rules

| File | Coverage |
|---|---|
| `detection/nemesiis.rules` | Suricata rules for the injection, traversal, and check response |
| `detection/modsecurity.conf` | ModSecurity rules for raw/decoded request forms |
| `detection/nemesiis.yaml` | Sigma rules for IIS requests and correlated Windows activity |
| `detection/nemesiis_hunting.kql` | Microsoft Defender for Endpoint hunting queries |

Deploy network rules in detection-only mode first. IIS, proxies, WAFs, and
sensors can retain different encoded or decoded forms of the long URI.
Correlate the request with `w3wp.exe` compilation followed by `powershell.exe`,
`cmd.exe`, unexpected outbound traffic, or executable web-file creation.

## Quick Start

```bash
# Find candidate IIS / classic ASP.NET services without sending the RCE payload
python3 scanner/nemesiis_scan.py --targets authorized-hosts.txt

# Inventory OS, Framework, and System.Web.dll versions on a Windows host
bash scanner/nemesiis_scan.sh

# Run the active random-marker RCE check
python3 poc/nemesiis_check.py --target https://target.example

# Run the command-output exploit
python3 exploit/nemesiis_exploit.py --target https://target.example --cmd whoami

# Validate repository logic and request bytes
python3 -m unittest discover -s tests -v
```

Use only an origin for `--target`, such as `http://host:8080`; do not append an
application path, query string, or fragment.

## Repository Structure

```text
NemesIIS/
├── exploit/
│   └── nemesiis_exploit.py      # Reflected command-output PoC
├── poc/
│   ├── nemesiis_check.py        # Random marker check and raw HTTP transport
│   └── run.sh                    # Marker-check wrapper
├── scanner/
│   ├── nemesiis_scan.py         # Non-executing network discovery
│   └── nemesiis_scan.sh         # Local Windows/.NET inventory
├── detection/
│   ├── nemesiis.rules           # Suricata signatures
│   ├── modsecurity.conf         # ModSecurity rules
│   ├── nemesiis.yaml            # Sigma rules
│   └── nemesiis_hunting.kql     # Defender hunting queries
├── docs/
│   └── ANALYSIS.md              # Request contract and confidence notes
├── lab/
│   └── README.md                # Isolated Windows lab guidance
├── tests/                        # Wire-contract and parser tests
├── SECURITY.md
└── LICENSE
```

## Validation and Limitations

| Result | Meaning |
|---|---|
| `CONFIRMED` from the marker check | Injected VB.NET executed for that component/path |
| Command output between random markers | The compact command PoC ran and returned its output |
| `NOT CONFIRMED` | Inconclusive; it does not mean patched or unaffected |
| `framework_exposed` / `iis_exposed` | Candidate service only; not a vulnerability verdict |

The built-in WinSxS folders are a best-effort list, not an exhaustive update
matrix. Inventory the target architecture and exact `aspnet_webadmin` folder
when authorized. Shared type initializers run once per generated compilation
unit, so every active request includes a random value in its virtual path.

## Mitigation

1. Apply the applicable Microsoft CVE-2026-142748 update for every installed
   .NET Framework branch and restart as required.
2. Record the Windows build, update identifier, Framework release key, and all
   relevant 32-bit and 64-bit `System.Web.dll` versions.
3. Restrict externally reachable classic ASP.NET endpoints and hunt for the
   full request chain and unexpected child processes from `w3wp.exe`.
4. Treat the documented compatibility switch and WAF rules as temporary
   defense in depth, not replacements for patching.

```xml
<configuration>
  <runtime>
    <AppContextSwitchOverrides value="Switch.System.IO.UseLegacyPathHandling=false" />
  </runtime>
</configuration>
```

Merge the switch with existing `AppContextSwitchOverrides` values and test each
application before production rollout.

## References

- [Microsoft Security Response Center — CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [Searchlight Cyber — NemesIIS technical write-up](https://www.slcyber.io/research/nemesiis-writeup)

## Disclaimer

This repository is for authorized security testing, research, and detection
development. Do not run the active PoC or exploit against systems you do not own
or have explicit permission to test.

## License

MIT

---

<p align="center">
  <sub><b>Keywords:</b> NemesIIS, CVE-2026-142748, IIS RCE, ASP.NET RCE, System.Web vulnerability, Microsoft IIS exploit, .NET Framework exploit, pre-auth RCE, reflected command execution, IIS vulnerability scanner, Sigma rules, Suricata rules, ModSecurity rules, Microsoft Defender hunting, WScript.Shell, aspnet_webadmin, WinSxS traversal, ASP.NET dynamic compilation, proof of concept</sub>
</p>

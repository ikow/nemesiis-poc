# CVE-2026-142748 validation notes

## Scope and confidence

The public research supports a pre-authentication ASP.NET (.NET Framework)
code-injection chain through IIS. It does not support labeling every IIS host,
every installation of an affected Framework family, or every product that can
use ASP.NET as exploitable. The applicable Microsoft Windows/.NET servicing
matrix is the source of truth for affected and fixed packages.

## Request contract

The validated public request has these distinct parser inputs:

1. A path beginning with `/(X(A))/:` followed by U+201D, `,1)`, and the
   U+2028-delimited VB wrapper.
2. The injection remains in the path and includes the compiler-directive guard
   `#If P=0` before a `Shared Sub New` initializer.
3. Multiple `/...` physical-path traversal segments lead to
   `/Windows/WinSxS/<aspnet_webadmin component>/default.aspx`.
4. The documented 42 path-padding bytes and `/..?` preserve the long
   physical-path state.
5. Backslash `\..` segments in the query resume parser state and the request
   ends with a second `?x` sequence.

The older implementation placed the payload after the first `?`, emitted
`((X(A)))`, omitted the compiler guard, used ordinary VB string quotes, and had
no query-resume path. Its mock server looked only for those same strings, so
passing tests did not validate the IIS behavior.

## Active marker design

The checker injects no command, file, socket, or process operation. It sets a
16-character unpredictable header and ends the response. A result is confirmed
only when that exact header is returned. This is stronger than matching a
static marker or an HTTP status, but remains active code execution.

The component folder, physical traversal depth, application mapping, request
filtering, TLS/proxy behavior, and target update status can all prevent the
marker from appearing. Therefore no-marker is always inconclusive.

## Scanner interpretation

`X-AspNet-Version`, `X-Powered-By`, and `Server` headers describe what a server
chooses to expose. They do not encode the installed `System.Web.dll` security
build. The network scanner uses them only to identify investigation candidates.

The host scanner inventories both 32-bit and 64-bit standard Framework copies.
All Framework families require an OS-specific manual package check. Neither a
broad KB number match, an isolated file-version comparison, nor the presence of
the temporary legacy-path switch is accepted as proof that a host is patched.

## Detection limits

The full URI pattern is the highest-confidence network signal. IIS logging,
HTTP proxies, WAFs, and sensors can retain different raw/decoded forms or omit
query data. Adjust only after checking real telemetry.

`w3wp.exe` spawning `vbc.exe` is normal dynamic-compilation behavior in some
applications. Command interpreters or executable page creation directly from
`w3wp.exe` are stronger post-exploitation signals but are not unique to this
CVE. The rules avoid campaign counts, one-off filenames, infrastructure, and
tool names that were not necessary to validate the vulnerability.

## Remediation validation

Apply the exact update in Microsoft's CVE row and complete any required
restart. Record OS edition/build, Framework branch, update identifier, install
time, and every relevant `System.Web.dll` file version. If the temporary
switch is used, merge this value with existing runtime switches and test each
application:

```xml
<runtime>
  <AppContextSwitchOverrides value="Switch.System.IO.UseLegacyPathHandling=false" />
</runtime>
```

Use the marker check before and after only in an isolated, authorized lab. A
negative post-update check supports but does not replace binary/package
inventory.

#!/usr/bin/env bash
# Local System.Web.dll inventory for CVE-2026-142748.
set -euo pipefail

if ! command -v powershell.exe >/dev/null 2>&1; then
    echo "This inventory script requires Windows PowerShell (powershell.exe)." >&2
    exit 2
fi

inspected_count=0
iis_detected=1

while IFS='|' read -r record field1 field2 field3; do
    case "$record" in
        IIS)
            if [[ "$field1" == "false" ]]; then
                iis_detected=0
                echo "IIS installation: not found"
            else
                echo "IIS installation: detected ($field2)"
            fi
            ;;
        ASPNET)
            echo "Classic ASP.NET registration: $field1"
            ;;
        OS)
            echo "Windows: $field1 (build $field2)"
            ;;
        NET4_RELEASE)
            echo ".NET Framework 4.x release key: $field1"
            ;;
        BINARY)
            inspected_count=$((inspected_count + 1))
            echo "System.Web.dll: $field1 ($field2)"
            ;;
        REVIEW)
            echo "REVIEW REQUIRED: $field1"
            ;;
        WORKAROUND)
            echo "Workaround setting observed in: $field1"
            ;;
    esac
done < <(powershell.exe -NoProfile -Command '
    $ErrorActionPreference = "SilentlyContinue"
    $windows = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    Write-Output "OS|$($windows.ProductName)|$($windows.CurrentBuildNumber).$($windows.UBR)|"

    $iis = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\InetStp"
    if ($null -eq $iis) {
        Write-Output "IIS|false||"
    } else {
        Write-Output "IIS|true|$($iis.MajorVersion).$($iis.MinorVersion)|"
    }

    $aspnet = Get-ChildItem "HKLM:\SOFTWARE\Microsoft\ASP.NET"
    Write-Output "ASPNET|$([bool]$aspnet)||"
    $release = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full").Release
    if ($release) { Write-Output "NET4_RELEASE|$release||" }

    $frameworkRoots = @(
        "$env:windir\Microsoft.NET\Framework\v2.0.50727\System.Web.dll",
        "$env:windir\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll",
        "$env:windir\Microsoft.NET\Framework\v4.0.30319\System.Web.dll",
        "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"
    )
    foreach ($path in $frameworkRoots) {
        if (-not (Test-Path $path)) { continue }
        $rawVersion = (Get-Item $path).VersionInfo.FileVersion
        $versionText = [regex]::Match($rawVersion, "\d+(?:\.\d+){3}").Value
        Write-Output "BINARY|$path|$versionText|"
        Write-Output "REVIEW|Compare $path with the fixed build in the exact MSRC OS and .NET row||"
    }

    $configurationFiles = Get-ChildItem "$env:windir\Microsoft.NET" -Filter "machine.config" -Recurse |
        ForEach-Object { $_.FullName }
    if (Test-Path "C:\inetpub") {
        $configurationFiles += Get-ChildItem "C:\inetpub" -Filter "web.config" -Recurse |
            ForEach-Object { $_.FullName }
    }
    foreach ($configurationFile in $configurationFiles | Select-Object -Unique) {
        $content = Get-Content $configurationFile -Raw
        if ($content -match "Switch\.System\.IO\.UseLegacyPathHandling=false") {
            Write-Output "WORKAROUND|$configurationFile||"
        }
    }
' | tr -d '\r')

echo
if (( iis_detected == 0 )); then
    echo "RESULT: IIS is not installed; this host inventory found no exposure to the documented chain."
    exit 0
fi
if (( inspected_count == 0 )); then
    echo "RESULT: no standard System.Web.dll installation was found; exposure is not established."
    exit 0
fi
echo "RESULT: manual OS-specific MSRC verification is required."
echo "Neither a file version alone nor a workaround setting proves all applicable components are fixed."
exit 2

# IIS Patch Status

Read-only PowerShell checker for three December 2026 Microsoft security issues: IIS2Bleed (CVE-2026-145705), the emergency IIS fix (CVE-2026-105519), and NemesIIS (CVE-2026-142748). It checks the local Windows build, registered .NET update evidence, IIS features, and the IIS web service. It does not send network requests, install updates, restart Windows, or test exploitation.

## Run it

Open Windows PowerShell 5.1 as Administrator on the machine you want to check. From the folder containing the script, run:

```powershell
.\Get-IisPatchStatus.ps1
```

For Windows 11 26H2, Auto recognizes specific published standard and Hotpatch builds. If the channel is not recognized, verify it in your patch console before passing `-ServicingChannel Standard` or `-ServicingChannel Hotpatch`. Do not guess based on edition alone.

## Coverage

| Operating system | Windows build | Windows servicing rules |
| --- | --- | --- |
| Windows Server 2019 | 17763 | Standard cumulative updates |
| Windows 11 26H2 | 26300 | Standard and Hotpatch |

Other Windows builds may still report local IIS inventory, but the script does not classify their Windows patch status. If a KB is not listed, verify the applicable or superseding update in the patch console. Registered KBs and reboot flags are evidence, not proof that all files are active. Run each check on the actual host, not on an admin workstation.

## Synthetic example

```text
PATCH STATUS
Windows: Example Windows Server 2019 | Build: 17763.9625
Servicing channel: Server 2019 standard
CVE-2026-145705 (IIS2Bleed): Fixed build found
CVE-2026-105519 (emergency IIS fix): Fixed build found
CVE-2026-142748 (NemesIIS): Not verified: check KB5137290 or a superseding .NET update in patch console
```

Use this as a patch inventory aid. It does not establish that an IIS instance is reachable, exploitable, or free of compromise. Use your organization's change control and incident-response procedures. Review the script and test it on a non-production system before deploying it broadly.

## Microsoft references

- [Windows Server 2019 cumulative update KB5143582 and prerequisites](https://support.microsoft.com/en-au/servicing/os/windows-10/2026/12/kb5143582-windows-10-1809-security-update)
- [Windows 11 standard update KB5143579](https://support.microsoft.com/en-us/servicing/os/windows-11/2026/12/kb5143579-windows-11-24h2-25h2-26h2-security-update)
- [Windows 11 Hotpatch KB5143587](https://support.microsoft.com/en-us/servicing/os/hotpatch/windows-11/2026/kb5143587-windows-11-24h2-25h2-26h2-security-update)
- [CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705)
- [December .NET Framework updates](https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update)

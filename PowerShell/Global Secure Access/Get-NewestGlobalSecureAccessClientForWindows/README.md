# Get-NewestGlobalSecureAccessClientForWindows.ps1

**Author**: Michael Morten Sonne

**Compatibility**: Windows PowerShell 5.1 and PowerShell 7+

## Overview

`Get-NewestGlobalSecureAccessClientForWindows.ps1` downloads the latest **Global Secure Access** (Microsoft Entra Private Access / Internet Access) Windows client installer directly from Microsoft's official redirect link (`https://aka.ms/GlobalSecureAccess-windows`), so you always get the current build without having to track down the download page or URL yourself.

The resolved download currently ends up at an Azure Front Door URL similar to:

```
https://gsa-installers-prod-ehchedbkcjeqg3hp.b01.azurefd.net/installers/preview/GlobalSecureAccessInstaller_2.35.136.exe
```

## What it does

- Resolves the `aka.ms` link through any redirects (including a OneDrive share link, if Microsoft happens to serve one) to the final direct download URL.
- Downloads the installer using a BITS transfer, showing a live progress bar (percentage and MB transferred).
- Reads the downloaded `.exe`'s version info (`FileDescription`/`FileVersion`) and renames it to a descriptive filename, e.g. `Global Secure Access Client_2.35.136.0.exe`.
- Verifies the downloaded installer's Authenticode signature: confirms it is signed by Microsoft Corporation **and** that the certificate chain roots up to the pinned Microsoft Root Certificate Authority 2011 thumbprint (`8F43288AD272F3103B6FB1428485EA3014C0BCFE`), with color-coded console output - green for a verified match, red for a missing/invalid signature, wrong signer, or an unexpected root CA. The check is informational only and never stops the script.
- Creates the destination folder automatically if it doesn't already exist.

## Prerequisites

- Windows PowerShell 5.1 or PowerShell 7+.
- Internet access to `aka.ms` and the Microsoft download CDN.
- The BITS PowerShell module (`BitsTransfer`), included by default on Windows.

## Usage

#### Download the latest installer to the default location (`C:\Temp`)

```powershell
.\Get-NewestGlobalSecureAccessClientForWindows.ps1
```

#### Download the latest installer into a custom folder

```powershell
.\Get-NewestGlobalSecureAccessClientForWindows.ps1 -OutputDirectory D:\Installers
```

## Parameters

| Parameter | Description |
|---|---|
| `-OutputDirectory` | Optional folder to download (and rename) the installer into. Defaults to `C:\Temp`. Created automatically if it does not already exist. |

## Notes

- The script only downloads the installer - it does **not** silently install it. Run the downloaded `.exe` yourself (optionally with its own silent-install switches) once it has finished downloading.
- If the downloaded file's version info can't be read, the file keeps its original name from the download response instead of being renamed.
- The Authenticode signature check is informational: a failed/unexpected signer only produces a warning, it does not stop the script or delete the file. Always review the warning before running an installer whose signature check did not pass.

# Validate-MDEState.ps1

**Author**: Michael Morten Sonne

**Compatibility**: Windows PowerShell 5.1 and PowerShell 7+

**Disclaimer**:
The author is not responsible for any damage or loss of data resulting from the use of this script. This is a **read-only** script - it never writes to the registry and never imports the `.reg` files it parses.

## Description

Validates which Microsoft Defender for Endpoint (MDE) organization/tenant a device is onboarded to.

It reads the Defender for Endpoint (Sense) onboarding state from the registry - either **live** from one or more computers, or **offline** from previously exported `.reg` files - and compares the `OrgId` (and, optionally, the cached Entra ID / Azure AD account) against a list of known-good values.

This is meant to catch the classic *"device reports Tenant mismatch / onboarded to the wrong MDE tenant"* scenario, where the `OrgId` written to:

```
HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status
```

does not match the `OrgId` of the tenant you expect the device to belong to. You can find your own tenant's expected `OrgId` value on a known-healthy, correctly onboarded device, or from the onboarding package generated in the Defender portal (**Settings > Endpoints > Onboarding**).

### What it checks

- **Onboarding/tenant identity** - `OrgId` (Status key) vs. your known-good value(s), plus the independently-signed `OrgId` and `previousOrgIds` from the signed onboarding package (`OnboardedInfo`). A non-empty `previousOrgIds` is strong evidence the device was moved between MDE tenants; a mismatch between the signed and plain `OrgId` indicates inconsistent/corrupted onboarding data.
- **Azure Arc onboarding** - for Arc-onboarded servers (Defender for Cloud integration), reports `DeviceTags` (`SecurityWorkspaceId` / `AzureResourceId`), the equivalent "which workspace am I reporting to" signal.
- **Cloud connectivity/freshness** - last successful telemetry upload/heartbeat timestamps from the Sense telemetry pipeline (`TelLib` and `Crash`), flagged if older than `-StaleAfterHours`, plus the most recent recorded HTTP/connection error (`LastHttpError`), decoded to a readable WinINet/WinHTTP error description where recognized. A device can look locally "Onboarded" while no longer actually reporting to the cloud - a common symptom right after an onboarding/tenant change goes wrong (stale credentials, wrong allow-listed URLs, proxy blocking the new tenant's endpoints, etc.).
- **Device identity** - the Entra ID device ID from the `MS-Organization-Access` certificate and from `dsregcmd /status`, cross-checked against each other, plus certificate expiry.
- **Defender portal deep link** - when both the device's `senseId` and its `mdeAadTenantId` (decoded from the signed `MDEAadTenantIdMapping` configuration module) are available, builds a direct link to the device's page in the Microsoft Defender portal (`https://security.microsoft.com/machines/v2/<senseId>/overview?tid=<mdeAadTenantId>`).
- **Windows Defender Antivirus engine health** - a separate registry hive (`HKLM:\SOFTWARE\Microsoft\Windows Defender`) from the Sense data above, since a device can be correctly onboarded to MDE while the local AV engine is unhealthy or tampered with: antivirus/antispyware enabled state, Tamper Protection, PUA protection, cloud-delivered protection (MAPS) level and sample submission consent, Network Protection state, signature/engine/platform versions and freshness (same staleness check as above), Controlled Folder Access allowed-application count, and configured Attack Surface Reduction (ASR) rule count/modes. Also cross-checks `Windows Defender\Features\SenseOrgId` against `Status\OrgId`.
- **Tenant display name lookup** (opt-in, see below) - resolves `MdeAadTenantId` to a human-readable tenant display name/domain.

## Prerequisites

- Windows PowerShell 5.1 or PowerShell 7+.
- Admin rights on the target device(s) to read the relevant `HKLM` registry keys.
- For remote `-ComputerName` targets in `-Mode Live`: PowerShell remoting (WinRM) enabled on the target.
- No PowerShell modules are required for normal use.
- Optional, only for `-ResolveTenantName`: if you already have an active `Connect-MgGraph` session (module `Microsoft.Graph.Authentication`), it is reused automatically for a more authoritative lookup. No module, sign-in, or Microsoft Graph permission is required to use `-ResolveTenantName` - without a session it transparently falls back to an unauthenticated public lookup.

## Usage

#### Check the local machine's live onboarding state against a known-good OrgId

```powershell
.\Validate-MDEState.ps1 -ExpectedOrgId 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx'
```

#### Check several remote machines over PowerShell remoting and export a CSV report

```powershell
.\Validate-MDEState.ps1 -ComputerName PC01,PC02,SRV03 -ExpectedOrgId 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' -OutputCsvPath C:\Temp\mde-check.csv
```

#### Parse an already-exported .reg file offline (no registry access needed)

```powershell
.\Validate-MDEState.ps1 -Mode RegFile -Path C:\Temp\DATA.reg -ExpectedOrgId 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx'
```

Prints every collected registry value (all upload/heartbeat timestamps, raw error codes, `DeviceTags`, cached account details, etc.) for deep diagnosis.

#### Bulk-validate a folder of .reg exports collected from many devices

```powershell
.\Validate-MDEState.ps1 -Mode RegFile -Path C:\Collected-RegExports -ExpectedOrgId 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' -OutputCsvPath C:\Temp\bulk-mde-check.csv
```

Useful for a folder of exports collected from many devices, e.g. via RMM/GPO startup script running:

```
reg export "HKLM\SOFTWARE\Microsoft\Windows Advanced Threat Protection" <name>.reg
```

#### Also resolve the tenant display name/domain for the MdeAadTenantId found

```powershell
.\Validate-MDEState.ps1 -ExpectedOrgId 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' -ResolveTenantName
```

Reuses an already-connected `Connect-MgGraph` session if one is active, otherwise falls back to an unauthenticated lookup. No sign-in is ever required just to use `-ResolveTenantName`.

#### Export as JSON, ready to collect at scale (e.g. Log Analytics)

```powershell
.\Validate-MDEState.ps1 -ExpectedOrgId 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' -OutputJsonPath C:\Temp\mde-check.json -JsonLines
```

Writes the result as newline-delimited JSON (NDJSON - one compact JSON object per line, no enclosing `[ ]`), the format expected when appending to a custom log file collected by the Azure Monitor Agent, or when forwarding records line-by-line to another log pipeline. Drop `-JsonLines` to get a single, well-formed JSON array instead (e.g. for `Invoke-RestMethod` against the Log Analytics Logs Ingestion API/Data Collector API, or for manual review). Every record includes a `TimeGenerated` (UTC) field, since Log Analytics custom tables expect a timestamp column.

## Parameters

| Parameter | Description |
|---|---|
| `-Mode` | `'Live'` (default) - query the registry directly (local machine, or remote via `-ComputerName`/`-Credential`). `'RegFile'` - parse one or more already-exported `.reg` files without touching the live registry or importing them. |
| `-ComputerName` | One or more computer names to query in `Live` mode. Defaults to the local computer. Requires PowerShell remoting (WinRM) for remote names, and admin rights on the target. |
| `-Credential` | Optional credential to use for remote `Live` mode queries. |
| `-Path` | In `RegFile` mode: path to a single `.reg` file, or a folder (searched recursively for `*.reg`). |
| `-ExpectedOrgId` | One or more OrgId GUID values considered correct for your tenant(s). Get this from a known-good, correctly onboarded device, or from the onboarding package/portal. Pass `-ExpectedOrgId @()` to disable the check and only report what's found without judging it correct/incorrect. |
| `-ExpectedUpnDomain` | One or more UPN domains (e.g. `contoso.com`) expected for the cached Entra ID account. Secondary signal only - a mismatch does not by itself mean MDE is onboarded to the wrong tenant, but is worth investigating together with `OrgId`. |
| `-StaleAfterHours` | Hours without a successful cloud upload/connection/heartbeat before a device reporting "Onboarded" is nonetheless flagged as unhealthy (default: `48`). |
| `-ResolveTenantName` | Switch to additionally resolve each distinct `MdeAadTenantId` found to its tenant display name, default domain name, cloud instance and datacenter region. Opt-in network lookup (the rest of the script is purely local/offline) - see [Tenant name resolution](#tenant-name-resolution) below. |
| `-OutputCsvPath` | Optional path to export the full result set as CSV for bulk review across many devices. The CSV always contains every collected field. |
| `-OutputJsonPath` | Optional path to export the full result set as JSON, for collecting results at scale (e.g. Log Analytics via the Logs Ingestion API/Data Collector API, or as a custom log file tailed by the Azure Monitor Agent). Every record includes a `TimeGenerated` (UTC) field. |
| `-JsonLines` | Switch to write `-OutputJsonPath` as newline-delimited JSON (NDJSON, one compact object per line) instead of a single JSON array. Has no effect unless `-OutputJsonPath` is also specified. |

## Tenant name resolution (`-ResolveTenantName`)

`MdeAadTenantId` is just a GUID, so by default it isn't obvious which Entra ID tenant it belongs to. Passing `-ResolveTenantName` resolves it to a human-readable display name/domain using, in order of preference:

1. **Microsoft Graph** (preferred) - if a Microsoft Graph PowerShell SDK session is already connected (`Connect-MgGraph`), the official `tenantRelationships/findTenantInformationByTenantId` API is used (needs only the low-privilege `CrossTenantInformation.ReadBasic.All` permission, and can resolve any tenant, not just your own). This path is **only** used when a session is already active - the script never triggers a sign-in itself.
2. **Unauthenticated fallback** - if no Microsoft Graph session is connected, or the call above fails, falls back to the public lookup API at [azuretenantlookup.com](https://www.azuretenantlookup.com). No sign-in, access token, or permission of any kind is required. This is a third-party, best-effort service, so results should be treated as informational rather than authoritative.

Each distinct tenant ID found across all devices is only looked up once per run. The method that actually answered is recorded in `MdeTenantLookupSource`.

## Output

Each device produces one record with every field below (console output, CSV and JSON always contain the full set - fields that could not be collected show `(no value - <reason>)` on screen, or are blank/`null` in the CSV/JSON). JSON output additionally includes a `TimeGenerated` (UTC) field.

| Field | Description |
|---|---|
| `ComputerName`, `Verdict` | Device name and overall verdict (`OK`, a `\|`-joined list of issues, `NOT ONBOARDED ...`, or `ERROR: ...`). |
| `Found`, `OnboardingState` | Whether the MDE Status key was found, and its onboarding state text (e.g. `Onboarded`). |
| `MDEOrgId`, `SenseId` | The device's onboarded `OrgId`, and its Sense sensor ID. |
| `MdeAadTenantId`, `MdeTenant*` | The decoded Entra ID tenant ID, and (with `-ResolveTenantName`) its `DisplayName`, `DefaultDomainName`, `FederationBrandName`, `Cloud`, `Region`, `Issuer`, `LookupDate`, `LookupSource` and `LookupError`. |
| `DeviceAadId`, `DeviceAadCert*` | The device's Entra ID device ID (from certificate and/or `dsregcmd`, cross-checked), and its `MS-Organization-Access` certificate thumbprint/validity/days-until-expiry. |
| `DeviceLink` | Direct Markdown link to the device's page in the Microsoft Defender portal. |
| `OrgIdFromOnboardingBlob`, `PreviousOrgIds`, `GeoLocationUrl`, `Datacenter`, `VortexGeoLocation`, `OnboardingBlobVersion` | Data decoded from the signed onboarding package. |
| `LastConnected`, `LastCloudActivity`, `SenseVersion`, `SenseExeVersion`, `ConfigVersion` | Sense sensor version/connectivity info. |
| `CachedUpns`, `CachedAccountsDetail` | Cached Entra ID account(s) seen by Sense. |
| `SecurityWorkspaceId`, `AzureResourceId` | Azure Arc `DeviceTags`, if present. |
| `LastSuccessful*UploadTime`, `LatencyDataLastUploadTime`, `LastPersistedEventTime`, `SuccessfulConnections`, `FailedConnections`, `Last*Error*`, `SslCertValidationFailures`, `LastHeartBeatTime`, `HeartBeatSequenceNumber` | Telemetry pipeline health/freshness. |
| `Av*` | Windows Defender Antivirus engine health (enabled state, Tamper Protection, PUA/Network Protection, MAPS level, signature/engine/platform versions and freshness, Controlled Folder Access, ASR rules, `SenseOrgId` cross-check). |
| `SourceFile` | The `.reg` file a record was parsed from (`-Mode RegFile` only). |
| `RawError` | Any error encountered while collecting this device (e.g. remoting failure). |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Every device is `OK`. |
| `1` | At least one device has an issue (verdict other than `OK`). |
| `2` | At least one device could not be queried (collection error). |

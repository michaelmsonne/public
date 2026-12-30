<#
	.NOTES
	===========================================================================
	 Created with: 	SAPIEN Technologies, Inc., PowerShell Studio
	 Created on:   	15-12-2026 21:37
	 Created by:   	Michael Morten Sonne
	 Organization: 	Sonne´s Cloud
	 Blog:          https://blog.sonnes.cloud
	 Filename:     	Validate-MDEState.ps1
	 Version:       1.1
	===========================================================================

.SYNOPSIS
    Validates which Microsoft Defender for Endpoint (MDE) organization/tenant a device is onboarded to.

.DESCRIPTION
    Reads the Defender for Endpoint (Sense) onboarding state from the registry - either live from
    one or more computers, or offline from previously exported .reg files - and compares the OrgId
    (and, optionally, the cached Entra ID / Azure AD account) against a list of known-good values.

    This is meant to catch the classic "device reports Tenant mismatch / onboarded to the wrong
    MDE tenant" scenario, where the OrgId written to:

        HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status

    does not match the OrgId of the tenant you expect the device to belong to. You can find your
    own tenant's expected OrgId value on a known-healthy, correctly onboarded device, or from the
    onboarding package generated in the Defender portal (Settings > Endpoints > Onboarding).

    For Azure Arc-onboarded servers (Defender for Cloud integration) it also reports the
    DeviceTags (SecurityWorkspaceId / AzureResourceId) if present, since that is the equivalent
    "which workspace am I reporting to" signal for that scenario.

    It also reports cloud connectivity/freshness health from the Sense telemetry pipeline
    (HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\TelLib and \Crash), since a
    device can look locally "Onboarded" while no longer actually reporting to the cloud - a
    common symptom right after an onboarding/tenant change goes wrong (stale credentials, wrong
    allow-listed URLs, proxy blocking the new tenant's endpoints, etc.):
      - Last successful telemetry upload / heartbeat timestamps, flagged if older than
        -StaleAfterHours.
      - The most recent recorded HTTP/connection error (LastHttpError), decoded to a readable
        WinINet/WinHTTP error description where recognized.

    Finally, it reads the signed onboarding package (OnboardedInfo, under the root key), which
    contains an independently-signed orgId plus previousOrgIds - the tenant OrgId(s) this device
    was onboarded to *before* its current one. A non-empty previousOrgIds is strong evidence the
    device was moved between MDE tenants, and a mismatch between this signed orgId and the plain
    Status\OrgId value indicates inconsistent/corrupted onboarding data.

    When both the device's senseId (root key) and its mdeAadTenantId (decoded from the signed
    MDEAadTenantIdMapping configuration module, also under the root key) are available, it also
    builds a direct Markdown link to the device's page in the Microsoft Defender portal
    (https://security.microsoft.com/machines/v2/<senseId>/overview?tid=<mdeAadTenantId>).

    It also reports the health of the local Windows Defender Antivirus engine itself (a separate
    registry hive from the Sense data above, HKLM:\SOFTWARE\Microsoft\Windows Defender), since a
    device can be correctly onboarded to MDE while the local AV engine is unhealthy or tampered
    with: antivirus/antispyware enabled state, Tamper Protection, PUA protection, cloud-delivered
    protection (MAPS) level and sample submission consent, Network Protection state, signature/
    engine/platform versions and freshness (flagged stale after -StaleAfterHours, same as the
    Sense telemetry check above), Controlled Folder Access allowed-application count, and
    configured Attack Surface Reduction (ASR) rule count/modes. It also cross-checks the
    Windows Defender\Features\SenseOrgId value against Status\OrgId, since a mismatch there is
    another sign of inconsistent/stale onboarding data.

.PARAMETER Mode
    'Live'    - Query the registry directly (local machine, or remote via -ComputerName/-Credential).
    'RegFile' - Parse one or more already-exported .reg files (e.g. DATA.reg) without touching the
                live registry or importing them.

.PARAMETER ComputerName
    One or more computer names to query in Live mode. Defaults to the local computer. Requires
    PowerShell remoting (WinRM) to be enabled for remote names, and admin rights on the target.

.PARAMETER Credential
    Optional credential to use for remote Live mode queries.

.PARAMETER Path
    In RegFile mode: path to a single .reg file, or a folder (searched recursively for *.reg).

.PARAMETER ExpectedOrgId
    One or more OrgId GUID values that are considered correct for your tenant(s). Get this from a
    known-good, correctly onboarded device, or from the onboarding package/portal. Defaults to
    'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' (tenant's known-good MDE OrgId). Pass -ExpectedOrgId
    @() to disable the check and only report what's found without judging it correct/incorrect.

.PARAMETER ExpectedUpnDomain
    One or more UPN domains (e.g. 'contoso.com') that are expected for the cached Entra ID account.
    Used as a secondary signal only - a mismatch here does not by itself mean MDE is onboarded to
    the wrong tenant, but it is worth investigating together with OrgId.

.PARAMETER StaleAfterHours
    How many hours without a successful cloud upload, connection, or heartbeat before a device
    that reports "Onboarded" is nonetheless flagged as unhealthy (default: 48).

.PARAMETER ResolveTenantName
    Switch to additionally resolve each distinct MdeAadTenantId found to its Microsoft Entra ID
    tenant display name, default domain name, cloud instance and datacenter region. This is an
    opt-in network lookup (the rest of the script is purely local/offline). Prefers an
    already-connected Microsoft Graph PowerShell SDK session (Connect-MgGraph) if one is active,
    since that is the official/authoritative source; otherwise falls back to the public,
    unauthenticated lookup API at https://www.azuretenantlookup.com - no sign-in, access token,
    or Microsoft Graph permission is ever required to use -ResolveTenantName.

.PARAMETER OutputCsvPath
    Optional path to export the full result set as CSV for bulk review across many devices. The
    CSV always contains every collected field.

.PARAMETER OutputJsonPath
    Optional path to export the full result set as JSON, for collecting results at scale (e.g.
    ingesting into Log Analytics via the Logs Ingestion API/Data Collector API, or as a custom
    text/JSON log file tailed by the Azure Monitor Agent). Every record includes a TimeGenerated
    (UTC) field. By default this writes a single well-formed JSON array; use -JsonLines to write
    one compact JSON object per line (newline-delimited JSON/NDJSON) instead, which is the format
    expected when appending to a custom log file collected by the Azure Monitor Agent.

.PARAMETER JsonLines
    Switch to write -OutputJsonPath as newline-delimited JSON (NDJSON, one compact JSON object per
    line) instead of a single JSON array. Has no effect unless -OutputJsonPath is also specified.

.EXAMPLE
    .\Validate-MDEState.ps1 -ExpectedOrgId 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx'

    Checks the local machine's live onboarding state against the known-good OrgId.

.EXAMPLE
    .\Validate-MDEState.ps1 -ComputerName PC01,PC02,SRV03 -ExpectedOrgId 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' -OutputCsvPath C:\Temp\mde-check.csv

    Checks several remote machines over PowerShell remoting and exports a CSV report.

.EXAMPLE
    .\Validate-MDEState.ps1 -Mode RegFile -Path C:\Users\MichaelMortenSonne\Temp\DATA.reg -ExpectedOrgId 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx'

    Parses an already-exported .reg file offline (no registry access needed) and validates it,
    printing every collected registry value (all upload/heartbeat timestamps, raw error codes,
    DeviceTags, cached account details, etc.) for deep diagnosis.

.EXAMPLE
    .\Validate-MDEState.ps1 -Mode RegFile -Path C:\Collected-RegExports -ExpectedOrgId 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' -OutputCsvPath C:\Temp\bulk-mde-check.csv

    Bulk-validates a folder of .reg exports collected from many devices (e.g. via RMM/GPO startup
    script running `reg export "HKLM\SOFTWARE\Microsoft\Windows Advanced Threat Protection" <name>.reg`).

.EXAMPLE
    .\Validate-MDEState.ps1 -ExpectedOrgId 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' -ResolveTenantName

    Also resolves the MdeAadTenantId found on the device to its tenant display name/default
    domain - reusing an already-connected Connect-MgGraph session if one is active, otherwise via
    an unauthenticated lookup. No sign-in is ever required just to use -ResolveTenantName.

.EXAMPLE
    .\Validate-MDEState.ps1 -ExpectedOrgId 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' -OutputJsonPath C:\Temp\mde-check.json -JsonLines

    Checks the local machine and writes the result as newline-delimited JSON (NDJSON), ready to
    be collected at scale into Log Analytics - e.g. appended to a custom log file tailed by the
    Azure Monitor Agent, or POSTed as-is to the Logs Ingestion API/Data Collector API.

.NOTES
    Read-only script. It never writes to the registry and never imports the .reg files it parses.
    Exit code: 0 = every device OK, 1 = at least one issue found, 2 = a device could not be queried.

.CHANGELOG
    v. 1.0 29-12-2026 - First public release
    v. 1.1 30-12-2026 - Added -OutputJsonPath/-JsonLines for scale-friendly JSON output (e.g. Log Analytics)
    
#>
[CmdletBinding(DefaultParameterSetName = 'Live')]
param(
    # Selects live registry collection or offline parsing of exported .reg data.
    [Parameter(ParameterSetName = 'Live')]
    [Parameter(ParameterSetName = 'RegFile')]
    [ValidateSet('Live', 'RegFile')]
    [string]$Mode = 'Live',

    # One or more computers to query when running in Live mode.
    [Parameter(ParameterSetName = 'Live')]
    [string[]]$ComputerName = $env:COMPUTERNAME,

    # Optional credentials used for remote PowerShell remoting.
    [Parameter(ParameterSetName = 'Live')]
    [System.Management.Automation.PSCredential]$Credential,

    # Exported .reg file or folder to process in RegFile mode.
    [Parameter(Mandatory, ParameterSetName = 'RegFile')]
    [string]$Path,

    # One or more known-good Microsoft Defender for Endpoint OrgIds to accept.
    [string[]]$ExpectedOrgId, # = @('xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx'), # Set if you will check for your own default

    # One or more allowed UPN domains for the cached onboarding account.
    [string[]]$ExpectedUpnDomain,

    # Number of hours after which onboarding data is considered stale.
    [int]$StaleAfterHours = 48,

    # Also resolve each distinct MdeAadTenantId to its tenant display name/domain (unauthenticated lookup).
    [switch]$ResolveTenantName,

    # Optional destination for the generated CSV report.
    [string]$OutputCsvPath,

    # Optional destination for the generated JSON report (e.g. for Log Analytics ingestion).
    [string]$OutputJsonPath,

    # Writes -OutputJsonPath as newline-delimited JSON (one object per line) instead of a JSON array.
    [switch]$JsonLines
)

$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Core logic: read MDE onboarding info from a *live* registry (local or, via
# Invoke-Command, remote). Only reads values - never modifies anything.
# ---------------------------------------------------------------------------
function Get-MDEOnboardingStateLocal {
    # Nested helper so this stays a single self-contained function body - required because
    # Invoke-Command ships only this function's own script block to remote sessions.
    function ConvertFileTime($RawValue) {
        if ($null -eq $RawValue) { return $null }
        try {
            $fileTime = if ($RawValue -is [byte[]]) { [BitConverter]::ToInt64($RawValue, 0) } else { [int64]$RawValue }
            if ($fileTime -le 0) { return $null }
            [DateTime]::FromFileTime($fileTime)
        }
        catch { $null }
    }

    # Registry data
    $sensePath = 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status'
    $rootPath = 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection'
    $deviceTagsPath = 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\DeviceTags'
    $aadCachePath = Join-Path $sensePath 'AadAccountCache'
    $crashPath = 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Crash'
    $telLibPath = 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\TelLib'
    $eventlogMgrPath = Join-Path $telLibPath 'SevilleEventlogManager'
    $heartbeatPath = Join-Path $telLibPath 'HeartBeats\Seville'

    # Windows Defender Antivirus engine state - a second, independent set of registry data
    # (distinct from the Sense/MDE hive above) covering AV health signals: protection/tamper
    # state, signature/engine freshness, cloud-protection (MAPS) settings and a couple of
    # Exploit Guard counters. Useful alongside the onboarding data because a device can be
    # correctly onboarded to MDE while the local AV engine itself is unhealthy or tampered with.
    $defenderPath = 'HKLM:\SOFTWARE\Microsoft\Windows Defender'
    $defenderFeaturesPath = Join-Path $defenderPath 'Features'
    $sigUpdatesPath = Join-Path $defenderPath 'Signature Updates'
    $spynetPath = Join-Path $defenderPath 'Spynet'
    $reportingPath = Join-Path $defenderPath 'Reporting'
    $npPath = Join-Path $defenderPath 'Windows Defender Exploit Guard\Network Protection'
    $cfaAllowedPath = Join-Path $defenderPath 'Windows Defender Exploit Guard\Controlled Folder Access\AllowedApplications'
    $asrRulesPath = Join-Path $defenderPath 'Windows Defender Exploit Guard\ASR\Rules'

    $result = [ordered]@{
        ComputerName                            = $env:COMPUTERNAME
        SourceFile                              = $null
        Found                                   = $false
        OnboardingState                         = $null
        OnboardingText                          = 'Not found'
        OrgId                                   = $null
        SenseId                                 = $null
        MdeAadTenantId                          = $null
        DeviceAadId                             = $null
        DeviceAadIdFromCert                     = $null
        DeviceAadIdFromDsregcmd                 = $null
        DeviceAadCertThumbprint                 = $null
        DeviceAadCertNotBefore                  = $null
        DeviceAadCertNotAfter                   = $null
        DeviceAadCertDaysUntilExpiry            = $null
        OrgIdFromOnboardingBlob                 = $null
        PreviousOrgIds                          = @()
        GeoLocationUrl                          = $null
        Datacenter                              = $null
        VortexGeoLocation                       = $null
        OnboardingBlobVersion                   = $null
        LastConnected                           = $null
        SenseVersion                            = $null
        ConfigVersion                           = $null
        SenseExeVersion                         = $null
        AadAccounts                             = @()
        SecurityWorkspaceId                     = $null
        AzureResourceId                         = $null
        LastSuccessfulUploadTime                = $null
        LastSuccessfulRealtimeUploadTime        = $null
        LastSuccessfulNormalUploadTime          = $null
        LatencyDataLastUploadTime               = $null
        LastPersistedEventTime                  = $null
        SuccessfulConnections                   = $null
        FailedConnections                       = $null
        LastHttpError                           = $null
        SslCertValidationFailures               = $null
        LastSslCertError                        = $null
        LastHeartBeatTime                       = $null
        HeartBeatSequenceNumber                 = $null
        # Windows Defender Antivirus engine health - a second, independent registry hive
        # (HKLM:\SOFTWARE\Microsoft\Windows Defender) from the Sense/MDE data above. Raw
        # values only - friendly text decoding happens later in the shared report-building
        # step so it only needs to exist in one place for both Live and RegFile results.
        AvProductStatus                         = $null
        AvDisableAntiSpyware                    = $null
        AvDisableAntiVirus                      = $null
        AvPUAProtection                         = $null
        AvHybridModeEnabled                     = $null
        AvTamperProtection                      = $null
        AvTamperProtectionSource                = $null
        AvSenseOrgId                            = $null
        AvSenseEnabled                          = $null
        AvGeoPreferenceId                       = $null
        AvEngineVersion                         = $null
        AvSignatureVersion                      = $null
        AvSignatureBaseVersion                  = $null
        AvSignatureAppliedTime                  = $null
        AvAntispywareSignatureVersion           = $null
        AvAntispywareSignatureAppliedTime       = $null
        AvSignaturesLastUpdated                 = $null
        AvSignatureUpdateLastAttempted          = $null
        AvPlatformLastUpdated                   = $null
        AvAiModelsVersion                       = $null
        AvCloudProtectionLevel                  = $null
        AvSampleSubmissionConsent               = $null
        AvNetworkProtection                     = $null
        AvControlledFolderAccessAllowedAppCount = $null
        AvAsrRuleCount                          = $null
        AvAsrRulesDetail                        = $null
        AvLastRebootTime                        = $null
        # Internal flags (not shown/exported) tracking which optional registry
        # sub-keys were actually present, so null fields can be explained.
        HasOnboardingBlob                       = $false
        HasMdeAadTenantIdMapping                = $false
        HasDeviceTags                           = $false
        HasCrashInfo                            = $false
        HasTelLibInfo                           = $false
        HasEventLogManagerInfo                  = $false
        HasHeartbeatInfo                        = $false
        HasDefenderRoot                         = $false
        HasDefenderFeatures                     = $false
        HasSignatureUpdates                     = $false
        HasSpynet                               = $false
        HasNetworkProtection                    = $false
        HasControlledFolderAccess               = $false
        HasAsrRules                             = $false
        HasReporting                            = $false
        Error                                   = $null
    }

    try {
        if (-not (Test-Path $sensePath)) {
            $result.OnboardingText = 'MDE Status key not present - device has never onboarded (or Sense has not started yet)'
            return [pscustomobject]$result
        }

        $status = Get-ItemProperty -Path $sensePath -ErrorAction Stop
        $result.Found = $true
        $result.OrgId = $status.OrgId
        $result.SenseVersion = $status.MsSenseDllVersion
        $result.ConfigVersion = $status.ConfigurationVersion

        $state = $status.OnboardingState
        $result.OnboardingState = $state
        $result.OnboardingText = switch ($state) {
            1 { 'Onboarded' }
            0 { 'Not onboarded / onboarding failed' }
            $null { 'Unknown (value missing)' }
            default { "Unknown (raw value $state)" }
        }

        $result.LastConnected = ConvertFileTime $status.LastConnected

        if (Test-Path $rootPath) {
            $root = Get-ItemProperty -Path $rootPath -ErrorAction SilentlyContinue
            $result.SenseId = $root.senseId
            if ($root.OnboardedInfo) {
                try {
                    # OnboardedInfo is the signed onboarding package: an outer JSON object whose
                    # "body" property is itself a JSON string containing orgId/previousOrgIds/etc.
                    $outer = $root.OnboardedInfo | ConvertFrom-Json -ErrorAction Stop
                    $inner = $outer.body | ConvertFrom-Json -ErrorAction Stop
                    $result.OrgIdFromOnboardingBlob = $inner.orgId
                    $result.PreviousOrgIds = @($inner.previousOrgIds)
                    $result.GeoLocationUrl = $inner.geoLocationUrl
                    $result.Datacenter = $inner.datacenter
                    $result.VortexGeoLocation = $inner.vortexGeoLocation
                    $result.OnboardingBlobVersion = $inner.version
                    $result.HasOnboardingBlob = $true
                }
                catch {
                    # Leave onboarding-blob fields null if the payload can't be parsed.
                }
            }
            if ($root.MDEAadTenantIdMapping) {
                try {
                    # MDEAadTenantIdMapping is a signed configuration-module package (same
                    # outer "body" JSON envelope as OnboardedInfo), but the Entra tenant ID is
                    # nested one level deeper, inside body.cmd.data, itself a JSON string.
                    $tenantOuter = $root.MDEAadTenantIdMapping | ConvertFrom-Json -ErrorAction Stop
                    $tenantBody = $tenantOuter.body | ConvertFrom-Json -ErrorAction Stop
                    $tenantData = $tenantBody.cmd.data | ConvertFrom-Json -ErrorAction Stop
                    $result.MdeAadTenantId = $tenantData.mdeAadTenantId
                    $result.HasMdeAadTenantIdMapping = $true
                }
                catch {
                    # Leave MdeAadTenantId null if the payload can't be parsed.
                }
            }
        }

        # The device's own Entra ID (Azure AD) DeviceId is *not* stored as a plain registry
        # value anywhere - it's only embedded in the Subject of the device's
        # MS-Organization-Access certificate (issued during Entra join), and separately
        # reported by `dsregcmd /status`. Collect both independently (rather than short-
        # circuiting on the first hit) so a mismatch between the two can be flagged.
        try {
            $orgAccessCert = Get-ChildItem -Path 'Cert:\LocalMachine\My' -ErrorAction SilentlyContinue |
            Where-Object { $_.Issuer -match 'CN=MS-Organization-Access' -and $_.Subject -match '^CN=([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})' } |
            Select-Object -First 1
            if ($orgAccessCert) {
                $result.DeviceAadIdFromCert = $Matches[1]
                $result.DeviceAadCertThumbprint = $orgAccessCert.Thumbprint
                $result.DeviceAadCertNotBefore = $orgAccessCert.NotBefore
                $result.DeviceAadCertNotAfter = $orgAccessCert.NotAfter
                $result.DeviceAadCertDaysUntilExpiry = [Math]::Floor(($orgAccessCert.NotAfter - (Get-Date)).TotalDays)
            }
        }
        catch {
            # Certificate store may not be accessible (e.g. restricted remoting session).
        }
        try {
            $deviceIdLine = & dsregcmd.exe /status 2>$null | Select-String -Pattern '^\s*DeviceId\s*:\s*([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\s*$'
            if ($deviceIdLine) { $result.DeviceAadIdFromDsregcmd = $deviceIdLine.Matches[0].Groups[1].Value }
        }
        catch {
            # dsregcmd not available or failed.
        }
        # Prefer the certificate (faster, no process spawn), fall back to dsregcmd.
        $result.DeviceAadId = if ($result.DeviceAadIdFromCert) { $result.DeviceAadIdFromCert } else { $result.DeviceAadIdFromDsregcmd }

        if (Test-Path $aadCachePath) {
            $accounts = foreach ($sidKey in Get-ChildItem -Path $aadCachePath -ErrorAction SilentlyContinue) {
                $props = Get-ItemProperty -Path $sidKey.PSPath -ErrorAction SilentlyContinue
                [pscustomobject]@{
                    Sid       = $sidKey.PSChildName
                    Upn       = $props.AadUserUpn
                    AadUserId = $props.AadUserId
                }
            }
            $result.AadAccounts = @($accounts)
        }

        if (Test-Path $deviceTagsPath) {
            $tags = Get-ItemProperty -Path $deviceTagsPath -ErrorAction SilentlyContinue
            $result.SecurityWorkspaceId = $tags.SecurityWorkspaceId
            $result.AzureResourceId = $tags.AzureResourceId
            $result.HasDeviceTags = $true
        }

        if (Test-Path $crashPath) {
            $crash = Get-ItemProperty -Path $crashPath -ErrorAction SilentlyContinue
            $result.SenseExeVersion = $crash.UehSenseExeVersion
            $result.HasCrashInfo = $true
        }

        if (Test-Path $telLibPath) {
            $tel = Get-ItemProperty -Path $telLibPath -ErrorAction SilentlyContinue
            $result.LastSuccessfulUploadTime = ConvertFileTime $tel.LastSuccessfulUploadTime
            $result.LastSuccessfulRealtimeUploadTime = ConvertFileTime $tel.LastSuccessfulRealtimeUploadTime
            $result.LastSuccessfulNormalUploadTime = ConvertFileTime $tel.LastSuccessfulNormalUploadTime
            $result.LatencyDataLastUploadTime = ConvertFileTime $tel.LatencyDataLastUploadTime
            $result.LastPersistedEventTime = ConvertFileTime $tel.LastPersistedEventTime
            $result.HasTelLibInfo = $true
        }

        if (Test-Path $eventlogMgrPath) {
            $evt = Get-ItemProperty -Path $eventlogMgrPath -ErrorAction SilentlyContinue
            $result.SuccessfulConnections = $evt.SuccessfulConnections
            $result.FailedConnections = $evt.FailedConnections
            $result.LastHttpError = $evt.LastHttpError
            $result.SslCertValidationFailures = $evt.SslCertValidationFailures
            $result.LastSslCertError = $evt.LastSslCertError
            $result.HasEventLogManagerInfo = $true
        }

        if (Test-Path $heartbeatPath) {
            $hb = Get-ItemProperty -Path $heartbeatPath -ErrorAction SilentlyContinue
            $result.LastHeartBeatTime = ConvertFileTime $hb.LastHeartBeatTime
            $result.HeartBeatSequenceNumber = $hb.HeartBeatSequenceNumber
            $result.HasHeartbeatInfo = $true
        }

        # Windows Defender Antivirus engine state (separate hive - see comment above).
        if (Test-Path $defenderPath) {
            $def = Get-ItemProperty -Path $defenderPath -ErrorAction SilentlyContinue
            $result.AvProductStatus = $def.ProductStatus
            $result.AvDisableAntiSpyware = $def.DisableAntiSpyware
            $result.AvDisableAntiVirus = $def.DisableAntiVirus
            $result.AvPUAProtection = $def.PUAProtection
            $result.AvHybridModeEnabled = $def.HybridModeEnabled
            $result.HasDefenderRoot = $true
        }

        if (Test-Path $defenderFeaturesPath) {
            $feat = Get-ItemProperty -Path $defenderFeaturesPath -ErrorAction SilentlyContinue
            $result.AvTamperProtection = $feat.TamperProtection
            $result.AvTamperProtectionSource = $feat.TamperProtectionSource
            $result.AvSenseOrgId = $feat.SenseOrgId
            $result.AvSenseEnabled = $feat.SenseEnabled
            $result.AvGeoPreferenceId = $feat.GeoPreferenceId
            $result.HasDefenderFeatures = $true
        }

        if (Test-Path $sigUpdatesPath) {
            $sig = Get-ItemProperty -Path $sigUpdatesPath -ErrorAction SilentlyContinue
            $result.AvEngineVersion = $sig.EngineVersion
            $result.AvSignatureVersion = $sig.AVSignatureVersion
            $result.AvSignatureBaseVersion = $sig.AVSignatureBaseVersion
            $result.AvSignatureAppliedTime = ConvertFileTime $sig.AVSignatureApplied
            $result.AvAntispywareSignatureVersion = $sig.ASSignatureVersion
            $result.AvAntispywareSignatureAppliedTime = ConvertFileTime $sig.ASSignatureApplied
            $result.AvSignaturesLastUpdated = ConvertFileTime $sig.SignaturesLastUpdated
            $result.AvSignatureUpdateLastAttempted = ConvertFileTime $sig.SignatureUpdateLastAttempted
            $result.AvPlatformLastUpdated = ConvertFileTime $sig.PlatformLastUpdated
            $result.AvAiModelsVersion = $sig.MpAiModelsVersion
            $result.HasSignatureUpdates = $true
        }

        if (Test-Path $spynetPath) {
            $spynet = Get-ItemProperty -Path $spynetPath -ErrorAction SilentlyContinue
            $result.AvCloudProtectionLevel = $spynet.SpyNetReporting
            $result.AvSampleSubmissionConsent = $spynet.SubmitSamplesConsent
            $result.HasSpynet = $true
        }

        if (Test-Path $npPath) {
            $np = Get-ItemProperty -Path $npPath -ErrorAction SilentlyContinue
            $result.AvNetworkProtection = $np.EnableNetworkProtection
            $result.HasNetworkProtection = $true
        }

        if (Test-Path $cfaAllowedPath) {
            $cfa = Get-ItemProperty -Path $cfaAllowedPath -ErrorAction SilentlyContinue
            $result.AvControlledFolderAccessAllowedAppCount = @($cfa.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' }).Count
            $result.HasControlledFolderAccess = $true
        }

        if (Test-Path $asrRulesPath) {
            $asr = Get-ItemProperty -Path $asrRulesPath -ErrorAction SilentlyContinue
            $asrRuleProps = @($asr.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' })
            $result.AvAsrRuleCount = $asrRuleProps.Count
            $result.AvAsrRulesDetail = ($asrRuleProps | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join '; '
            $result.HasAsrRules = $true
        }

        if (Test-Path $reportingPath) {
            $reporting = Get-ItemProperty -Path $reportingPath -ErrorAction SilentlyContinue
            $result.AvLastRebootTime = ConvertFileTime $reporting.LastRebootTime
            $result.HasReporting = $true
        }
    }
    catch {
        $result.Error = $_.Exception.Message
    }

    [pscustomobject]$result
}

# ---------------------------------------------------------------------------
# Shared helpers for RegFile parsing and for decoding Win32/WinINet error
# codes found in LastHttpError / LastSslCertError (used after collection, for
# both Live and RegFile results, since remote Live results are plain data by
# the time they come back from Invoke-Command).
# ---------------------------------------------------------------------------
function ConvertFrom-RegFileTimeHex {
    param([string]$HexCsv)
    if (-not $HexCsv) { return $null }
    try {
        $bytes = ($HexCsv -split ',') | ForEach-Object { [Convert]::ToByte($_.Trim(), 16) }
        $fileTime = [BitConverter]::ToInt64([byte[]]$bytes, 0)
        if ($fileTime -le 0) { return $null }
        [DateTime]::FromFileTime($fileTime)
    }
    catch { $null }
}

function Get-FriendlyWinError {
    param($Code)
    if ($null -eq $Code -or $Code -eq 0) { return $null }

    # Confirmed descriptions from https://learn.microsoft.com/windows/win32/wininet/wininet-errors
    # and https://learn.microsoft.com/windows/win32/winhttp/error-messages (shared code range).
    $errorMap = @{
        12002 = 'The request has timed out.'
        12003 = 'An extended error was returned from the server.'
        12004 = 'An internal error has occurred.'
        12005 = 'The URL is invalid.'
        12007 = 'The server name could not be resolved (DNS failure).'
        12029 = 'The attempt to connect to the server failed.'
        12030 = 'The connection with the server was terminated/aborted.'
        12031 = 'The connection with the server was reset.'
        12037 = 'SSL certificate date is invalid (expired or not yet valid).'
        12045 = 'The certificate authority that generated the server certificate is not trusted.'
        12052 = 'Data being submitted to an SSL connection is being redirected to a non-SSL connection.'
        12057 = 'Revocation check of the SSL certificate failed.'
        12152 = 'The server response could not be parsed (invalid HTTP server response).'
        12157 = 'Internal error loading the SSL libraries (security channel error).'
        12163 = 'The internet connection has been lost.'
        12164 = 'The website or server is unreachable.'
        12169 = 'The SSL certificate is invalid.'
        12170 = 'The SSL certificate was revoked.'
        12175 = 'Content decoding failed.'
    }

    # The registry provider returns high-bit-set DWORDs as UInt32 on a live system, but a
    # value parsed from .reg text via [Convert]::ToInt32(hex,16) comes back as a negative
    # Int32 - a plain [uint32] cast throws for negative input instead of reinterpreting the
    # bit pattern, so normalize through Int64 and mask first.
    $u = [uint32]([int64]$Code -band 0xFFFFFFFFL)
    # Sense sometimes logs these as a bare Win32/WinINet code (e.g. 12029) and sometimes as an
    # HRESULT wrapping that same code (FACILITY_WIN32, 0x8007xxxx) - handle both.
    $win32Code = if (($u -shr 16) -eq 0x8007) { [int]($u -band 0xFFFF) } else { [int]$u }

    $desc = $errorMap[$win32Code]
    if (-not $desc) { $desc = 'See https://learn.microsoft.com/windows/win32/wininet/wininet-errors' }
    '0x{0:X8} ({1}): {2}' -f $u, $win32Code, $desc
}

function Format-RawCode {
    # Shows a raw numeric error code alongside its hex form, e.g. "2147954429 (0x80072EFD)",
    # so it's self-explanatory without having to cross-reference the decoded sibling field.
    param($Code)
    if ($null -eq $Code -or $Code -eq 0) { return $Code }
    $u = [uint32]([int64]$Code -band 0xFFFFFFFFL)
    '{0} (0x{1:X8})' -f $Code, $u
}

function Get-DefenderEnumText {
    # Decodes small Windows Defender Antivirus registry enum values into the same friendly
    # text used by the equivalent Set-MpPreference/Get-MpPreference cmdlet setting.
    param(
        [ValidateSet('PUAProtection', 'CloudProtectionLevel', 'SampleSubmissionConsent', 'NetworkProtection', 'TamperProtection')]
        [string]$EnumName,
        $Value
    )
    if ($null -eq $Value) { return $null }
    $v = [int]$Value
    switch ($EnumName) {
        'PUAProtection' { switch ($v) { 0 { 'Disabled' } 1 { 'Enabled (Block)' } 2 { 'Audit Mode' } default { "Unknown ($v)" } } }
        'CloudProtectionLevel' { switch ($v) { 0 { 'Disabled' } 1 { 'Basic' } 2 { 'Advanced (MAPS)' } default { "Unknown ($v)" } } }
        'SampleSubmissionConsent' { switch ($v) { 0 { 'Always Prompt' } 1 { 'Send Safe Samples' } 2 { 'Never Send' } 3 { 'Send All Samples' } default { "Unknown ($v)" } } }
        'NetworkProtection' { switch ($v) { 0 { 'Disabled' } 1 { 'Enabled (Block)' } 2 { 'Audit Mode' } default { "Unknown ($v)" } } }
        # TamperProtection's underlying bitmask/source values beyond "zero vs non-zero" are not
        # publicly documented by Microsoft, so only the on/off state is asserted here.
        'TamperProtection' { if ($v -eq 0) { 'Disabled' } else { "Enabled (raw $v)" } }
    }
}

function Get-AsrRuleModeText {
    # Decodes an Attack Surface Reduction rule's configured action - see
    # https://learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-reference
    param($Mode)
    switch ([int]$Mode) {
        0 { 'Disabled' }
        1 { 'Block' }
        2 { 'Audit' }
        6 { 'Warn' }
        default { "Unknown ($Mode)" }
    }
}

# ---------------------------------------------------------------------------
# Explains *why* a given collected field has no value, instead of leaving the
# detailed display blank, based on which optional registry sub-keys/sections
# were actually present on the device (tracked via the Has* flags set during
# collection) and which collection mode was used.
# ---------------------------------------------------------------------------
function Get-MDENullReason {
    param([string]$FieldName, $Info, [string]$Mode, [bool]$ResolveTenantName)

    switch ($FieldName) {
        'OrgId' { 'MDE Status registry key not found - device has never onboarded' }
        'SenseId' { 'senseId value not present under the root registry key' }
        'MdeAadTenantId' {
            if (-not $Info.HasMdeAadTenantIdMapping) { 'no MDEAadTenantIdMapping signed configuration module found/parsable in the registry' }
            else { 'mdeAadTenantId not present in the signed configuration module' }
        }
        { $_ -in 'MdeTenantDisplayName', 'MdeTenantDefaultDomainName', 'MdeTenantFederationBrandName', 'MdeTenantCloud', 'MdeTenantRegion', 'MdeTenantIssuer', 'MdeTenantLookupDate', 'MdeTenantLookupSource' } {
            if (-not $ResolveTenantName) { 'tenant name lookup was not requested - pass -ResolveTenantName to resolve it' }
            elseif (-not $Info.MdeAadTenantId) { 'no MdeAadTenantId available to look up (see reason above)' }
            else { 'tenant lookup did not return a value for this field - see MdeTenantLookupError' }
        }
        'MdeTenantLookupError' {
            if (-not $ResolveTenantName) { 'tenant name lookup was not requested - pass -ResolveTenantName to resolve it' }
            else { 'no error occurred during tenant lookup (healthy)' }
        }
        'DeviceLink' {
            if (-not $Info.SenseId -and -not $Info.MdeAadTenantId) { 'cannot build link - missing both SenseId and MdeAadTenantId' }
            elseif (-not $Info.SenseId) { 'cannot build link - missing SenseId' }
            else { 'cannot build link - missing MdeAadTenantId' }
        }
        'DeviceAadId' {
            if ($Mode -ne 'Live') { 'only available in -Mode Live (requires reading the certificate store or dsregcmd, not present in a .reg export)' }
            else { 'no MS-Organization-Access certificate found and dsregcmd did not report a DeviceId (device may not be Entra-joined)' }
        }
        'DeviceAadIdFromCert' {
            if ($Mode -ne 'Live') { 'only available in -Mode Live (certificate store is not present in a .reg export)' }
            else { 'no MS-Organization-Access certificate found in Cert:\LocalMachine\My (or not readable)' }
        }
        'DeviceAadIdFromDsregcmd' {
            if ($Mode -ne 'Live') { 'only available in -Mode Live (dsregcmd cannot run against a .reg export)' }
            else { 'dsregcmd /status did not report a DeviceId (device may not be Entra-joined, or dsregcmd.exe is unavailable)' }
        }
        { $_ -in 'DeviceAadCertThumbprint', 'DeviceAadCertNotBefore', 'DeviceAadCertNotAfter', 'DeviceAadCertDaysUntilExpiry' } {
            if ($Mode -ne 'Live') { 'only available in -Mode Live (certificate store is not present in a .reg export)' }
            else { 'no MS-Organization-Access certificate found in Cert:\LocalMachine\My (or not readable)' }
        }
        'SenseVersion' { 'MsSenseDllVersion value not present under the Status key' }
        'ConfigVersion' { 'ConfigurationVersion value not present under the Status key' }
        'LastConnected' { 'no LastConnected timestamp recorded under the Status key' }
        { $_ -in 'OrgIdFromOnboardingBlob', 'GeoLocationUrl', 'Datacenter', 'VortexGeoLocation', 'OnboardingBlobVersion' } {
            if (-not $Info.HasOnboardingBlob) { 'no OnboardedInfo signed onboarding package found/parsable in the registry' }
            else { 'value not present in the signed onboarding package' }
        }
        'PreviousOrgIds' {
            if (-not $Info.HasOnboardingBlob) { 'no OnboardedInfo signed onboarding package found/parsable in the registry' }
            else { 'device has no prior tenant onboarding history (normal if only ever onboarded once)' }
        }
        { $_ -in 'SecurityWorkspaceId', 'AzureResourceId' } {
            if (-not $Info.HasDeviceTags) { 'no DeviceTags registry key found - device is not Azure Arc-onboarded' }
            else { 'value not present under the DeviceTags key' }
        }
        'SenseExeVersion' {
            if (-not $Info.HasCrashInfo) { 'no Crash registry key found' }
            else { 'UehSenseExeVersion value not present under the Crash key' }
        }
        { $_ -in 'LastSuccessfulUploadTime', 'LastSuccessfulRealtimeUploadTime', 'LastSuccessfulNormalUploadTime', 'LatencyDataLastUploadTime', 'LastPersistedEventTime' } {
            if (-not $Info.HasTelLibInfo) { 'no TelLib registry key found' }
            else { "$FieldName not recorded yet" }
        }
        { $_ -in 'SuccessfulConnections', 'FailedConnections', 'LastHttpError', 'LastHttpErrorRaw', 'SslCertValidationFailures', 'LastSslCertError', 'LastSslCertErrorRaw' } {
            if (-not $Info.HasEventLogManagerInfo) { 'no TelLib\SevilleEventlogManager registry key found' }
            else { "$FieldName not recorded (healthy - nothing to report)" }
        }
        { $_ -in 'LastHeartBeatTime', 'HeartBeatSequenceNumber' } {
            if (-not $Info.HasHeartbeatInfo) { 'no TelLib\HeartBeats\Seville registry key found' }
            else { "$FieldName not recorded yet" }
        }
        'SourceFile' {
            if ($Mode -ne 'RegFile') { 'only populated in -Mode RegFile; this device was collected live' }
            else { 'source file path not recorded' }
        }
        'RawError' { 'no error occurred during collection (healthy)' }
        { $_ -in 'CachedUpns', 'CachedAccountsDetail' } { 'no cached Entra ID accounts found under AadAccountCache' }
        { $_ -in 'AvProductStatus', 'AvAntiVirusEnabled', 'AvAntiSpywareEnabled', 'AvPUAProtection', 'AvHybridModeEnabled' } {
            if (-not $Info.HasDefenderRoot) { 'no Windows Defender registry key found (AV engine may not be installed/running)' }
            else { "$FieldName value not present under the Windows Defender key" }
        }
        { $_ -in 'AvTamperProtection', 'AvTamperProtectionSource', 'AvSenseOrgId', 'AvSenseEnabled', 'AvGeoPreferenceId' } {
            if (-not $Info.HasDefenderFeatures) { 'no Windows Defender\Features registry key found' }
            else { "$FieldName value not present under the Windows Defender\Features key" }
        }
        { $_ -in 'AvEngineVersion', 'AvSignatureVersion', 'AvSignatureBaseVersion', 'AvSignatureAppliedTime', 'AvAntispywareSignatureVersion', 'AvAntispywareSignatureAppliedTime', 'AvSignaturesLastUpdated', 'AvSignatureUpdateLastAttempted', 'AvPlatformLastUpdated', 'AvAiModelsVersion' } {
            if (-not $Info.HasSignatureUpdates) { 'no Windows Defender\Signature Updates registry key found' }
            else { "$FieldName value not present under the Signature Updates key" }
        }
        { $_ -in 'AvCloudProtectionLevel', 'AvSampleSubmissionConsent' } {
            if (-not $Info.HasSpynet) { 'no Windows Defender\Spynet registry key found' }
            else { "$FieldName value not present under the Spynet key" }
        }
        'AvNetworkProtection' {
            if (-not $Info.HasNetworkProtection) { 'no Windows Defender Exploit Guard\Network Protection registry key found' }
            else { 'EnableNetworkProtection value not present' }
        }
        'AvControlledFolderAccessAllowedAppCount' {
            if (-not $Info.HasControlledFolderAccess) { 'no Controlled Folder Access\AllowedApplications registry key found' }
            else { 'no allowed applications configured' }
        }
        { $_ -in 'AvAsrRuleCount', 'AvAsrRulesDetail' } {
            if (-not $Info.HasAsrRules) { 'no Windows Defender Exploit Guard\ASR\Rules registry key found' }
            else { 'no ASR rules configured' }
        }
        'AvLastRebootTime' {
            if (-not $Info.HasReporting) { 'no Windows Defender\Reporting registry key found' }
            else { 'LastRebootTime value not present under the Reporting key' }
        }
        default { 'no value recorded' }
    }
}

# ---------------------------------------------------------------------------
# Offline parsing of an exported .reg file (e.g. DATA.reg) - no registry
# access or import required. Handles the UTF-16 encoding regedit normally
# exports .reg files with.
# ---------------------------------------------------------------------------
function Get-MDEOnboardingStateFromRegFile {
    param([Parameter(Mandatory)][string]$FilePath)

    $result = [ordered]@{
        ComputerName                            = [IO.Path]::GetFileNameWithoutExtension($FilePath)
        SourceFile                              = $FilePath
        Found                                   = $false
        OnboardingState                         = $null
        OnboardingText                          = 'Not found'
        OrgId                                   = $null
        SenseId                                 = $null
        MdeAadTenantId                          = $null
        DeviceAadId                             = $null
        DeviceAadIdFromCert                     = $null
        DeviceAadIdFromDsregcmd                 = $null
        DeviceAadCertThumbprint                 = $null
        DeviceAadCertNotBefore                  = $null
        DeviceAadCertNotAfter                   = $null
        DeviceAadCertDaysUntilExpiry            = $null
        OrgIdFromOnboardingBlob                 = $null
        PreviousOrgIds                          = @()
        GeoLocationUrl                          = $null
        Datacenter                              = $null
        VortexGeoLocation                       = $null
        OnboardingBlobVersion                   = $null
        LastConnected                           = $null
        SenseVersion                            = $null
        ConfigVersion                           = $null
        SenseExeVersion                         = $null
        AadAccounts                             = @()
        SecurityWorkspaceId                     = $null
        AzureResourceId                         = $null
        LastSuccessfulUploadTime                = $null
        LastSuccessfulRealtimeUploadTime        = $null
        LastSuccessfulNormalUploadTime          = $null
        LatencyDataLastUploadTime               = $null
        LastPersistedEventTime                  = $null
        SuccessfulConnections                   = $null
        FailedConnections                       = $null
        LastHttpError                           = $null
        SslCertValidationFailures               = $null
        LastSslCertError                        = $null
        LastHeartBeatTime                       = $null
        HeartBeatSequenceNumber                 = $null
        # Windows Defender Antivirus engine health - a second, independent registry hive
        # (HKLM:\SOFTWARE\Microsoft\Windows Defender) from the Sense/MDE data above. Raw
        # values only - friendly text decoding happens later in the shared report-building
        # step so it only needs to exist in one place for both Live and RegFile results.
        AvProductStatus                         = $null
        AvDisableAntiSpyware                    = $null
        AvDisableAntiVirus                      = $null
        AvPUAProtection                         = $null
        AvHybridModeEnabled                     = $null
        AvTamperProtection                      = $null
        AvTamperProtectionSource                = $null
        AvSenseOrgId                            = $null
        AvSenseEnabled                          = $null
        AvGeoPreferenceId                       = $null
        AvEngineVersion                         = $null
        AvSignatureVersion                      = $null
        AvSignatureBaseVersion                  = $null
        AvSignatureAppliedTime                  = $null
        AvAntispywareSignatureVersion           = $null
        AvAntispywareSignatureAppliedTime       = $null
        AvSignaturesLastUpdated                 = $null
        AvSignatureUpdateLastAttempted          = $null
        AvPlatformLastUpdated                   = $null
        AvAiModelsVersion                       = $null
        AvCloudProtectionLevel                  = $null
        AvSampleSubmissionConsent               = $null
        AvNetworkProtection                     = $null
        AvControlledFolderAccessAllowedAppCount = $null
        AvAsrRuleCount                          = $null
        AvAsrRulesDetail                        = $null
        AvLastRebootTime                        = $null
        # Internal flags (not shown/exported) tracking which optional registry
        # sub-keys were actually present, so null fields can be explained.
        HasOnboardingBlob                       = $false
        HasMdeAadTenantIdMapping                = $false
        HasDeviceTags                           = $false
        HasCrashInfo                            = $false
        HasTelLibInfo                           = $false
        HasEventLogManagerInfo                  = $false
        HasHeartbeatInfo                        = $false
        HasDefenderRoot                         = $false
        HasDefenderFeatures                     = $false
        HasSignatureUpdates                     = $false
        HasSpynet                               = $false
        HasNetworkProtection                    = $false
        HasControlledFolderAccess               = $false
        HasAsrRules                             = $false
        HasReporting                            = $false
        Error                                   = $null
    }

    try {
        # Try read file data
        $content = [IO.File]::ReadAllText($FilePath)

        # Normalize line endings and undo reg-file line continuations ("...\" + newline).
        $content = $content -replace "`r`n", "`n"
        $content = $content -replace '\\\n[ \t]*', ''

        # Filter for data. A device/export without any MDE (Sense) onboarding data at all - e.g.
        # a plain Windows Defender Antivirus registry export - still falls through to parse the
        # independent Windows Defender AV section further below, instead of bailing out early.
        $sectionPattern = '(?ms)^\[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Advanced Threat Protection\\Status\]\n(.*?)(?=\n\[|\z)'
        $sectionMatch = [regex]::Match($content, $sectionPattern)
        $statusBlock = ''
        if (-not $sectionMatch.Success) {
            $result.OnboardingText = 'MDE Status key not present in this export'
        }
        else {
            $result.Found = $true
            $statusBlock = $sectionMatch.Groups[1].Value

            # Match find data
            if ($statusBlock -match '"OrgId"="([0-9a-fA-F-]+)"') {
                $result.OrgId = $Matches[1]
            }
            if ($statusBlock -match '"OnboardingState"=dword:([0-9a-fA-F]+)') {
                $result.OnboardingState = [Convert]::ToInt32($Matches[1], 16)
            }
        }

        # OnboardedInfo and senseId/MDEAadTenantIdMapping all live directly under the root key
        # (not under \Status). OnboardedInfo is the signed onboarding package: an outer JSON
        # object whose "body" property is itself a JSON string containing orgId/previousOrgIds/
        # datacenter/etc. .reg text double-escapes quotes and backslashes for REG_SZ, so
        # unescape one layer before handing it to ConvertFrom-Json (which then unescapes the
        # inner JSON automatically when decoding the "body" string).
        $rootSectionPattern = '(?ms)^\[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Advanced Threat Protection\]\n(.*?)(?=\n\[|\z)'
        $rootMatch = [regex]::Match($content, $rootSectionPattern)
        if ($rootMatch.Success) {
            $rootBlock = $rootMatch.Groups[1].Value
            if ($rootBlock -match '"senseId"="([^"]+)"') {
                $result.SenseId = $Matches[1]
            }
            if ($rootBlock -match '"OnboardedInfo"="((?:[^"\\]|\\.)*)"') {
                try {
                    $unescaped = [regex]::Replace($Matches[1], '\\(.)', '$1')
                    $outer = $unescaped | ConvertFrom-Json -ErrorAction Stop
                    $inner = $outer.body | ConvertFrom-Json -ErrorAction Stop
                    $result.OrgIdFromOnboardingBlob = $inner.orgId
                    $result.PreviousOrgIds = @($inner.previousOrgIds)
                    $result.GeoLocationUrl = $inner.geoLocationUrl
                    $result.Datacenter = $inner.datacenter
                    $result.VortexGeoLocation = $inner.vortexGeoLocation
                    $result.OnboardingBlobVersion = $inner.version
                    $result.HasOnboardingBlob = $true
                }
                catch {
                    # Leave onboarding-blob fields null if the payload can't be parsed.
                }
            }
            if ($rootBlock -match '"MDEAadTenantIdMapping"="((?:[^"\\]|\\.)*)"') {
                try {
                    # Same signed envelope shape as OnboardedInfo, but the Entra tenant ID is
                    # nested one level deeper, inside body.cmd.data, itself a JSON string.
                    $unescapedTenant = [regex]::Replace($Matches[1], '\\(.)', '$1')
                    $tenantOuter = $unescapedTenant | ConvertFrom-Json -ErrorAction Stop
                    $tenantBody = $tenantOuter.body | ConvertFrom-Json -ErrorAction Stop
                    $tenantData = $tenantBody.cmd.data | ConvertFrom-Json -ErrorAction Stop
                    $result.MdeAadTenantId = $tenantData.mdeAadTenantId
                    $result.HasMdeAadTenantIdMapping = $true
                }
                catch {
                    # Leave MdeAadTenantId null if the payload can't be parsed.
                }
            }
        }
        if ($statusBlock -match '"MsSenseDllVersion"="([^"]+)"') {
            $result.SenseVersion = $Matches[1]
        }
        if ($statusBlock -match '"ConfigurationVersion"="([^"]+)"') {
            $result.ConfigVersion = $Matches[1]
        }
        if ($statusBlock -match '"LastConnected"=hex\(b\):([0-9a-fA-F,]+)') {
            $result.LastConnected = ConvertFrom-RegFileTimeHex $Matches[1]
        }

        if ($sectionMatch.Success) {
            $result.OnboardingText = switch ($result.OnboardingState) {
                1 { 'Onboarded' }
                0 { 'Not onboarded / onboarding failed' }
                $null { 'Unknown (value missing)' }
                default { "Unknown (raw value $($result.OnboardingState))" }
            }
        }

        $aadSectionPattern = '(?ms)^\[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Advanced Threat Protection\\Status\\AadAccountCache\\([^\]]+)\]\n(.*?)(?=\n\[|\z)'
        $aadMatches = [regex]::Matches($content, $aadSectionPattern)
        $accounts = foreach ($m in $aadMatches) {
            $block = $m.Groups[2].Value
            $upn = if ($block -match '"AadUserUpn"="([^"]*)"') { $Matches[1] } else { $null }
            $userId = if ($block -match '"AadUserId"="([^"]*)"') { $Matches[1] } else { $null }
            if ($upn -or $userId) {
                [pscustomobject]@{ Sid = $m.Groups[1].Value; Upn = $upn; AadUserId = $userId }
            }
        }
        $result.AadAccounts = @($accounts)

        $tagsSectionPattern = '(?ms)^\[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Advanced Threat Protection\\DeviceTags\]\n(.*?)(?=\n\[|\z)'
        $tagsMatch = [regex]::Match($content, $tagsSectionPattern)
        if ($tagsMatch.Success) {
            $tagsBlock = $tagsMatch.Groups[1].Value
            if ($tagsBlock -match '"SecurityWorkspaceId"="([^"]+)"') { $result.SecurityWorkspaceId = $Matches[1] }
            if ($tagsBlock -match '"AzureResourceId"="([^"]+)"') { $result.AzureResourceId = $Matches[1] }
            $result.HasDeviceTags = $true
        }

        $crashSectionPattern = '(?ms)^\[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Advanced Threat Protection\\Crash\]\n(.*?)(?=\n\[|\z)'
        $crashMatch = [regex]::Match($content, $crashSectionPattern)
        if ($crashMatch.Success -and $crashMatch.Groups[1].Value -match '"UehSenseExeVersion"="([^"]+)"') {
            $result.SenseExeVersion = $Matches[1]
            $result.HasCrashInfo = $true
        }

        $telLibSectionPattern = '(?ms)^\[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Advanced Threat Protection\\TelLib\]\n(.*?)(?=\n\[|\z)'
        $telLibMatch = [regex]::Match($content, $telLibSectionPattern)
        if ($telLibMatch.Success) {
            $telBlock = $telLibMatch.Groups[1].Value
            foreach ($field in 'LastSuccessfulUploadTime', 'LastSuccessfulRealtimeUploadTime', 'LastSuccessfulNormalUploadTime', 'LatencyDataLastUploadTime', 'LastPersistedEventTime') {
                if ($telBlock -match "`"$field`"=hex\(b\):([0-9a-fA-F,]+)") {
                    $result.$field = ConvertFrom-RegFileTimeHex $Matches[1]
                }
            }
            $result.HasTelLibInfo = $true
        }

        $eventlogSectionPattern = '(?ms)^\[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Advanced Threat Protection\\TelLib\\SevilleEventlogManager\]\n(.*?)(?=\n\[|\z)'
        $eventlogMatch = [regex]::Match($content, $eventlogSectionPattern)
        if ($eventlogMatch.Success) {
            $evtBlock = $eventlogMatch.Groups[1].Value
            if ($evtBlock -match '"SuccessfulConnections"=dword:([0-9a-fA-F]+)') { $result.SuccessfulConnections = [Convert]::ToInt32($Matches[1], 16) }
            if ($evtBlock -match '"FailedConnections"=dword:([0-9a-fA-F]+)') { $result.FailedConnections = [Convert]::ToInt32($Matches[1], 16) }
            if ($evtBlock -match '"LastHttpError"=dword:([0-9a-fA-F]+)') { $result.LastHttpError = [Convert]::ToInt32($Matches[1], 16) }
            if ($evtBlock -match '"SslCertValidationFailures"=dword:([0-9a-fA-F]+)') { $result.SslCertValidationFailures = [Convert]::ToInt32($Matches[1], 16) }
            if ($evtBlock -match '"LastSslCertError"=dword:([0-9a-fA-F]+)') { $result.LastSslCertError = [Convert]::ToInt32($Matches[1], 16) }
            $result.HasEventLogManagerInfo = $true
        }

        $heartbeatSectionPattern = '(?ms)^\[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Advanced Threat Protection\\TelLib\\HeartBeats\\Seville\]\n(.*?)(?=\n\[|\z)'
        $heartbeatMatch = [regex]::Match($content, $heartbeatSectionPattern)
        if ($heartbeatMatch.Success) {
            $hbBlock = $heartbeatMatch.Groups[1].Value
            if ($hbBlock -match '"LastHeartBeatTime"=hex\(b\):([0-9a-fA-F,]+)') { $result.LastHeartBeatTime = ConvertFrom-RegFileTimeHex $Matches[1] }
            if ($hbBlock -match '"HeartBeatSequenceNumber"=dword:([0-9a-fA-F]+)') { $result.HeartBeatSequenceNumber = [Convert]::ToInt32($Matches[1], 16) }
            $result.HasHeartbeatInfo = $true
        }

        # Windows Defender Antivirus engine state (separate hive - see comment above).
        $defenderRootPattern = '(?ms)^\[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Defender\]\n(.*?)(?=\n\[|\z)'
        $defenderRootMatch = [regex]::Match($content, $defenderRootPattern)
        if ($defenderRootMatch.Success) {
            $defBlock = $defenderRootMatch.Groups[1].Value
            if ($defBlock -match '"ProductStatus"=dword:([0-9a-fA-F]+)') { $result.AvProductStatus = [Convert]::ToInt32($Matches[1], 16) }
            if ($defBlock -match '"DisableAntiSpyware"=dword:([0-9a-fA-F]+)') { $result.AvDisableAntiSpyware = [Convert]::ToInt32($Matches[1], 16) }
            if ($defBlock -match '"DisableAntiVirus"=dword:([0-9a-fA-F]+)') { $result.AvDisableAntiVirus = [Convert]::ToInt32($Matches[1], 16) }
            if ($defBlock -match '"PUAProtection"=dword:([0-9a-fA-F]+)') { $result.AvPUAProtection = [Convert]::ToInt32($Matches[1], 16) }
            if ($defBlock -match '"HybridModeEnabled"=dword:([0-9a-fA-F]+)') { $result.AvHybridModeEnabled = [Convert]::ToInt32($Matches[1], 16) }
            $result.HasDefenderRoot = $true
        }

        $defenderFeaturesPattern = '(?ms)^\[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Defender\\Features\]\n(.*?)(?=\n\[|\z)'
        $defenderFeaturesMatch = [regex]::Match($content, $defenderFeaturesPattern)
        if ($defenderFeaturesMatch.Success) {
            $featBlock = $defenderFeaturesMatch.Groups[1].Value
            if ($featBlock -match '"TamperProtection"=dword:([0-9a-fA-F]+)') { $result.AvTamperProtection = [Convert]::ToInt32($Matches[1], 16) }
            if ($featBlock -match '"TamperProtectionSource"=dword:([0-9a-fA-F]+)') { $result.AvTamperProtectionSource = [Convert]::ToInt32($Matches[1], 16) }
            if ($featBlock -match '"SenseOrgId"="([0-9a-fA-F-]+)"') { $result.AvSenseOrgId = $Matches[1] }
            if ($featBlock -match '"SenseEnabled"=dword:([0-9a-fA-F]+)') { $result.AvSenseEnabled = [Convert]::ToInt32($Matches[1], 16) }
            if ($featBlock -match '"GeoPreferenceId"="([^"]+)"') { $result.AvGeoPreferenceId = $Matches[1] }
            $result.HasDefenderFeatures = $true
        }

        $sigUpdatesPattern = '(?ms)^\[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Defender\\Signature Updates\]\n(.*?)(?=\n\[|\z)'
        $sigUpdatesMatch = [regex]::Match($content, $sigUpdatesPattern)
        if ($sigUpdatesMatch.Success) {
            $sigBlock = $sigUpdatesMatch.Groups[1].Value
            if ($sigBlock -match '"EngineVersion"="([^"]+)"') { $result.AvEngineVersion = $Matches[1] }
            if ($sigBlock -match '"AVSignatureVersion"="([^"]+)"') { $result.AvSignatureVersion = $Matches[1] }
            if ($sigBlock -match '"AVSignatureBaseVersion"="([^"]+)"') { $result.AvSignatureBaseVersion = $Matches[1] }
            if ($sigBlock -match '"AVSignatureApplied"=hex(?:\(b\))?:([0-9a-fA-F,]+)') { $result.AvSignatureAppliedTime = ConvertFrom-RegFileTimeHex $Matches[1] }
            if ($sigBlock -match '"ASSignatureVersion"="([^"]+)"') { $result.AvAntispywareSignatureVersion = $Matches[1] }
            if ($sigBlock -match '"ASSignatureApplied"=hex(?:\(b\))?:([0-9a-fA-F,]+)') { $result.AvAntispywareSignatureAppliedTime = ConvertFrom-RegFileTimeHex $Matches[1] }
            if ($sigBlock -match '"SignaturesLastUpdated"=hex(?:\(b\))?:([0-9a-fA-F,]+)') { $result.AvSignaturesLastUpdated = ConvertFrom-RegFileTimeHex $Matches[1] }
            if ($sigBlock -match '"SignatureUpdateLastAttempted"=hex(?:\(b\))?:([0-9a-fA-F,]+)') { $result.AvSignatureUpdateLastAttempted = ConvertFrom-RegFileTimeHex $Matches[1] }
            if ($sigBlock -match '"PlatformLastUpdated"=hex(?:\(b\))?:([0-9a-fA-F,]+)') { $result.AvPlatformLastUpdated = ConvertFrom-RegFileTimeHex $Matches[1] }
            if ($sigBlock -match '"MpAiModelsVersion"="([^"]+)"') { $result.AvAiModelsVersion = $Matches[1] }
            $result.HasSignatureUpdates = $true
        }

        $spynetPattern = '(?ms)^\[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Defender\\Spynet\]\n(.*?)(?=\n\[|\z)'
        $spynetMatch = [regex]::Match($content, $spynetPattern)
        if ($spynetMatch.Success) {
            $spynetBlock = $spynetMatch.Groups[1].Value
            if ($spynetBlock -match '"SpyNetReporting"=dword:([0-9a-fA-F]+)') { $result.AvCloudProtectionLevel = [Convert]::ToInt32($Matches[1], 16) }
            if ($spynetBlock -match '"SubmitSamplesConsent"=dword:([0-9a-fA-F]+)') { $result.AvSampleSubmissionConsent = [Convert]::ToInt32($Matches[1], 16) }
            $result.HasSpynet = $true
        }

        $npPattern = '(?ms)^\[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\Network Protection\]\n(.*?)(?=\n\[|\z)'
        $npMatch = [regex]::Match($content, $npPattern)
        if ($npMatch.Success) {
            if ($npMatch.Groups[1].Value -match '"EnableNetworkProtection"=dword:([0-9a-fA-F]+)') { $result.AvNetworkProtection = [Convert]::ToInt32($Matches[1], 16) }
            $result.HasNetworkProtection = $true
        }

        $cfaAllowedPattern = '(?ms)^\[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\Controlled Folder Access\\AllowedApplications\]\n(.*?)(?=\n\[|\z)'
        $cfaAllowedMatch = [regex]::Match($content, $cfaAllowedPattern)
        if ($cfaAllowedMatch.Success) {
            $result.AvControlledFolderAccessAllowedAppCount = [regex]::Matches($cfaAllowedMatch.Groups[1].Value, '(?m)^"[^"]+"=dword:[0-9a-fA-F]+\s*$').Count
            $result.HasControlledFolderAccess = $true
        }

        $asrRulesPattern = '(?ms)^\[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR\\Rules\]\n(.*?)(?=\n\[|\z)'
        $asrRulesMatch = [regex]::Match($content, $asrRulesPattern)
        if ($asrRulesMatch.Success) {
            $asrRuleMatches = [regex]::Matches($asrRulesMatch.Groups[1].Value, '(?m)^"([^"]+)"=dword:([0-9a-fA-F]+)\s*$')
            $result.AvAsrRuleCount = $asrRuleMatches.Count
            $result.AvAsrRulesDetail = ($asrRuleMatches | ForEach-Object { "$($_.Groups[1].Value)=$([Convert]::ToInt32($_.Groups[2].Value, 16))" }) -join '; '
            $result.HasAsrRules = $true
        }

        $reportingPattern = '(?ms)^\[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Defender\\Reporting\]\n(.*?)(?=\n\[|\z)'
        $reportingMatch = [regex]::Match($content, $reportingPattern)
        if ($reportingMatch.Success) {
            if ($reportingMatch.Groups[1].Value -match '"LastRebootTime"=hex(?:\(b\))?:([0-9a-fA-F,]+)') { $result.AvLastRebootTime = ConvertFrom-RegFileTimeHex $Matches[1] }
            $result.HasReporting = $true
        }
    }
    catch {
        $result.Error = $_.Exception.Message
    }

    [pscustomobject]$result
}

# ---------------------------------------------------------------------------
# Shared verdict logic: decide OK / mismatch / not onboarded / unknown.
# ---------------------------------------------------------------------------
function Resolve-MDEVerdict {
    param($Info, [string[]]$ExpectedOrgId, [string[]]$ExpectedUpnDomain, [int]$StaleAfterHours)

    $issues = [System.Collections.Generic.List[string]]::new()

    if ($Info.Error) {
        return "ERROR: $($Info.Error)"
    }
    if (-not $Info.Found) {
        return 'NOT ONBOARDED (no MDE Status key found)'
    }
    if ($Info.OnboardingState -ne 1) {
        $issues.Add("OnboardingState is '$($Info.OnboardingText)', expected 'Onboarded'")
    }
    if ($ExpectedOrgId -and $ExpectedOrgId.Count -gt 0) {
        if (-not $Info.OrgId) {
            $issues.Add('OrgId missing from registry')
        }
        elseif ($Info.OrgId -notin $ExpectedOrgId) {
            $issues.Add("OrgId '$($Info.OrgId)' does NOT match expected tenant OrgId(s) [$($ExpectedOrgId -join ', ')] -> likely onboarded to the WRONG MDE tenant")
        }
        if ($Info.OrgIdFromOnboardingBlob -and $Info.OrgIdFromOnboardingBlob -notin $ExpectedOrgId) {
            $issues.Add("Signed onboarding package orgId '$($Info.OrgIdFromOnboardingBlob)' does NOT match expected tenant OrgId(s) [$($ExpectedOrgId -join ', ')]")
        }
    }
    if ($Info.OrgId -and $Info.OrgIdFromOnboardingBlob -and $Info.OrgId -ne $Info.OrgIdFromOnboardingBlob) {
        $issues.Add("Status\OrgId ('$($Info.OrgId)') does NOT match the signed onboarding package's orgId ('$($Info.OrgIdFromOnboardingBlob)') - onboarding data is inconsistent")
    }
    if ($Info.DeviceAadIdFromCert -and $Info.DeviceAadIdFromDsregcmd -and $Info.DeviceAadIdFromCert -ne $Info.DeviceAadIdFromDsregcmd) {
        $issues.Add("Entra DeviceId from the MS-Organization-Access certificate ('$($Info.DeviceAadIdFromCert)') does NOT match the DeviceId reported by dsregcmd ('$($Info.DeviceAadIdFromDsregcmd)') - device identity data is inconsistent")
    }
    if ($null -ne $Info.DeviceAadCertDaysUntilExpiry -and $Info.DeviceAadCertDaysUntilExpiry -lt 0) {
        $issues.Add("Device's MS-Organization-Access certificate expired on $($Info.DeviceAadCertNotAfter) ($([Math]::Abs($Info.DeviceAadCertDaysUntilExpiry)) days ago) - Entra device authentication is likely broken until the device re-registers")
    }
    if ($ExpectedUpnDomain -and $ExpectedUpnDomain.Count -gt 0 -and $Info.AadAccounts) {
        foreach ($acct in $Info.AadAccounts) {
            if ($acct.Upn -and $acct.Upn -match '@(.+)$') {
                $domain = $Matches[1]
                if ($domain -notin $ExpectedUpnDomain) {
                    $issues.Add("Cached Entra ID account '$($acct.Upn)' is outside expected UPN domain(s) [$($ExpectedUpnDomain -join ', ')]")
                }
            }
        }
    }

    if ($Info.OnboardingState -eq 1) {
        $lastActivity = @(
            $Info.LastConnected, $Info.LastSuccessfulUploadTime, $Info.LastSuccessfulRealtimeUploadTime,
            $Info.LastSuccessfulNormalUploadTime, $Info.LastHeartBeatTime
        ) | Where-Object { $_ } | Sort-Object -Descending | Select-Object -First 1

        if (-not $lastActivity) {
            $issues.Add('No successful cloud upload/connection/heartbeat timestamp recorded - sensor may never have successfully reported to the cloud')
        }
        elseif (((Get-Date) - $lastActivity).TotalHours -gt $StaleAfterHours) {
            $hoursAgo = [Math]::Round(((Get-Date) - $lastActivity).TotalHours, 1)
            $issues.Add("No successful cloud activity in over $StaleAfterHours h (last: $lastActivity, $hoursAgo h ago) - sensor may not be reporting to its MDE tenant (stale/offline/wrong tenant/connectivity)")
        }
    }

    # Windows Defender Antivirus engine health checks (separate hive - see Get-MDEOnboardingStateLocal).
    if ($Info.AvDisableAntiVirus) {
        $issues.Add('Windows Defender Antivirus is disabled (Windows Defender\DisableAntiVirus=1)')
    }
    if ($Info.AvDisableAntiSpyware) {
        $issues.Add('Windows Defender Antispyware is disabled (Windows Defender\DisableAntiSpyware=1)')
    }
    if ($Info.OnboardingState -eq 1 -and $Info.HasDefenderFeatures -and $Info.AvSenseEnabled -eq 0) {
        $issues.Add("Sense reports OnboardingState 'Onboarded', but Windows Defender\Features\SenseEnabled=0 - inconsistent state")
    }
    if ($Info.OrgId -and $Info.AvSenseOrgId -and $Info.OrgId -ne $Info.AvSenseOrgId) {
        $issues.Add("Status\OrgId ('$($Info.OrgId)') does NOT match Windows Defender\Features\SenseOrgId ('$($Info.AvSenseOrgId)') - onboarding data is inconsistent")
    }
    if ($ExpectedOrgId -and $ExpectedOrgId.Count -gt 0 -and $Info.AvSenseOrgId -and $Info.AvSenseOrgId -notin $ExpectedOrgId) {
        $issues.Add("Windows Defender\Features\SenseOrgId '$($Info.AvSenseOrgId)' does NOT match expected tenant OrgId(s) [$($ExpectedOrgId -join ', ')]")
    }
    $avSigAge = @($Info.AvSignaturesLastUpdated, $Info.AvSignatureAppliedTime) | Where-Object { $_ } | Sort-Object -Descending | Select-Object -First 1
    if ($avSigAge -and ((Get-Date) - $avSigAge).TotalHours -gt $StaleAfterHours) {
        $hoursAgo = [Math]::Round(((Get-Date) - $avSigAge).TotalHours, 1)
        $issues.Add("Windows Defender Antivirus signatures last updated more than $StaleAfterHours h ago (last: $avSigAge, $hoursAgo h ago)")
    }

    if ($issues.Count -eq 0) { 'OK' } else { ($issues -join ' | ') }
}

# ---------------------------------------------------------------------------
# Optional, network-based: resolve a Microsoft Entra ID tenant ID (e.g. the
# MdeAadTenantId collected above) to its display name/default domain.
# ---------------------------------------------------------------------------
function Resolve-MDETenantInfo {
    <#
        .SYNOPSIS
            Looks up a Microsoft Entra ID tenant's display name, default domain name, cloud
            instance and datacenter region from its tenant ID.

        .DESCRIPTION
            Prefers an already-connected Microsoft Graph PowerShell SDK session (Connect-MgGraph),
            calling the official 'tenantRelationships/findTenantInformationByTenantId' API (needs
            only the low-privilege CrossTenantInformation.ReadBasic.All permission, and can
            resolve ANY tenant, not just your own). This path is only used when a session is
            already active - this function never triggers an interactive/app sign-in itself.

            Falls back to the public, unauthenticated lookup API at
            https://www.azuretenantlookup.com (GET /api/lookup?query=<tenantId>) when no
            Microsoft Graph session is connected, or when the Microsoft Graph call fails. This is
            a third-party, best-effort service - no sign-in, token, or permission of any kind is
            used or required there, but its results should be treated as informational rather
            than authoritative.

            Also records the azuretenantlookup.com HTTP response's Date header as LookupDate -
            the date/time (per that service) the lookup was actually performed, useful when a
            report is reviewed well after collection. Not populated when the Microsoft Graph path
            is used (Microsoft Graph results are considered authoritative already).

            Does not cache results - callers resolving the same tenant ID repeatedly (e.g. many
            devices belonging to the same tenant) should cache the return value by TenantId.

        .PARAMETER TenantId
            The Microsoft Entra ID tenant GUID to look up (e.g. MdeAadTenantId).
    #>
    param(
        [Parameter(Mandatory)]
        [string]$TenantId
    )

    $result = [pscustomobject]@{
        TenantId            = $TenantId
        DisplayName         = $null
        DefaultDomainName   = $null
        FederationBrandName = $null
        Cloud               = $null
        Region              = $null
        Issuer              = $null
        LookupDate          = $null
        Source              = $null
        Error               = $null
    }

    if ($TenantId -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') {
        $result.Error = 'Not a valid tenant GUID'
        return $result
    }

    # Preferred: an already-connected Microsoft Graph PowerShell SDK session (built-in/official
    # method). Only attempted if a session is already active - never triggers a sign-in.
    $graphError = $null
    try {
        $mgContext = Get-MgContext -ErrorAction Stop
        if ($mgContext) {
            try {
                $response = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/tenantRelationships/findTenantInformationByTenantId(tenantId='$TenantId')" -ErrorAction Stop
                $result.DisplayName = $response.displayName
                $result.DefaultDomainName = $response.defaultDomainName
                $result.FederationBrandName = $response.federationBrandName
                $result.Source = 'Microsoft Graph (Connect-MgGraph session)'
                return $result
            }
            catch {
                $graphError = "Microsoft Graph lookup failed: $($_.Exception.Message)"
            }
        }
    }
    catch {
        # Microsoft.Graph.Authentication module not installed/imported, or no session active -
        # fall through to the unauthenticated lookup below without treating this as an error.
    }

    # Fallback: public, unauthenticated lookup - used whenever no Microsoft Graph session is
    # connected, or the Microsoft Graph call above failed.
    try {
        $response = Invoke-WebRequest -Method GET -Uri "https://www.azuretenantlookup.com/api/lookup?query=$TenantId" -ErrorAction Stop
        $body = $response.Content | ConvertFrom-Json -ErrorAction Stop
        $result.DisplayName = $body.displayName
        $result.DefaultDomainName = $body.defaultDomainName
        $result.Cloud = $body.cloud
        $result.Region = $body.tenantRegion
        $result.Issuer = $body.issuer
        $result.Source = 'azuretenantlookup.com (unauthenticated)'
        if ($response.Headers['Date']) { $result.LookupDate = [string]$response.Headers['Date'] }
    }
    catch {
        # On a non-2xx response (e.g. 404 for an unknown tenant ID), surface the service's own
        # error message when it returned one, rather than just the generic HTTP status text.
        $serviceError = $null
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) {
            try { $serviceError = ($_.ErrorDetails.Message | ConvertFrom-Json -ErrorAction Stop).error } catch { }
        }
        $fallbackError = if ($serviceError) { "Tenant lookup failed: $serviceError" } else { "Tenant lookup failed: $($_.Exception.Message)" }
        $result.Error = if ($graphError) { "$graphError; $fallbackError" } else { $fallbackError }
    }

    $result
}

# ---------------------------------------------------------------------------
# Collect results
# ---------------------------------------------------------------------------
$results = @()

if ($Mode -eq 'Live') {
    foreach ($computer in $ComputerName) {
        try {
            if ($computer -in @($env:COMPUTERNAME, 'localhost', '.', '127.0.0.1')) {
                $info = Get-MDEOnboardingStateLocal
            }
            else {
                $icmParams = @{
                    ComputerName = $computer
                    ScriptBlock  = ${function:Get-MDEOnboardingStateLocal}
                    ErrorAction  = 'Stop'
                }
                if ($Credential) { $icmParams.Credential = $Credential }
                $info = Invoke-Command @icmParams
            }
        }
        catch {
            $info = [pscustomobject]@{
                ComputerName = $computer; SourceFile = $null; Found = $false; OnboardingState = $null
                OnboardingText = 'Could not connect'; OrgId = $null; SenseId = $null; MdeAadTenantId = $null
                DeviceAadId = $null; DeviceAadIdFromCert = $null; DeviceAadIdFromDsregcmd = $null
                DeviceAadCertThumbprint = $null; DeviceAadCertNotBefore = $null; DeviceAadCertNotAfter = $null
                DeviceAadCertDaysUntilExpiry = $null
                OrgIdFromOnboardingBlob = $null; PreviousOrgIds = @(); GeoLocationUrl = $null
                Datacenter = $null; VortexGeoLocation = $null; OnboardingBlobVersion = $null
                LastConnected = $null
                SenseVersion = $null; ConfigVersion = $null; SenseExeVersion = $null; AadAccounts = @()
                SecurityWorkspaceId = $null; AzureResourceId = $null
                LastSuccessfulUploadTime = $null; LastSuccessfulRealtimeUploadTime = $null
                LastSuccessfulNormalUploadTime = $null; LatencyDataLastUploadTime = $null
                LastPersistedEventTime = $null; SuccessfulConnections = $null; FailedConnections = $null
                LastHttpError = $null; SslCertValidationFailures = $null; LastSslCertError = $null
                LastHeartBeatTime = $null; HeartBeatSequenceNumber = $null
                AvProductStatus = $null; AvDisableAntiSpyware = $null; AvDisableAntiVirus = $null
                AvPUAProtection = $null; AvHybridModeEnabled = $null
                AvTamperProtection = $null; AvTamperProtectionSource = $null
                AvSenseOrgId = $null; AvSenseEnabled = $null; AvGeoPreferenceId = $null
                AvEngineVersion = $null; AvSignatureVersion = $null; AvSignatureBaseVersion = $null
                AvSignatureAppliedTime = $null; AvAntispywareSignatureVersion = $null
                AvAntispywareSignatureAppliedTime = $null; AvSignaturesLastUpdated = $null
                AvSignatureUpdateLastAttempted = $null; AvPlatformLastUpdated = $null; AvAiModelsVersion = $null
                AvCloudProtectionLevel = $null; AvSampleSubmissionConsent = $null; AvNetworkProtection = $null
                AvControlledFolderAccessAllowedAppCount = $null; AvAsrRuleCount = $null; AvAsrRulesDetail = $null
                AvLastRebootTime = $null
                HasOnboardingBlob = $false; HasMdeAadTenantIdMapping = $false; HasDeviceTags = $false
                HasCrashInfo = $false; HasTelLibInfo = $false; HasEventLogManagerInfo = $false
                HasHeartbeatInfo = $false
                HasDefenderRoot = $false; HasDefenderFeatures = $false; HasSignatureUpdates = $false
                HasSpynet = $false; HasNetworkProtection = $false; HasControlledFolderAccess = $false
                HasAsrRules = $false; HasReporting = $false
                Error = $_.Exception.Message
            }
        }
        $results += $info
    }
}
else {
    $files = if (Test-Path $Path -PathType Container) {
        Get-ChildItem -Path $Path -Filter '*.reg' -Recurse -File
    }
    else {
        Get-Item -Path $Path
    }
    if (-not $files) {
        throw "No .reg file(s) found at '$Path'"
    }
    foreach ($file in $files) {
        $results += Get-MDEOnboardingStateFromRegFile -FilePath $file.FullName
    }
}

# ---------------------------------------------------------------------------
# Optional: resolve every distinct MdeAadTenantId found to its tenant display name/domain.
# Cached by tenant ID so each tenant is only looked up once, no matter how many devices share it.
# ---------------------------------------------------------------------------
$tenantInfoCache = @{}
if ($ResolveTenantName) {
    $distinctTenantIds = $results | Where-Object { $_.MdeAadTenantId } | Select-Object -ExpandProperty MdeAadTenantId -Unique
    foreach ($tid in $distinctTenantIds) {
        $tenantInfoCache[$tid] = Resolve-MDETenantInfo -TenantId $tid
    }
}

# ---------------------------------------------------------------------------
# Build report
# ---------------------------------------------------------------------------
$report = foreach ($r in $results) {
    $verdict = Resolve-MDEVerdict -Info $r -ExpectedOrgId $ExpectedOrgId -ExpectedUpnDomain $ExpectedUpnDomain -StaleAfterHours $StaleAfterHours

    $lastCloudActivity = @(
        $r.LastConnected, $r.LastSuccessfulUploadTime, $r.LastSuccessfulRealtimeUploadTime,
        $r.LastSuccessfulNormalUploadTime, $r.LastHeartBeatTime
    ) | Where-Object { $_ } | Sort-Object -Descending | Select-Object -First 1

    [pscustomobject][ordered]@{
        ComputerName                            = $r.ComputerName
        Verdict                                 = $verdict
        Found                                   = $r.Found
        OnboardingState                         = $r.OnboardingText
        MDEOrgId                                   = $r.OrgId
        SenseId                                 = $r.SenseId
        MdeAadTenantId                          = $r.MdeAadTenantId
        MdeTenantDisplayName                    = if ($r.MdeAadTenantId -and $tenantInfoCache.ContainsKey($r.MdeAadTenantId)) { $tenantInfoCache[$r.MdeAadTenantId].DisplayName } else { $null }
        MdeTenantDefaultDomainName              = if ($r.MdeAadTenantId -and $tenantInfoCache.ContainsKey($r.MdeAadTenantId)) { $tenantInfoCache[$r.MdeAadTenantId].DefaultDomainName } else { $null }
        MdeTenantFederationBrandName            = if ($r.MdeAadTenantId -and $tenantInfoCache.ContainsKey($r.MdeAadTenantId)) { $tenantInfoCache[$r.MdeAadTenantId].FederationBrandName } else { $null }
        MdeTenantCloud                          = if ($r.MdeAadTenantId -and $tenantInfoCache.ContainsKey($r.MdeAadTenantId)) { $tenantInfoCache[$r.MdeAadTenantId].Cloud } else { $null }
        MdeTenantRegion                         = if ($r.MdeAadTenantId -and $tenantInfoCache.ContainsKey($r.MdeAadTenantId)) { $tenantInfoCache[$r.MdeAadTenantId].Region } else { $null }
        MdeTenantIssuer                         = if ($r.MdeAadTenantId -and $tenantInfoCache.ContainsKey($r.MdeAadTenantId)) { $tenantInfoCache[$r.MdeAadTenantId].Issuer } else { $null }
        MdeTenantLookupDate                     = if ($r.MdeAadTenantId -and $tenantInfoCache.ContainsKey($r.MdeAadTenantId)) { $tenantInfoCache[$r.MdeAadTenantId].LookupDate } else { $null }
        MdeTenantLookupSource                   = if ($r.MdeAadTenantId -and $tenantInfoCache.ContainsKey($r.MdeAadTenantId)) { $tenantInfoCache[$r.MdeAadTenantId].Source } else { $null }
        MdeTenantLookupError                    = if ($r.MdeAadTenantId -and $tenantInfoCache.ContainsKey($r.MdeAadTenantId)) { $tenantInfoCache[$r.MdeAadTenantId].Error } else { $null }
        DeviceAadId                             = $r.DeviceAadId
        DeviceAadIdFromCert                     = $r.DeviceAadIdFromCert
        DeviceAadIdFromDsregcmd                 = $r.DeviceAadIdFromDsregcmd
        DeviceAadCertThumbprint                 = $r.DeviceAadCertThumbprint
        DeviceAadCertNotBefore                  = $r.DeviceAadCertNotBefore
        DeviceAadCertNotAfter                   = $r.DeviceAadCertNotAfter
        DeviceAadCertDaysUntilExpiry            = $r.DeviceAadCertDaysUntilExpiry
        DeviceLink                              = if ($r.SenseId -and $r.MdeAadTenantId) { "https://security.microsoft.com/machines/v2/$($r.SenseId)/overview?tid=$($r.MdeAadTenantId)" } else { $null }
        OrgIdFromOnboardingBlob                 = $r.OrgIdFromOnboardingBlob
        PreviousOrgIds                          = ($r.PreviousOrgIds -join '; ')
        GeoLocationUrl                          = $r.GeoLocationUrl
        Datacenter                              = $r.Datacenter
        VortexGeoLocation                       = $r.VortexGeoLocation
        OnboardingBlobVersion                   = $r.OnboardingBlobVersion
        LastConnected                           = $r.LastConnected
        LastCloudActivity                       = $lastCloudActivity
        SenseVersion                            = $r.SenseVersion
        SenseExeVersion                         = $r.SenseExeVersion
        ConfigVersion                           = $r.ConfigVersion
        CachedUpns                              = ($r.AadAccounts | ForEach-Object { $_.Upn }) -join '; '
        CachedAccountsDetail                    = ($r.AadAccounts | ForEach-Object { "$($_.Upn) [AadUserId $($_.AadUserId)] (SID $($_.Sid))" }) -join ' | '
        SecurityWorkspaceId                     = $r.SecurityWorkspaceId
        AzureResourceId                         = $r.AzureResourceId
        LastSuccessfulUploadTime                = $r.LastSuccessfulUploadTime
        LastSuccessfulRealtimeUploadTime        = $r.LastSuccessfulRealtimeUploadTime
        LastSuccessfulNormalUploadTime          = $r.LastSuccessfulNormalUploadTime
        LatencyDataLastUploadTime               = $r.LatencyDataLastUploadTime
        LastPersistedEventTime                  = $r.LastPersistedEventTime
        SuccessfulConnections                   = $r.SuccessfulConnections
        FailedConnections                       = $r.FailedConnections
        LastHttpError                           = Get-FriendlyWinError $r.LastHttpError
        LastHttpErrorRaw                        = Format-RawCode $r.LastHttpError
        SslCertValidationFailures               = $r.SslCertValidationFailures
        LastSslCertError                        = Get-FriendlyWinError $r.LastSslCertError
        LastSslCertErrorRaw                     = Format-RawCode $r.LastSslCertError
        LastHeartBeatTime                       = $r.LastHeartBeatTime
        HeartBeatSequenceNumber                 = $r.HeartBeatSequenceNumber
        # Windows Defender Antivirus engine health (separate hive from Sense/MDE above).
        AvProductStatus                         = $r.AvProductStatus
        AvAntiVirusEnabled                      = if ($null -eq $r.AvDisableAntiVirus) { $null } else { -not [bool]$r.AvDisableAntiVirus }
        AvAntiSpywareEnabled                    = if ($null -eq $r.AvDisableAntiSpyware) { $null } else { -not [bool]$r.AvDisableAntiSpyware }
        AvPUAProtection                         = Get-DefenderEnumText -EnumName 'PUAProtection' -Value $r.AvPUAProtection
        AvHybridModeEnabled                     = $r.AvHybridModeEnabled
        AvTamperProtection                      = Get-DefenderEnumText -EnumName 'TamperProtection' -Value $r.AvTamperProtection
        AvTamperProtectionSource                = $r.AvTamperProtectionSource
        AvSenseOrgId                            = $r.AvSenseOrgId
        AvSenseEnabled                          = $r.AvSenseEnabled
        AvGeoPreferenceId                       = $r.AvGeoPreferenceId
        AvEngineVersion                         = $r.AvEngineVersion
        AvSignatureVersion                      = $r.AvSignatureVersion
        AvSignatureBaseVersion                  = $r.AvSignatureBaseVersion
        AvSignatureAppliedTime                  = $r.AvSignatureAppliedTime
        AvAntispywareSignatureVersion           = $r.AvAntispywareSignatureVersion
        AvAntispywareSignatureAppliedTime       = $r.AvAntispywareSignatureAppliedTime
        AvSignaturesLastUpdated                 = $r.AvSignaturesLastUpdated
        AvSignatureUpdateLastAttempted          = $r.AvSignatureUpdateLastAttempted
        AvPlatformLastUpdated                   = $r.AvPlatformLastUpdated
        AvAiModelsVersion                       = $r.AvAiModelsVersion
        AvCloudProtectionLevel                  = Get-DefenderEnumText -EnumName 'CloudProtectionLevel' -Value $r.AvCloudProtectionLevel
        AvSampleSubmissionConsent               = Get-DefenderEnumText -EnumName 'SampleSubmissionConsent' -Value $r.AvSampleSubmissionConsent
        AvNetworkProtection                     = Get-DefenderEnumText -EnumName 'NetworkProtection' -Value $r.AvNetworkProtection
        AvControlledFolderAccessAllowedAppCount = $r.AvControlledFolderAccessAllowedAppCount
        AvAsrRuleCount                          = $r.AvAsrRuleCount
        AvAsrRulesDetail                        = if ($r.AvAsrRulesDetail) {
            ($r.AvAsrRulesDetail -split '; ' | ForEach-Object {
                if ($_ -match '^(.+)=(\d+)$') { "$($Matches[1])=$(Get-AsrRuleModeText $Matches[2])" } else { $_ }
            }) -join '; '
        }
        else { $null }
        AvLastRebootTime                        = $r.AvLastRebootTime
        SourceFile                              = $r.SourceFile
        RawError                                = $r.Error
    }
}

# Fields highlighted when present, since a value here is worth a closer look.
$highlightFields = 'PreviousOrgIds', 'FailedConnections', 'LastHttpError', 'LastSslCertError', 'MdeTenantLookupError'

# Fields folded into a combined, friendlier line printed at 'DeviceAadId'/'DeviceAadCertThumbprint'
# below - never printed on their own.
$foldedFields = 'DeviceAadIdFromCert', 'DeviceAadIdFromDsregcmd', 'DeviceAadCertNotBefore', 'DeviceAadCertNotAfter', 'DeviceAadCertDaysUntilExpiry'

for ($i = 0; $i -lt $report.Count; $i++) {
    $row = $report[$i]
    $r = $results[$i]
    $color = if ($row.Verdict -eq 'OK') { 'Green' } elseif ($row.Verdict -match '^ERROR') { 'DarkYellow' } else { 'Red' }
    Write-Host "`n[$($row.ComputerName)] " -NoNewline -ForegroundColor Cyan
    Write-Host $row.Verdict -ForegroundColor $color

    # Single continuous list of every collected field for the device (ComputerName/Verdict
    # are already shown in the header line above, so they're skipped here).
    foreach ($prop in $row.PSObject.Properties) {
        if ($prop.Name -in 'ComputerName', 'Verdict') { continue }
        if ($prop.Name -in $foldedFields) { continue }
        $value = $prop.Value
        $isEmpty = ($null -eq $value) -or ($value -is [string] -and [string]::IsNullOrEmpty($value))

        if ($prop.Name -eq 'DeviceAadId') {
            if ($isEmpty) {
                $reason = Get-MDENullReason -FieldName $prop.Name -Info $r -Mode $Mode -ResolveTenantName $ResolveTenantName
                Write-Host ("  {0,-34}: {1}" -f $prop.Name, "(no value - $reason)") -ForegroundColor DarkGray
            }
            else {
                $certVal = $row.DeviceAadIdFromCert
                $dsregVal = $row.DeviceAadIdFromDsregcmd
                $mismatch = $certVal -and $dsregVal -and $certVal -ne $dsregVal
                $source = if ($mismatch) { "MISMATCH - cert: $certVal, dsregcmd: $dsregVal" }
                elseif ($certVal -and $dsregVal) { 'cert & dsregcmd agree' }
                elseif ($certVal) { 'from certificate only' }
                elseif ($dsregVal) { 'from dsregcmd only' }
                else { 'source unknown' }
                $idColor = if ($mismatch) { 'Red' } else { 'White' }
                Write-Host ("  {0,-34}: {1} ({2})" -f $prop.Name, $value, $source) -ForegroundColor $idColor
            }
            continue
        }

        if ($prop.Name -eq 'DeviceAadCertThumbprint') {
            if ($isEmpty) {
                $reason = Get-MDENullReason -FieldName $prop.Name -Info $r -Mode $Mode -ResolveTenantName $ResolveTenantName
                Write-Host ("  {0,-34}: {1}" -f 'DeviceAadCert', "(no value - $reason)") -ForegroundColor DarkGray
            }
            else {
                $daysLeft = $row.DeviceAadCertDaysUntilExpiry
                $expiryNote = if ($null -ne $daysLeft -and $daysLeft -lt 0) { "EXPIRED $([Math]::Abs($daysLeft)) days ago" } else { "$daysLeft days until expiry" }
                $text = "Thumbprint $value | Valid $($row.DeviceAadCertNotBefore) - $($row.DeviceAadCertNotAfter) | $expiryNote"
                $certColor = if ($null -ne $daysLeft -and $daysLeft -lt 0) { 'Red' } elseif ($null -ne $daysLeft -and $daysLeft -lt 30) { 'DarkYellow' } else { 'White' }
                Write-Host ("  {0,-34}: {1}" -f 'DeviceAadCert', $text) -ForegroundColor $certColor
            }
            continue
        }

        if ($isEmpty) {
            $reason = Get-MDENullReason -FieldName $prop.Name -Info $r -Mode $Mode -ResolveTenantName $ResolveTenantName
            Write-Host ("  {0,-34}: {1}" -f $prop.Name, "(no value - $reason)") -ForegroundColor DarkGray
        }
        elseif ($prop.Name -in $highlightFields) {
            Write-Host ("  {0,-34}: {1}" -f $prop.Name, $value) -ForegroundColor DarkYellow
        }
        else {
            Write-Host ("  {0,-34}: {1}" -f $prop.Name, $value)
        }
    }
}

if ($OutputCsvPath) {
    $report | Export-Csv -Path $OutputCsvPath -NoTypeInformation -Encoding UTF8
    Write-Host "`nCSV report written to $OutputCsvPath" -ForegroundColor Cyan
}

if ($OutputJsonPath) {
    # TimeGenerated is added as the first property since Log Analytics custom tables (Data
    # Collector API and Logs Ingestion API/DCR-based tables alike) expect a timestamp column to
    # anchor each record to, and the registry data collected above has no single "as of" time.
    $timeGenerated = (Get-Date).ToUniversalTime().ToString('o')
    # Wrapped in @(...) so a single-device run still serializes as a one-element JSON array,
    # rather than a bare object, keeping the output shape consistent regardless of device count.
    $jsonReport = @($report | Select-Object @{ Name = 'TimeGenerated'; Expression = { $timeGenerated } }, *)

    if ($JsonLines) {
        # Newline-delimited JSON (NDJSON): one compact object per line, no enclosing [ ]. This is
        # the format expected when appending to a custom log file collected by the Azure Monitor
        # Agent, and is also easy to tail/forward line-by-line with most log shippers.
        $jsonReport | ForEach-Object { $_ | ConvertTo-Json -Compress -Depth 5 } |
            Set-Content -Path $OutputJsonPath -Encoding UTF8
        Write-Host "`nJSON Lines (NDJSON) report written to $OutputJsonPath" -ForegroundColor Cyan
    }
    else {
        ConvertTo-Json -InputObject $jsonReport -Depth 5 | Set-Content -Path $OutputJsonPath -Encoding UTF8
        Write-Host "`nJSON report written to $OutputJsonPath" -ForegroundColor Cyan
    }
}

if (-not $ExpectedOrgId -or $ExpectedOrgId.Count -eq 0) {
    Write-Host "`nNote: no -ExpectedOrgId supplied, so results were reported but not judged OK/mismatch. Pass the known-good OrgId from a healthy device to get a pass/fail verdict." -ForegroundColor Yellow
}

if ($results | Where-Object { $_.Error }) {
    exit 2
}
elseif ($report | Where-Object { $_.Verdict -ne 'OK' }) {
    exit 1
}
else {
    exit 0
}
<#	
	.NOTES
	===========================================================================
	 Created on:   	30-12-2026
	 Created by:    Michael Morten Sonne
	 Organization: 	Sonne´s Cloud
	 Filename:     	Get-NewestGlobalSecureAccessClientForWindows.ps1
	 Version:		1.1
	===========================================================================
	.DESCRIPTION
        This script downloads the latest Global Secure Access (Microsoft Entra Private/Internet
        Access) Windows client installer from https://aka.ms/GlobalSecureAccess-windows.

        It will:
        - Resolve the aka.ms link through any redirects (including a OneDrive share link) to the
          final direct download URL
        - Download the installer to C:\Temp, showing a live progress bar via a BITS transfer
        - Read the downloaded file's version info (FileDescription/FileVersion) and rename it to a
          descriptive filename, e.g. "Global Secure Access Client_<version>.exe"
        - Verify the downloaded installer's Authenticode signature, confirm it is signed by
          Microsoft Corporation, and confirm the certificate chain roots up to the pinned
          Microsoft Root Certificate Authority 2011 thumbprint
          (8F43288AD272F3103B6FB1428485EA3014C0BCFE) - printing a color-coded pass/fail result
          without stopping the script

        End URL will be like: https://gsa-installers-prod-ehchedbkcjeqg3hp.b01.azurefd.net/installers/preview/GlobalSecureAccessInstaller_2.35.136.exe

    .PARAMETER OutputDirectory
        Optional folder to download (and rename) the installer into. Defaults to C:\Temp. Created
        automatically if it does not already exist.

    .EXAMPLE
        Download the latest Global Secure Access client installer:

        .\Get-NewestGlobalSecureAccessClientForWindows.ps1

    .EXAMPLE
        Download the latest Global Secure Access client installer into a custom folder:

        .\Get-NewestGlobalSecureAccessClientForWindows.ps1 -OutputDirectory D:\Installers
#>

param (
    # Folder to download (and rename) the installer into. Created if it doesn't already exist.
    [string]$OutputDirectory = "C:\Temp"
)

# Define the URL
$url = "https://aka.ms/GlobalSecureAccess-windows"

# Define the output directory
$outputDir = $OutputDirectory

# Create the output directory if it doesn't already exist
if (-not (Test-Path -Path $outputDir -PathType Container)) {
    New-Item -Path $outputDir -ItemType Directory -Force | Out-Null
}

# Function to get the final URL after redirections
function Get-FinalUrl {
    param (
        [string]$url
    )
    $response = Invoke-WebRequest -Uri $url -MaximumRedirection 10 -ErrorAction Stop -SkipHttpErrorCheck
    while ($response.StatusCode -eq 301 -or $response.StatusCode -eq 302) {
        $url = $response.Headers.Location
        $response = Invoke-WebRequest -Uri $url -MaximumRedirection 10 -ErrorAction Stop -SkipHttpErrorCheck
    }
    return $url
}

# Function to download a file while showing a live progress bar (uses BITS, which
# reports transfer state/progress reliably even for non-interactive sessions)
function Invoke-FileDownloadWithProgress {
    param (
        [string]$Uri,
        [string]$OutFile
    )

    $job = Start-BitsTransfer -Source $Uri -Destination $OutFile -Asynchronous -DisplayName "Installer download"

    try {
        while ($job.JobState -in @('Connecting', 'Transferring', 'TransientError')) {
            $percent = if ($job.BytesTotal -gt 0) { [math]::Round(($job.BytesTransferred / $job.BytesTotal) * 100, 1) } else { 0 }
            $receivedMB = [math]::Round($job.BytesTransferred / 1MB, 2)
            $totalMB = [math]::Round($job.BytesTotal / 1MB, 2)
            Write-Progress -Activity "Downloading installer" -Status "$receivedMB MB of $totalMB MB ($percent%)" -PercentComplete $percent
            Start-Sleep -Milliseconds 300
            $job = Get-BitsTransfer -JobId $job.JobId
        }
    }
    finally {
        Write-Progress -Activity "Downloading installer" -Completed
    }

    switch ($job.JobState) {
        'Transferred' {
            Complete-BitsTransfer -BitsJob $job
        }
        default {
            $errorDescription = $job.ErrorDescription
            Remove-BitsTransfer -BitsJob $job
            throw "Download failed (state: $($job.JobState)): $errorDescription"
        }
    }
}

# Get the final URL
$finalUrl = Get-FinalUrl -url $url

# Check if the final URL is a OneDrive URL
if ($finalUrl -match "1drv.ms") {
    # Convert the OneDrive sharing link to a direct download link
    $finalUrl = $finalUrl -replace "1drv.ms/u/s!", "1drv.ms/u/s!download&resid="
}

# Make the web request to the final URL
$response = Invoke-WebRequest -Uri $finalUrl -ErrorAction Stop

# Extract the filename from the response headers (if present and matching)
$filename = $null
$contentDisposition = $response.Headers["Content-Disposition"]
if ($contentDisposition -and ($contentDisposition -match 'filename="?([^";]+)"?')) {
    $filename = $matches[1]
}

# If filename is not found in headers, use a default name
if (-not $filename) {
    $filename = "downloaded_installer.exe"
}

# Define the full path to save the file
$outputPath = Join-Path -Path $outputDir -ChildPath $filename

# Download the file, showing a live progress bar
Invoke-FileDownloadWithProgress -Uri $finalUrl -OutFile $outputPath

Write-Output "File downloaded to $outputPath"

# Read the file's version info (description + version) to build a descriptive name
$versionInfo = (Get-Item -Path $outputPath).VersionInfo
$fileDescription = $versionInfo.FileDescription
$fileVersion = $versionInfo.FileVersion

if ($fileDescription -and $fileVersion) {
    # Strip characters that aren't valid in a Windows filename
    $invalidChars = [Regex]::Escape(-join [System.IO.Path]::GetInvalidFileNameChars())
    $safeDescription = ($fileDescription.Trim() -replace "[$invalidChars]", '_')
    $safeVersion = ($fileVersion.Trim() -replace "[$invalidChars]", '_')

    $extension = [System.IO.Path]::GetExtension($outputPath)
    $newFilename = "$safeDescription`_$safeVersion$extension"
    $newOutputPath = Join-Path -Path $outputDir -ChildPath $newFilename

    # Use Move-Item instead of Rename-Item: Rename-Item -Force does not overwrite an
    # existing destination file, while Move-Item -Force does (e.g. from a previous run)
    Move-Item -Path $outputPath -Destination $newOutputPath -Force
    $outputPath = $newOutputPath

    Write-Output "File renamed to '$outputPath'"
}
else {
    Write-Warning "Could not read file description/version from '$outputPath'; keeping original filename."
}

# Verify the downloaded installer is Authenticode-signed, and chains up to the expected
# Microsoft root certificate (strongest check - a spoofed/look-alike "Microsoft Corporation"
# signer would not chain to this specific, pinned root CA thumbprint)
$expectedRootThumbprint = '8F43288AD272F3103B6FB1428485EA3014C0BCFE' # Microsoft Root Certificate Authority 2011
$signature = Get-AuthenticodeSignature -FilePath $outputPath
$signer = $signature.SignerCertificate.Subject

$rootThumbprint = $null
if ($signature.SignerCertificate) {
    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    try {
        $chain.Build($signature.SignerCertificate) | Out-Null
        $rootThumbprint = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate.Thumbprint
    }
    finally {
        $chain.Dispose()
    }
}

if ($signature.Status -ne 'Valid') {
    Write-Host "Signature check FAILED - Status: $($signature.Status), Details: $($signature.StatusMessage)" -ForegroundColor Red
}
elseif ($signer -notmatch 'O=Microsoft Corporation') {
    Write-Host "Signature check FAILED - valid signature, but not Microsoft Corporation. Signer: $signer" -ForegroundColor Red
}
elseif ($rootThumbprint -ne $expectedRootThumbprint) {
    Write-Host "Signature check FAILED - signed by '$signer', but does not chain to the expected Microsoft root CA (expected thumbprint $expectedRootThumbprint, found $rootThumbprint)." -ForegroundColor Red
}
else {
    Write-Host "Signature verified - Status: $($signature.Status), Signer: $signer, Root CA thumbprint: $rootThumbprint" -ForegroundColor Green
}
#Requires -Version 5.1
<#
.SYNOPSIS
    Signs ShareInput.exe with dinomonkeyx (Chiranjeeb Das)'s Authenticode code-signing
    certificate (chained to the shareinput Root CA) and optionally trusts the Root CA +
    publisher certificate on this Windows PC so SmartScreen / UAC displays the publisher name.
#>

param(
    [string]$ExePath = "$PSScriptRoot\..\..\release\ShareInput-1.0.0-windows-x86_64.exe",
    [string]$PfxPath = "$PSScriptRoot\..\signing\shareinput-windows.pfx",
    [string]$RootCerPath = "$PSScriptRoot\..\signing\shareinput-root-ca.cer",
    [string]$LeafCerPath = "$PSScriptRoot\..\signing\shareinput-windows.cer",
    [switch]$TrustLocally
)

$ErrorActionPreference = "Stop"

# Fall back to legacy single-cert filenames if run from an older bundle.
if (-not (Test-Path $PfxPath)) {
    $legacyPfx = "$PSScriptRoot\..\signing\shareinput-signing.pfx"
    if (Test-Path $legacyPfx) { $PfxPath = $legacyPfx }
}
if (-not (Test-Path $LeafCerPath)) {
    $legacyCer = "$PSScriptRoot\..\signing\shareinput-signing.cer"
    if (Test-Path $legacyCer) { $LeafCerPath = $legacyCer }
}

if (-not (Test-Path $ExePath)) {
    throw "Executable not found: $ExePath"
}

if ($TrustLocally) {
    if (Test-Path $RootCerPath) {
        Write-Host "Installing shareinput Root CA into CurrentUser Trusted Root Certification Authorities..."
        Import-Certificate -FilePath $RootCerPath -CertStoreLocation "Cert:\CurrentUser\Root" | Out-Null
    }
    if (Test-Path $LeafCerPath) {
        Write-Host "Installing dinomonkeyx (Chiranjeeb Das) signing cert into CurrentUser Trusted Publishers..."
        Import-Certificate -FilePath $LeafCerPath -CertStoreLocation "Cert:\CurrentUser\TrustedPublisher" | Out-Null
    }
}

if (Test-Path $PfxPath) {
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(
        $PfxPath,
        "",
        [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
    )
    $sig = Set-AuthenticodeSignature -FilePath $ExePath -Certificate $cert -HashAlgorithm SHA256 -IncludeChain All -TimestampServer "http://timestamp.digicert.com"
    if ($sig.Status -eq "UnknownError") {
        # Retry without timestamp server when offline.
        $sig = Set-AuthenticodeSignature -FilePath $ExePath -Certificate $cert -HashAlgorithm SHA256 -IncludeChain All
    }
    Write-Host "Signature status: $($sig.Status) — $($sig.StatusMessage)"
    if ($sig.SignerCertificate) {
        Write-Host "Publisher: $($sig.SignerCertificate.Subject)"
    }
} else {
    Write-Host "No PFX provided (client PC mode). Verifying existing signature on $ExePath..."
    $sig = Get-AuthenticodeSignature -FilePath $ExePath
    Write-Host "Signature status: $($sig.Status) — $($sig.StatusMessage)"
}

if (-not $TrustLocally) {
    Write-Host "Tip: Run with -TrustLocally to trust shareinput-root-ca.cer & shareinput-windows.cer on this Windows PC."
}

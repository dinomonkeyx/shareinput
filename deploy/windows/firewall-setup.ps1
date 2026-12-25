#requires -RunAsAdministrator
<#
.SYNOPSIS
    Configures Windows Firewall rules scoped strictly to the Private network profile
    for shareinput by dinomonkeyx (Chiranjeeb Das) — input UDP, discovery HMAC beacons,
    pairing mDNS, and control TCP.
#>

param(
    [int]$InputUdpPort = 24810,
    [int]$DiscoveryUdpPort = 24811,
    [int]$ControlTcpPort = 24812,
    [string]$DaemonPath = "$PSScriptRoot\..\..\release\ShareInput-1.0.0-windows-x86_64.exe"
)

$ErrorActionPreference = "Stop"

$rules = @(
    @{
        Name        = "shareinput-Input-UDP"
        DisplayName = "shareinput Hot-Path Input (UDP)"
        Protocol    = "UDP"
        LocalPort   = $InputUdpPort
    },
    @{
        Name        = "shareinput-Discovery-UDP"
        DisplayName = "shareinput Paired Discovery Beacons (UDP)"
        Protocol    = "UDP"
        LocalPort   = $DiscoveryUdpPort
    },
    @{
        Name        = "shareinput-Control-TCP"
        DisplayName = "shareinput Control & Clipboard (TCP)"
        Protocol    = "TCP"
        LocalPort   = $ControlTcpPort
    },
    @{
        Name        = "shareinput-mDNS-Pairing-UDP"
        DisplayName = "shareinput Pairing Mode mDNS (UDP 5353)"
        Protocol    = "UDP"
        LocalPort   = 5353
    }
)

foreach ($rule in $rules) {
    netsh advfirewall firewall delete rule name="$($rule.DisplayName)" | Out-Null

    $cmd = @(
        "advfirewall", "firewall", "add", "rule",
        "name=`"$($rule.DisplayName)`"",
        "dir=in",
        "action=allow",
        "protocol=$($rule.Protocol)",
        "localport=$($rule.LocalPort)",
        "profile=private",
        "remoteip=localsubnet"
    )

    if (Test-Path $DaemonPath) {
        $resolved = (Resolve-Path $DaemonPath).Path
        $cmd += "program=`"$resolved`""
    }

    & netsh @cmd
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to add firewall rule: $($rule.DisplayName)"
    }
    Write-Host "Configured rule: $($rule.DisplayName) ($($rule.Protocol)/$($rule.LocalPort), Private/LocalSubnet)"
}

Write-Host "shareinput firewall configuration complete."

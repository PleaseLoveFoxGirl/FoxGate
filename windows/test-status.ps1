# Regression tests for the read-only Windows status calculation.
# Mock only the NetSecurity query commands; no firewall rules are changed.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$global:FoxGateMockRules = @()
function global:Get-NetFirewallRule {
    param([string[]]$DisplayName, [string]$ErrorAction)
    return @($global:FoxGateMockRules | Where-Object { $DisplayName -contains $_.DisplayName })
}
function global:Get-NetFirewallApplicationFilter {
    param($AssociatedNetFirewallRule)
    return [pscustomobject]@{ Program = $AssociatedNetFirewallRule.Program }
}
$program = [IO.Path]::GetFullPath((Join-Path $PSHOME 'pwsh.exe'))
$hash = [Security.Cryptography.SHA256]::Create()
try {
    $id = ([BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($program.ToUpperInvariant())))).Replace('-', '').Substring(0, 24)
} finally { $hash.Dispose() }
$prefix = "FoxGate-$id"
function New-MockRules {
    param([string]$Path = $program, [bool]$Enabled = $true, [string]$Action = 'Block', [string]$Profile = 'Any', [bool]$DuplicateDirection = $false)
    $secondDirection = if ($DuplicateDirection) { 'Inbound' } else { 'Outbound' }
    return @(
        [pscustomobject]@{ DisplayName = "$prefix-Inbound"; Enabled = $Enabled; Direction = 'Inbound'; Action = $Action; Profile = $Profile; Program = $Path },
        [pscustomobject]@{ DisplayName = "$prefix-Outbound"; Enabled = $Enabled; Direction = $secondDirection; Action = $Action; Profile = $Profile; Program = $Path }
    )
}
function Assert-Status {
    param([string]$Label, [object[]]$Rules, [bool]$Expected)
    $global:FoxGateMockRules = @($Rules)
    $status = . (Join-Path $PSScriptRoot 'FoxGate.ps1') -Action Status -Program $program
    if ([bool]$status.Isolated -ne $Expected) {
        throw ($Label + ': expected Isolated=' + $Expected + ', got ' + $status.Isolated)
    }
    Write-Host ('PASS ' + $Label)
}
Assert-Status 'valid inbound/outbound pair' (New-MockRules) $true
Assert-Status 'wrong executable path' (New-MockRules -Path (Join-Path $PSHOME 'powershell.exe')) $false
Assert-Status 'disabled rules' (New-MockRules -Enabled $false) $false
Assert-Status 'allow rules' (New-MockRules -Action 'Allow') $false
Assert-Status 'non-global profile' (New-MockRules -Profile 'Domain') $false
Assert-Status 'duplicate direction' (New-MockRules -DuplicateDirection $true) $false
Assert-Status 'missing rule' @((New-MockRules)[0]) $false

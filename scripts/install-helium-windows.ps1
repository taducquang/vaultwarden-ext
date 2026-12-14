<#
.SYNOPSIS
  Configures Helium Browser on Windows 11 to automatically install and auto-update
  Vaultwarden Ext directly from GitHub Releases (CRX3 + updates.xml).

.EXAMPLE
  # Run in PowerShell as Administrator:
  .\install-helium-windows.ps1

.EXAMPLE
  # Remove the policy:
  .\install-helium-windows.ps1 -Uninstall
#>
param(
  [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'

$ExtId     = 'bkbmfjdpdmekoophoophipnaofenbdac'
$UpdateUrl = 'https://github.com/taducquang/vaultwarden-ext/releases/latest/download/updates.xml'
$Entry     = "$ExtId;$UpdateUrl"
$ForceKey  = 'HKLM:\SOFTWARE\Policies\Helium\ExtensionInstallForcelist'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Error 'Please run this script in an Administrator PowerShell window.'
  exit 1
}

if ($Uninstall) {
  if (Test-Path $ForceKey) {
    $props = (Get-ItemProperty -Path $ForceKey).PSObject.Properties |
      Where-Object { $_.Name -match '^\d+$' -and ($_.Value -like "$ExtId;*") }
    foreach ($p in $props) {
      Remove-ItemProperty -Path $ForceKey -Name $p.Name
      Write-Host "Removed policy entry '$($p.Name)' from $ForceKey"
    }
  }
  Write-Host 'Done. Restart Helium (or open helium://policy -> Reload policies) to apply.'
  exit 0
}

if (-not (Test-Path $ForceKey)) {
  New-Item -Path $ForceKey -Force | Out-Null
}

$existing = (Get-ItemProperty -Path $ForceKey).PSObject.Properties |
  Where-Object { $_.Name -match '^\d+$' }

$matched = $existing | Where-Object { $_.Value -like "$ExtId;*" } | Select-Object -First 1
if ($matched) {
  $slot = $matched.Name
} else {
  $used = @($existing | ForEach-Object { [int]$_.Name })
  $slot = 1
  while ($used -contains $slot) { $slot++ }
  $slot = [string]$slot
}

New-ItemProperty -Path $ForceKey -Name $slot -Value $Entry -PropertyType String -Force | Out-Null

Write-Host ''
Write-Host "Configured Helium auto-update policy:" -ForegroundColor Green
Write-Host "  Key   : $ForceKey"
Write-Host "  Name  : $slot"
Write-Host "  Value : $Entry"
Write-Host ''
Write-Host 'Next steps:' -ForegroundColor Cyan
Write-Host '  1. In Helium, open helium://extensions and remove any old unpacked copy of Vaultwarden Ext.'
Write-Host '  2. Open helium://policy and click "Reload policies" (or restart Helium).'
Write-Host '  3. Helium will install Vaultwarden Ext automatically and auto-update it from GitHub Releases.'

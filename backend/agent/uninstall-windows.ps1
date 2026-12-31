<#
.SYNOPSIS
  Removes the SIEM/XDR agent from Windows. Run in an elevated PowerShell. Add -Purge to also delete its identity, spool, configuration and log
  (the host would then have to be enrolled again).
#>
param([switch]$Purge)
$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run this script as Administrator." }
$t = Get-ScheduledTask -TaskName 'SiemAgent' -ErrorAction SilentlyContinue
if ($t) { Stop-ScheduledTask -TaskName 'SiemAgent' -ErrorAction SilentlyContinue; Unregister-ScheduledTask -TaskName 'SiemAgent' -Confirm:$false }
Get-CimInstance Win32_Process -Filter "Name like 'python%'" | Where-Object { $_.CommandLine -like '*siem_agent.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
Remove-Item -Recurse -Force (Join-Path $env:ProgramFiles 'SiemAgent') -ErrorAction SilentlyContinue
if ($Purge) { Remove-Item -Recurse -Force (Join-Path $env:ProgramData 'SiemAgent') -ErrorAction SilentlyContinue; Write-Host "Agent removed; identity, spool and configuration deleted." }
else { Write-Host "Agent removed; identity and spool kept in $env:ProgramData\SiemAgent (use -Purge to delete)." }

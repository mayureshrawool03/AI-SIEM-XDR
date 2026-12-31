<#
.SYNOPSIS
  Enrolls this Windows machine: checks the machine and the server port, then runs install-windows.ps1 next to this script.
.DESCRIPTION
  Run in an elevated PowerShell:      .\enroll.ps1 [-Server https://host:8482] [-ServerIp 10.0.0.5] [-CaFile C:\path\ca.pem] [-Python C:\path\python.exe]
  Only add or correct the hosts entry (machine already enrolled):  .\enroll.ps1 -HostsOnly
  With a server IP, the line "<ip> <server name>" is added to the Windows hosts file during enrollment.
  Checks only (no token, no changes):  .\enroll.ps1 -Check
  -Server, -ServerIp and -CaFile default to server.conf and ca.pem next to this script (scripts/make-enroll-kit.sh writes both).
  The one-time token is asked for with the input hidden. For unattended use set SIEM_ENROLL_TOKEN from a secret store; there is no token parameter.
#>
param(
  [string]$Server = "",
  [string]$CaFile = "",
  [string]$Python = "",
  [string]$ServerIp = "",
  [switch]$HostsOnly,
  [switch]$Check
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

foreach ($f in 'siem_agent.py', 'install-windows.ps1', 'config.windows.example.json') {
  if (-not (Test-Path -LiteralPath (Join-Path $here $f))) { throw "Missing file next to enroll.ps1: $f" }
}
$conf = Join-Path $here 'server.conf'
function Get-Conf([string]$key) {
  if (-not (Test-Path -LiteralPath $conf)) { return '' }
  $line = Get-Content -LiteralPath $conf | Where-Object { $_ -like "$key=*" } | Select-Object -First 1
  if ($line) { return $line.Substring($key.Length + 1).Trim() } else { return '' }
}
$confUrl = (Get-Conf 'SERVER_URL').TrimEnd('/')
if (-not $Server) { $Server = $confUrl }
if (-not $Server) { throw "No server address: pass -Server https://host:8482" }
$Server = $Server.TrimEnd('/')
if ($Server -notmatch '^https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:\d{1,5})?$') { throw "The server address must look like https://host:8482" }
# the IP in server.conf belongs to the server in server.conf: it is not used for another address given with -Server
if (-not $ServerIp -and $Server -eq $confUrl) { $ServerIp = Get-Conf 'SERVER_IP' }
$serverName = ([Uri]$Server).DnsSafeHost.ToLowerInvariant()
$hostsFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$hostsMark = 'added by KAVACH enrollment'

# present | absent | update (our own line has an old IP) | conflict:<ip> (someone else mapped the name elsewhere)
function Get-HostsState([string]$file, [string]$ip, [string]$name) {
  $have = $false; $stale = $false; $other = ''
  foreach ($line in [IO.File]::ReadAllLines($file)) {
    $fields = @((($line -replace '#.*$', '').Trim()) -split '\s+' | Where-Object { $_ })
    if ($fields.Count -lt 2) { continue }
    if (@($fields[1..($fields.Count - 1)] | ForEach-Object { $_.ToLowerInvariant() }) -notcontains $name) { continue }
    if ($fields[0] -eq $ip) { $have = $true } elseif ($line.Contains($hostsMark)) { $stale = $true } elseif (-not $other) { $other = $fields[0] }
  }
  if ($other) { return "conflict:$other" }
  if ($stale) { return 'update' }
  if ($have) { return 'present' }
  return 'absent'
}
function Assert-NoHostsConflict([string]$state) {
  if ($state -like 'conflict:*') { throw "$hostsFile already points $serverName to $($state.Substring(9)), not to $ServerIp. That line was not added by this script, so it was not changed. Correct or remove it, then run again." }
}
function Set-HostsEntry {
  $state = Get-HostsState $hostsFile $ServerIp $serverName
  Assert-NoHostsConflict $state
  if ($state -eq 'present') { Write-Host "Hosts entry already there: $ServerIp $serverName"; return }
  if (-not (Test-Path -LiteralPath "$hostsFile.kavach-backup")) { Copy-Item -LiteralPath $hostsFile -Destination "$hostsFile.kavach-backup" }
  # every line is kept except an older line of our own for this name; then the new one is added
  $keep = @([IO.File]::ReadAllLines($hostsFile) | Where-Object { -not ($_.Contains($hostsMark) -and @((($_ -replace '#.*$', '').Trim()) -split '\s+') -contains $serverName) })
  [IO.File]::WriteAllLines($hostsFile, [string[]]($keep + "$ServerIp $serverName # $hostsMark"))
  if ((Get-HostsState $hostsFile $ServerIp $serverName) -ne 'present') { throw "The hosts entry could not be verified in $hostsFile" }
  ipconfig /flushdns | Out-Null
  Write-Host "Hosts entry added: $ServerIp $serverName (previous file saved as $hostsFile.kavach-backup)"
}

if ($ServerIp) {
  $parsed = $null
  if (-not [Net.IPAddress]::TryParse($ServerIp, [ref]$parsed) -or ($ServerIp -notmatch ':' -and $ServerIp -notmatch '^(\d{1,3}\.){3}\d{1,3}$')) { throw "The server IP is not a valid IP address: $ServerIp" }
  if ([Net.IPAddress]::TryParse($serverName, [ref]$parsed)) { throw "The server address is already an IP address: no hosts entry applies" }
}
if ($HostsOnly) {
  if (-not $ServerIp) { throw "No server IP: pass -ServerIp, or build the kit with --server-ip" }
  $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
  if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run this script as Administrator." }
  Set-HostsEntry
  return
}
if (-not $CaFile) { $CaFile = Join-Path $here 'ca.pem' }
if (-not (Test-Path -LiteralPath $CaFile)) { throw "CA certificate not found: $CaFile" }
$CaFile = (Resolve-Path -LiteralPath $CaFile).Path
$pem = Get-Content -Raw -LiteralPath $CaFile
if ($pem -match 'PRIVATE KEY') { throw "$CaFile contains a private key. Use only the public CA certificate and remove that file from this machine." }
if ($pem -notmatch 'BEGIN CERTIFICATE') { throw "$CaFile is not a PEM certificate" }

if (-not $Check) {
  $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
  if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run this script as Administrator." }
}

# an existing agent keeps its old server settings and identity, so installing over it would not enroll again (and would replace its CA)
$found = @()
foreach ($d in (Join-Path $env:ProgramData 'SiemAgent'), (Join-Path $env:ProgramFiles 'SiemAgent')) { if (Test-Path -LiteralPath $d) { $found += $d } }
if (Get-ScheduledTask -TaskName 'SiemAgent' -ErrorAction SilentlyContinue) { $found += 'scheduled task SiemAgent' }
if ($found.Count) {
  throw ("STOP: an agent (or part of one) is already on this machine: " + ($found -join ', ') + ". Nothing was changed. To enroll again: revoke the old agent in the console, run .\uninstall-windows.ps1 -Purge (deletes its identity, settings and unsent data), then run this script again with a new token.")
}

# only the port is tested here; the certificate and host name are verified by the agent during enrollment
$uri = [Uri]$Server
$client = New-Object Net.Sockets.TcpClient
$connectTo = if ($ServerIp) { $ServerIp } else { $uri.DnsSafeHost }
try {
  if (-not $client.ConnectAsync($connectTo, $uri.Port).Wait(10000)) { throw "timed out" }
} catch { throw "Cannot reach $($uri.DnsSafeHost) on TCP port $($uri.Port). Check the address and the firewall. ($($_.Exception.Message))" }
finally { $client.Close() }
Write-Host "The server port is reachable."
if ($ServerIp) {
  $hostsState = Get-HostsState $hostsFile $ServerIp $serverName
  Assert-NoHostsConflict $hostsState
  if ($Check -and $hostsState -ne 'present') { Write-Host "Hosts entry: '$ServerIp $serverName' will be added during enrollment." }
}

if ($Check) { Write-Host "Checks passed. Nothing was installed. (The certificate, Python and a token are not tested by -Check.)"; return }

if (-not $env:SIEM_ENROLL_TOKEN) {
  $secure = Read-Host "Enrollment token (input hidden)" -AsSecureString
  $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
  try { $env:SIEM_ENROLL_TOKEN = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr).Trim() }
  finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
}
if (-not $env:SIEM_ENROLL_TOKEN) { throw "An enrollment token is required." }

if ($ServerIp) { Set-HostsEntry }      # before the installer: the agent finds the server by name

try { & (Join-Path $here 'install-windows.ps1') -Server $Server -CaFile $CaFile -Python $Python }
catch {
  Write-Warning "The installer failed and may have left a partial install. Before retrying run .\uninstall-windows.ps1 -Purge, and use a new token if this one was accepted."
  throw
}
finally { Remove-Item Env:\SIEM_ENROLL_TOKEN -ErrorAction SilentlyContinue }

Start-Sleep -Seconds 5
$task = Get-ScheduledTask -TaskName 'SiemAgent' -ErrorAction SilentlyContinue
if (-not $task -or $task.State -ne 'Running') { throw "Installed, but the SiemAgent task is not running. Check $env:ProgramData\SiemAgent\agent.log" }
Write-Host "Installed and the SiemAgent task is running."
Write-Host "NOT YET CONFIRMED: in the console, check that this machine appears on Hosts and that its heartbeat keeps updating."

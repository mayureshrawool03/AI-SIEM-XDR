<#
.SYNOPSIS
  Host-side deployment script for Windows (docs/agent-deployment.md). Runs ON THE HOST, in an elevated PowerShell, from the package the console's command downloaded and verified (SHA-256).

.DESCRIPTION
  .\deploy.ps1 -Server https://siem.example.internal:8482 -Deployment dp-0123456789ab -Mode check|install|cleanup -Profile default

  check    prerequisite check only: reads the host, installs nothing, changes nothing
  install  preflight, then install-windows.ps1, then the configuration profile, then reports. The console declares success only when the agent has checked in.
  cleanup  removes what a failed or cancelled install left behind (uninstall-windows.ps1)

  The deployment token is asked for with hidden input (or taken from the SIEM_ENROLL_TOKEN environment variable): it is never a parameter, so it is not in PowerShell history.
  NOTE: this script has not been run on a real Windows host in this repository's tests (only reviewed); try a check-mode deployment first.
#>
param(
  [Parameter(Mandatory = $true)][string]$Server,
  [Parameter(Mandatory = $true)][string]$Deployment,
  [ValidateSet('check', 'install', 'cleanup')][string]$Mode = 'install',
  [string]$Profile = 'default',
  [string]$Python = ''
)
$ErrorActionPreference = 'Stop'
if ($Server -notmatch '^https://') { throw "-Server must start with https:// (the agent never uses plain HTTP)." }
if ($Deployment -notmatch '^dp-[0-9a-f]{12}$') { throw "-Deployment must look like dp-0123456789ab" }
if ($Profile -notmatch '^[a-z0-9_-]{1,32}$') { throw "invalid -Profile" }
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($Mode -ne 'check' -and -not $admin) { throw "Run this in an elevated PowerShell (Run as administrator): $Mode needs it." }

$tok = $env:SIEM_ENROLL_TOKEN
if (-not $tok) {
  $sec = Read-Host -AsSecureString ("Deployment token (input hidden" + $(if ($Mode -eq 'cleanup') { ', press Enter to skip reporting' } else { '' }) + ')')
  $tok = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
}
if (-not $tok -and $Mode -ne 'cleanup') { throw "a deployment token is required" }
$env:SIEM_ENROLL_TOKEN = $tok; $env:SIEM_SERVER_URL = $Server; $env:SIEM_CA_FILE = Join-Path $here 'ca.pem'

function Find-Python {
  if ($Python -and (Test-Path -LiteralPath $Python)) { return $Python }
  foreach ($c in @('py', 'python', 'python3')) {
    $cmd = Get-Command $c -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source -notmatch 'WindowsApps') { return $cmd.Source }
  }
  return $null
}
$py = Find-Python
if (-not $py) { throw "Python 3.8+ was not found (the Microsoft Store stub does not count). Install it from python.org first." }
$agent = Join-Path $here 'siem_agent.py'
function Report([string]$phase, [string]$code = '', [string]$detail = '') {
  if (-not $env:SIEM_ENROLL_TOKEN) { return }
  $a = @($agent, '--deploy-report', $phase); if ($code) { $a += @('--code', $code) }; if ($detail) { $a += @('--detail', $detail) }
  try { & $py @a *> $null } catch { }
}
$script:reported = $false
function Fail([string]$code, [string]$msg) { $script:reported = $true; Write-Host "FAILED: $msg"; Report 'failed' $code $msg; exit 1 }

try {
  if ($Mode -eq 'cleanup') {
    Write-Host "Removing what the installer put on this host..."
    & (Join-Path $here 'uninstall-windows.ps1') -Purge
    Report 'cleanup_done' '' 'cleanup run on the host'
    Write-Host "Cleanup finished. Revoke any enrolled agent in the console (Administration > Agents) if it still shows as active."
    exit 0
  }
  Write-Host "Prerequisite check ($Mode) - nothing is changed on this host:"
  & $py $agent --preflight --mode $Mode --expect-platform windows --expect-arch amd64
  if ($LASTEXITCODE -ne 0) { $script:reported = $true; Write-Host "Prerequisites not met (reported to the console). Fix the items marked FAIL and retry."; exit 3 }
  if ($Mode -eq 'check') { Write-Host "All prerequisites are met. Nothing was installed."; exit 0 }
  Report 'package_verified' '' 'package checksum verified by the download command'
  Report 'installing' '' 'running the platform installer'
  & (Join-Path $here 'install-windows.ps1') -Server $Server -CaFile (Join-Path $here 'ca.pem') -Python $py
  if ($LASTEXITCODE -ne 0 -and $null -ne $LASTEXITCODE) { Fail 'install_failed' 'the platform installer failed: see the output above' }
  $prof = Join-Path $here "profiles\$Profile.json"
  if ((Test-Path $prof) -and $Profile -ne 'default') {
    $cfgPath = Join-Path $env:ProgramData 'SiemAgent\config.json'
    & $py $agent --config $cfgPath --apply-profile $prof
    if ($LASTEXITCODE -ne 0) { Fail 'install_failed' 'the configuration profile was refused or could not be applied' }
  }
  # an upgrade replaces the file of an agent that is ALREADY running: restart it so the new code and profile are what actually runs
  Stop-ScheduledTask -TaskName 'SiemAgent' -ErrorAction SilentlyContinue; Start-ScheduledTask -TaskName 'SiemAgent' -ErrorAction SilentlyContinue
  Report 'installed' '' 'installer finished; waiting for the agent to check in'
  Write-Host "Installed. The console marks this deployment successful only after the agent checks in with its version and health (usually within a minute)."
} catch {
  if (-not $script:reported -and $Mode -eq 'install') { Report 'failed' 'install_failed' ("the deployment script stopped: " + ($_.Exception.Message -replace '[\r\n]+', ' ')) }
  throw
}

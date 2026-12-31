<#
.SYNOPSIS
  Installs the SIEM/XDR agent on Windows and runs it as a SYSTEM scheduled task that starts at boot and restarts if it stops.

.DESCRIPTION
  Run in an ELEVATED PowerShell (Run as administrator), from the folder holding siem_agent.py and config.windows.example.json:

    $env:SIEM_ENROLL_TOKEN = 'enr_xxxxxxxx'      # preferred over -Token: it stays out of the command line and of the process list
    .\install-windows.ps1 -Server https://siem.example.internal:8482 -CaFile C:\temp\ca.pem
    Remove-Item Env:\SIEM_ENROLL_TOKEN

  Upgrade (the host is already enrolled; configuration, identity and unsent data are kept, no token is needed):

    .\install-windows.ps1

  Needs Python 3.8 or newer already installed (python.org installer, "py" launcher or similar). The Microsoft Store "python.exe" stub is not usable and is skipped.
  The agent runs as SYSTEM: reading the Security event log and every process's details needs it. Nothing is downloaded by this script.

  What it does: copies the agent to %ProgramFiles%\SiemAgent, creates %ProgramData%\SiemAgent (config, state, spool, log) with an ACL limited to SYSTEM and Administrators,
  checks the TLS policy, enrols with the one-time token, and registers the task "SiemAgent".
#>
param(
  [string]$Server = "",         # new host: required. An enrolled host keeps the server it enrolled with.
  [string]$CaFile = "",         # new host: required (the server's PUBLIC CA certificate)
  [string]$Token = "",          # optional: when empty the SIEM_ENROLL_TOKEN environment variable is used (keeps it out of history and the process list)
  [string]$Python = ""
)
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramFiles 'SiemAgent'
$data = Join-Path $env:ProgramData 'SiemAgent'
$state = Join-Path $data 'state'
$enrolled = Test-Path -LiteralPath (Join-Path $state 'identity.json')
if (-not $CaFile) { $bundled = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'ca.pem'; if (Test-Path -LiteralPath $bundled) { $CaFile = $bundled } }   # a package built with --ca carries the server's PUBLIC certificate
if (-not $enrolled) {
  if (-not $Token) { $Token = $env:SIEM_ENROLL_TOKEN }
  if (-not $Token) { throw "No enrollment token: set the SIEM_ENROLL_TOKEN environment variable (preferred) or pass -Token." }
  if (-not $Server) { throw "-Server is required on a new host." }
  if (-not $CaFile) { throw "-CaFile is required on a new host (the server's public CA certificate)." }
} else {
  Write-Host "This host is already enrolled: upgrading. Configuration, identity and unsent data are kept."
  $Token = ""; $Server = ""
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run this script as Administrator." }
if (-not $enrolled -and $Server -notmatch '^https://') { throw "-Server must start with https:// (the agent never uses plain HTTP)." }
if ($CaFile) {
  if (-not (Test-Path -LiteralPath $CaFile)) { throw "CA file not found: $CaFile" }
  $caText = Get-Content -Raw -LiteralPath $CaFile
  if ($caText -notmatch 'BEGIN CERTIFICATE') { throw "$CaFile is not a PEM certificate." }
  if ($caText -match 'PRIVATE KEY') { throw "$CaFile contains a private key. Give only the server's public CA certificate." }
}
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
foreach ($f in 'siem_agent.py', 'config.windows.example.json') { if (-not (Test-Path (Join-Path $here $f))) { throw "$f must be next to this script." } }

function Test-Python([string]$exe) {
  if (-not $exe -or -not (Test-Path -LiteralPath $exe)) { return $false }
  if ($exe -like '*\WindowsApps\*') { return $false }                      # the Store stub, not a real interpreter
  # -I: do not import from the current folder or PYTHON* variables; this runs elevated
  try { & $exe -I -c "import sys, ssl; sys.exit(0 if sys.version_info >= (3, 8) else 1)" 2>$null; return ($LASTEXITCODE -eq 0) } catch { return $false }
}
$py = $null
$candidates = @($Python)
$cmd = Get-Command python.exe -ErrorAction SilentlyContinue; if ($cmd) { $candidates += $cmd.Source }
$pyl = Get-Command py.exe -ErrorAction SilentlyContinue
if ($pyl) { try { $candidates += (& $pyl.Source -3 -I -c "import sys; print(sys.executable)" 2>$null) } catch {} }
foreach ($c in $candidates) { if (Test-Python $c) { $py = (Resolve-Path -LiteralPath $c).Path; break } }
if (-not $py) { throw "No usable Python 3.8+ found. Install Python for all users from python.org (or pass -Python C:\path\python.exe) and run this again." }
Write-Host "Using $py"

# check the new agent and the TLS policy BEFORE anything is changed (from the system folder, so nothing in the current folder can be imported by an elevated process)
$ErrorActionPreference = 'Continue'      # Windows PowerShell 5.1 turns a native program's stderr text into an error under 'Stop'
$ver = (& $py -I (Join-Path $here 'siem_agent.py') --version 2>&1 | Out-String).Trim()
$verExit = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($verExit -ne 0) { throw "The agent in $here does not start on this Python: $ver" }
Write-Host "Installing $ver"
$caCheck = if ($CaFile) { $CaFile } else { Join-Path $data 'ca.pem' }
$env:SIEM_CA_FILE = $caCheck
try { & $py -I (Join-Path $here 'siem_agent.py') --config (Join-Path $env:TEMP 'siem-agent-no-such-config.json') --check-tls } finally { Remove-Item Env:\SIEM_CA_FILE -ErrorAction SilentlyContinue }
if ($LASTEXITCODE -ne 0) { throw "This Python cannot meet the agent's TLS policy (TLS 1.2+ with certificate and host-name checks). Not installing." }

# an upgrade must stop the running agent first: Start-ScheduledTask does nothing for a task that is already running, so the old code would keep running until the next reboot
$existing = Get-ScheduledTask -TaskName 'SiemAgent' -ErrorAction SilentlyContinue
if ($existing) {
  Stop-ScheduledTask -TaskName 'SiemAgent' -ErrorAction SilentlyContinue
  Get-CimInstance Win32_Process -Filter "Name like 'python%'" | Where-Object { $_.CommandLine -like '*siem_agent.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
  Start-Sleep -Seconds 2
}
foreach ($d in $root, $data, $state) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
Copy-Item -LiteralPath (Join-Path $here 'siem_agent.py') -Destination $root -Force
if ($CaFile) { Copy-Item -LiteralPath $CaFile -Destination (Join-Path $data 'ca.pem') -Force }

# configuration (UTF-8 without a BOM, which Python's json module requires)
$cfgPath = Join-Path $data 'config.json'
if (-not (Test-Path -LiteralPath $cfgPath)) {
  $cfg = Get-Content -Raw -LiteralPath (Join-Path $here 'config.windows.example.json') | ConvertFrom-Json
  $cfg.server_url = $Server
  $cfg.ca_file = (Join-Path $data 'ca.pem')
  $cfg.state_dir = $state
  $cfg.log_file = (Join-Path $data 'agent.log')
  [IO.File]::WriteAllText($cfgPath, ($cfg | ConvertTo-Json -Depth 8), (New-Object Text.UTF8Encoding($false)))
}

# permissions: the identity key and the spool live under $data, so only SYSTEM and Administrators may read it; the program folder is read-only for everyone else
& icacls.exe $data /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" | Out-Null
& icacls.exe $root /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" "BUILTIN\Users:(OI)(CI)RX" | Out-Null

$agent = Join-Path $root 'siem_agent.py'
if (-not $enrolled) {
  Write-Host "Enrolling..."
  $env:SIEM_ENROLL_TOKEN = $Token
  try { & $py -I $agent --config $cfgPath --enroll; if ($LASTEXITCODE -ne 0) { throw "Enrollment failed (exit $LASTEXITCODE). Check the token (wrong, used or expired), the server name in the certificate, and that the port is reachable. Nothing is running." } }
  finally { Remove-Item Env:\SIEM_ENROLL_TOKEN -ErrorAction SilentlyContinue }
}

$action = New-ScheduledTaskAction -Execute $py -Argument ('"{0}" --config "{1}"' -f $agent, $cfgPath) -WorkingDirectory $root
$trigger = New-ScheduledTaskTrigger -AtStartup
$task = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable `
  -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName 'SiemAgent' -Action $action -Trigger $trigger -Principal $task -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName 'SiemAgent'

# prove it: the agent's own health check, with a few tries while it starts
Write-Host "Verifying (the server must accept this agent's credential)..."
$ok = $false; $out = ""
$ErrorActionPreference = 'Continue'
for ($i = 0; $i -lt 12; $i++) {
  $out = & $py -I $agent --config $cfgPath --status 2>&1 | Out-String
  if ($LASTEXITCODE -eq 0) { $ok = $true; break }
  Start-Sleep -Seconds 3
}
$ErrorActionPreference = 'Stop'
Write-Host $out
if ($ok) { Write-Host "Installed: the agent is running and reporting. It should appear in the console under Hosts within a minute."; exit 0 }
Write-Warning "The agent is installed but NOT confirmed healthy. See the lines marked PROBLEM above. Look at:  Get-ScheduledTask SiemAgent | Get-ScheduledTaskInfo   and   Get-Content -Tail 50 '$data\agent.log'"
exit 4

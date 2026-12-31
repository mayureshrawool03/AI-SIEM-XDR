# Microsoft Intune (or any Windows MDM that runs PowerShell as SYSTEM): enrolls this PC with a limited group token. Safe to run again: an enrolled PC is left as it is.
#
#   1. Deploy the enrollment kit folder to the PC first (for example as a Win32 app to C:\ProgramData\KavachKit\siem-enroll-kit, writable by administrators only).
#   2. Make a token for this rollout:  scripts/rollout.py ... token --devices N --hours H   (or in the console).
#   3. Put the token in $Token below in the copy you upload to Intune. NEVER commit that copy to Git.
#
# Who can see the token: Intune platform scripts take no secret parameters, so the token is part of the script. Intune administrators can read it, and a copy of the
# script is processed on each device. Limit the token to the number of PCs, keep it short-lived, cancel it afterwards, and delete the script assignment.
param([string]$KitPath = 'C:\ProgramData\KavachKit\siem-enroll-kit')
$ErrorActionPreference = 'Stop'
$Token = ''     # <- paste the rollout token here, only in the copy uploaded to Intune

$found = @()
foreach ($d in (Join-Path $env:ProgramData 'SiemAgent'), (Join-Path $env:ProgramFiles 'SiemAgent')) { if (Test-Path -LiteralPath $d) { $found += $d } }
if (Get-ScheduledTask -TaskName 'SiemAgent' -ErrorAction SilentlyContinue) { $found += 'scheduled task SiemAgent' }
if ($found.Count) { Write-Output ('An agent is already installed (' + ($found -join ', ') + '). Nothing to do.'); exit 0 }

if (-not $Token) { $Token = $env:SIEM_ENROLL_TOKEN }
if (-not $Token) { Write-Error 'No token. Paste the rollout token into the copy of this script that you upload to Intune.'; exit 1 }
$enroll = Join-Path $KitPath 'enroll.ps1'
if (-not (Test-Path -LiteralPath $enroll)) { Write-Error "Enrollment kit not found at $KitPath. Deploy it before this script."; exit 1 }
# the kit is run as SYSTEM: refuse a folder that ordinary users can write to
$writers = (Get-Acl -LiteralPath $KitPath).Access | Where-Object {
  $_.AccessControlType -eq 'Allow' -and ($_.FileSystemRights.ToString() -match 'Write|Modify|FullControl') -and
  ($_.IdentityReference.Value -match '^(Everyone|BUILTIN\\Users|NT AUTHORITY\\Authenticated Users)$') }
if ($writers) { Write-Error "$KitPath can be changed by ordinary users, so it will not be run."; exit 1 }

$env:SIEM_ENROLL_TOKEN = $Token.Trim()
try { & $enroll; exit 0 }
catch { Write-Error $_.Exception.Message; exit 1 }
finally { Remove-Item Env:\SIEM_ENROLL_TOKEN -ErrorAction SilentlyContinue }

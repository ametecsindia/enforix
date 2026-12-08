#Requires -RunAsAdministrator
# ENFORIX prototype installer (until the MSI exists). Windows 10 22H2 or
# Windows 11, Pro/Enterprise/Education, x64. Installs in AUDIT state: nothing
# is blocked until an administrator applies a policy in the ENFORIX app.
$ErrorActionPreference = 'Stop'
$src = $PSScriptRoot
$dst = Join-Path $env:ProgramFiles 'ENFORIX'

$os = Get-CimInstance Win32_OperatingSystem
$build = [int]$os.BuildNumber
if ($build -lt 19045 -and -not ($build -eq 19044 -and $os.Caption -match 'LTSC')) {
  throw "ENFORIX needs Windows 10 22H2 (build 19045), Windows 10 LTSC 2021 or Windows 11. This PC: $($os.Caption) build $build."
}
if (-not [Environment]::Is64BitOperatingSystem) { throw 'ENFORIX needs 64-bit Windows.' }
if ($os.Caption -match 'Home') { Write-Warning "$($os.Caption): device-control policies are documented for Pro/Enterprise/Education only; enforcement on Home is not verified." }

# Microsoft Edge WebView2 Runtime (ships with Windows 11; most Windows 10 PCs have it via Edge updates)
function Test-WebView2 {
  foreach ($k in 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}',
                 'HKLM:\SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}') {
    $v = (Get-ItemProperty $k -Name pv -ErrorAction SilentlyContinue).pv
    if ($v -and $v -ne '0.0.0.0') { return $true }
  }
  return $false
}
if (-not (Test-WebView2)) {
  $boot = Join-Path $src 'MicrosoftEdgeWebview2Setup.exe'
  if (-not (Test-Path $boot)) {
    Write-Host 'Downloading the Microsoft WebView2 Runtime bootstrapper from Microsoft...'
    $boot = Join-Path $env:TEMP 'MicrosoftEdgeWebview2Setup.exe'
    Invoke-WebRequest -UseBasicParsing 'https://go.microsoft.com/fwlink/p/?LinkId=2124703' -OutFile $boot
  }
  $sig = Get-AuthenticodeSignature $boot
  if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw 'WebView2 bootstrapper signature is not a valid Microsoft signature; not running it.' }
  Start-Process $boot -ArgumentList '/silent', '/install' -Wait
  if (-not (Test-WebView2)) { Write-Warning 'WebView2 Runtime still not detected; the ENFORIX window may not open until it is installed.' }
}

if (Get-Service ENFORIXService -ErrorAction SilentlyContinue) { Stop-Service ENFORIXService -ErrorAction SilentlyContinue }
New-Item -ItemType Directory $dst -Force | Out-Null
Copy-Item (Join-Path $src 'enforix-service.exe'), (Join-Path $src 'enforixctl.exe'), (Join-Path $src 'enforix-desktop.exe'), (Join-Path $src 'enforix-consolidator.exe') $dst -Force
icacls $dst /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null

if (-not (Get-Service ENFORIXService -ErrorAction SilentlyContinue)) {
  New-Service -Name ENFORIXService -DisplayName 'ENFORIX Security Service' -BinaryPathName "`"$dst\enforix-service.exe`"" -StartupType Automatic -Description 'ENFORIX by AMETECS endpoint policy enforcement' | Out-Null
}
sc.exe failure ENFORIXService reset= 86400 actions= restart/5000/restart/30000/restart/60000 | Out-Null
sc.exe sdset ENFORIXService "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)" | Out-Null
if (-not [Diagnostics.EventLog]::SourceExists('ENFORIXService')) { New-EventLog -LogName Application -Source ENFORIXService }
if (-not (Get-LocalGroup -Name 'ENFORIX Auditors' -ErrorAction SilentlyContinue)) { New-LocalGroup -Name 'ENFORIX Auditors' -Description 'Read-only access to ENFORIX evidence' | Out-Null }
# Downloads from the customer portal include enforix-trial.json (that download's
# trial activation code). The service activates it on first start: 3-day trial by default.
$trial = Join-Path $src 'enforix-trial.json'
if (Test-Path $trial) {
  $data = Join-Path $env:ProgramData 'ENFORIX'
  New-Item -ItemType Directory $data -Force | Out-Null
  icacls $data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
  Copy-Item $trial (Join-Path $data 'provision.json') -Force  # ignored if this PC already has a licence
}
Start-Service ENFORIXService

$lnk = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\ENFORIX.lnk'
$s = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk)
$s.TargetPath = "$dst\enforix-desktop.exe"; $s.WorkingDirectory = $dst; $s.Description = 'ENFORIX'; $s.Save()

Write-Host "ENFORIX installed. Open 'ENFORIX' from the Start menu; right-click > Run as administrator for the setup wizard."

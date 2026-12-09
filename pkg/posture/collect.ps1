# ENFORIX read-only posture collection. Runs as LocalSystem from the
# ENFORIX service via -EncodedCommand (no script file on disk).
# It only reads; it never changes configuration.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$r = [ordered]@{ errors = @() }
function Try-Get([string]$name, [scriptblock]$sb) {
  try { & $sb } catch { $script:r.errors += "${name}: $($_.Exception.Message)"; $null }
}
$os = Try-Get 'os' { Get-CimInstance Win32_OperatingSystem }
$cv = Try-Get 'cv' { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' }
$cs = Try-Get 'cs' { Get-CimInstance Win32_ComputerSystem }
$r.computer_name = $env:COMPUTERNAME
if ($os) { $r.os_caption = $os.Caption; $r.os_build = [int]$os.BuildNumber }
if ($cv) { $r.os_ubr = [int]$cv.UBR; $r.display_version = [string]$cv.DisplayVersion }
if ($cs) { $r.domain_joined = [bool]$cs.PartOfDomain }

$hf = Try-Get 'hotfix' { Get-CimInstance Win32_QuickFixEngineering | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1 }
if ($hf) { $r.last_hotfix_date = ([datetime]$hf.InstalledOn).ToUniversalTime().ToString('o') }
$wu = Try-Get 'wu' { Get-Service wuauserv }
if ($wu) { $r.wu_service_start = [string]$wu.StartType }

$r.av_products = @(Try-Get 'av' { Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { [ordered]@{ name = $_.displayName; product_state = [int]$_.productState } } })
$mp = Try-Get 'defender' { Get-MpComputerStatus }
if ($mp) { $r.defender_realtime = [bool]$mp.RealTimeProtectionEnabled; $r.defender_sig_age_days = [int]$mp.AntivirusSignatureAge; $r.defender_service_on = [bool]$mp.AMServiceEnabled }

$fw = Try-Get 'firewall' { Get-NetFirewallProfile }
if ($fw) { $p = @{}; $fw | ForEach-Object { $p[$_.Name] = ($_.Enabled -eq $true -or "$($_.Enabled)" -eq 'True') }; $r.firewall_profiles = $p }

$bl = Try-Get 'bitlocker' { Get-CimInstance -Namespace root/cimv2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -Filter "DriveLetter='$($env:SystemDrive)'" }
if ($bl) {
  $r.bitlocker_os_protected = ($bl.ProtectionStatus -eq 1)
  $kp = Try-Get 'bitlocker-kp' { Invoke-CimMethod -InputObject $bl -MethodName GetKeyProtectors -Arguments @{ KeyProtectorType = [uint32]3 } }
  if ($kp) { $r.bitlocker_recovery_password = (@($kp.VolumeKeyProtectorID).Count -gt 0) }
}
try { $r.secure_boot = [bool](Confirm-SecureBootUEFI) } catch { $r.errors += "secureboot: $($_.Exception.Message)" }
$tpm = Try-Get 'tpm' { Get-CimInstance -Namespace root/cimv2/Security/MicrosoftTpm -ClassName Win32_Tpm }
if ($tpm) { $r.tpm_present = $true; $r.tpm_ready = [bool]($tpm.IsEnabled_InitialValue -and $tpm.IsActivated_InitialValue); $r.tpm_version = ([string]$tpm.SpecVersion).Split(',')[0].Trim() } else { $r.tpm_present = $false }

$tmp = Join-Path $env:TEMP ("enfx-" + [guid]::NewGuid() + ".inf")
Try-Get 'secedit' { secedit /export /cfg $tmp /areas SECURITYPOLICY /quiet | Out-Null } | Out-Null
if (Test-Path $tmp) {
  $ini = Get-Content $tmp
  foreach ($l in $ini) {
    if ($l -match '^MinimumPasswordLength\s*=\s*(\d+)') { $r.min_password_length = [int]$Matches[1] }
    if ($l -match '^PasswordComplexity\s*=\s*(\d+)') { $r.password_complexity = ($Matches[1] -eq '1') }
    if ($l -match '^LockoutBadCount\s*=\s*(\d+)') { $r.lockout_threshold = [int]$Matches[1] }
  }
  Remove-Item $tmp -Force
}
$sys = Try-Get 'inactivity' { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' }
if ($sys -and $null -ne $sys.InactivityTimeoutSecs) { $r.inactivity_timeout_sec = [int]$sys.InactivityTimeoutSecs }
$r.local_admins = @(Try-Get 'admins' { Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { [string]$_.Name } })
$g = Try-Get 'guest' { Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } }
if ($g) { $r.guest_enabled = [bool]$g.Enabled }
$ts = Try-Get 'rdp' { Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' }
if ($ts) { $r.rdp_enabled = ($ts.fDenyTSConnections -eq 0) }
$nla = Try-Get 'nla' { Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' }
if ($nla) { $r.rdp_nla = ($nla.UserAuthentication -eq 1) }
$w32 = Try-Get 'w32time' { Get-Service W32Time }
if ($w32) { $r.time_service_running = ($w32.Status -eq 'Running') }
$src = Try-Get 'timesource' { (& "$env:SystemRoot\System32\w32tm.exe" /query /source 2>$null | Out-String).Trim() }
if ($src) { $r.time_source = $src }
$tp = Try-Get 'timeparams' { Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters' }
if ($tp) { $r.time_sync_type = [string]$tp.Type; $r.ntp_server = [string]$tp.NtpServer }
$ev = Try-Get 'eventlog' { Get-Service EventLog }
if ($ev) { $r.eventlog_running = ($ev.Status -eq 'Running') }
$sl = Try-Get 'seclog' { Get-WinEvent -ListLog Security }
if ($sl) { $r.security_log_max_mb = [int]($sl.MaximumSizeInBytes / 1MB) }

$cpu = Try-Get 'cpu' { Get-CimInstance Win32_Processor | Select-Object -First 1 }
$bios = Try-Get 'bios' { Get-CimInstance Win32_BIOS }
$disk = Try-Get 'disk' { Get-CimInstance Win32_DiskDrive | Measure-Object -Property Size -Sum }
$r.hardware = [ordered]@{
  manufacturer = [string]$cs.Manufacturer; model = [string]$cs.Model; serial = [string]$bios.SerialNumber
  cpu = [string]$cpu.Name; ram_gb = [int]([math]::Round($cs.TotalPhysicalMemory / 1GB)); disk_gb = [int]([math]::Round($disk.Sum / 1GB))
}
$paths = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
$r.software = @(Try-Get 'software' { Get-ItemProperty $paths -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and -not $_.SystemComponent } |
  Sort-Object DisplayName -Unique | ForEach-Object { [ordered]@{ name = [string]$_.DisplayName; publisher = [string]$_.Publisher; version = [string]$_.DisplayVersion } } })
$r.devices = @(Try-Get 'devices' { Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -match '^(USB|USBSTOR|BTH|SWD\\PRINTENUM|SCSI|SD)' -or $_.Class -in @('Printer','Camera','Image','Bluetooth','WPD','DiskDrive','Net') } |
  ForEach-Object { [ordered]@{ name = [string]$_.FriendlyName; class = [string]$_.Class; instance_id = [string]$_.InstanceId; status = [string]$_.Status } } })
$r.collected_at = (Get-Date).ToUniversalTime().ToString('o')
$r | ConvertTo-Json -Depth 5 -Compress

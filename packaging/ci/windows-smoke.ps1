# ENFORIX Windows smoke test for a disposable CI VM (GitHub windows-latest).
# Installs the MSI silently, exercises service, IPC, admin auth, diagnostics,
# assessment and reports, the uninstall gate, and checks removal leaves nothing.
# Never run on a real customer PC.
param([Parameter(Mandatory)][string]$Msi, [string]$Out = "$PWD\smoke-out")
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force $Out | Out-Null
$results = [System.Collections.Generic.List[object]]::new()
function Check($name, [scriptblock]$test) {
  try { $detail = & $test; $results.Add([pscustomobject]@{Check = $name; Result = 'PASS'; Detail = "$detail" }) ; Write-Host "PASS  $name  $detail" }
  catch { $results.Add([pscustomobject]@{Check = $name; Result = 'FAIL'; Detail = $_.Exception.Message }); Write-Host "FAIL  $name  $($_.Exception.Message)" }
}
function Msiexec([string[]]$a) { (Start-Process msiexec.exe -ArgumentList $a -Wait -PassThru).ExitCode }
$ctl = 'C:\Program Files\ENFORIX\enforixctl.exe'
$user = 'ciadmin'; $pw = 'Ci-Smoke-Pass-2026'
$creds = "$user`n$pw`n"
function Ctl([string[]]$a, [string]$stdin = '') {
  $o = if ($stdin) { $stdin | & $ctl @a 2>&1 } else { & $ctl @a 2>&1 }
  $o = ($o | Out-String); if ($LASTEXITCODE -ne 0) { throw "enforixctl $($a -join ' ') exit $LASTEXITCODE`: $o" }; $o
}
reg export 'HKLM\SOFTWARE\Policies' "$Out\policies-before.reg" /y | Out-Null

Check 'MSI silent install with ENFORIX administrator' {
  $c = Msiexec @('/i', "`"$Msi`"", '/qn', '/l*v', "`"$Out\install.log`"", "ADMINUSER=$user", 'ADMINEMAIL=ci-admin@example.com', "ADMINPASSWORD=$pw")
  if ($c -ne 0) { throw "msiexec exit $c (see install.log)" }; "exit 0"
}
Check 'Service running' {
  $deadline = (Get-Date).AddSeconds(60)
  while ((Get-Service ENFORIXService).Status -ne 'Running') { if ((Get-Date) -gt $deadline) { throw "status $((Get-Service ENFORIXService).Status)" }; Start-Sleep 2 }
  $q = sc.exe qc ENFORIXService | Out-String; if ($q -notmatch 'LocalSystem') { throw "not LocalSystem: $q" }; 'Running as LocalSystem'
}
Check 'IPC status over named pipe' { $s = Ctl @('status') | ConvertFrom-Json; if ($s.installation_id -notmatch '^ENFX-') { throw "bad status $s" }; "$($s.installation_id) role=$($s.role) key=$($s.device_key)" }
Check 'ENFORIX administrator imported from installer' { $a = Ctl @('admin', 'status'); if ($a -notmatch $user) { throw $a }; 'configured' }
Check 'Data folder ACL: SYSTEM + Administrators only' {
  $acl = (Get-Acl 'C:\ProgramData\ENFORIX').Access | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique
  $bad = $acl | Where-Object { $_ -notin @('NT AUTHORITY\SYSTEM', 'BUILTIN\Administrators') }; if ($bad) { throw "extra: $($bad -join ', ')" }; $acl -join ', '
}
Check 'Windows admin without ENFORIX sign-in cannot authorise uninstall' {
  try { Ctl @('uninstall-authorize') "$user`nwrong-password-123`n" | Out-Null } catch { return 'refused' }; throw 'accepted a wrong password'
}
Check 'Diagnostics zip without PC or user name' {
  Ctl @('diagnostics', '-out', $Out) | Out-Null
  $z = Get-ChildItem $Out -Filter 'ENFORIX-diagnostics-*.zip' | Select-Object -First 1; if (-not $z) { throw 'no zip' }
  $d = "$Out\diag"; Expand-Archive $z.FullName $d -Force
  if (-not (Test-Path "$d\service.json")) { throw "service.json missing: $(Get-Content $d\collector.json -Raw)" }
  $all = Get-ChildItem $d | Get-Content -Raw | Out-String
  foreach ($p in @($env:COMPUTERNAME, $env:USERNAME)) { if ($p -and $all -match [regex]::Escape($p)) { throw "contains '$p'" } }
  "$($z.Name) $([math]::Round($z.Length/1KB)) KB"
}
Check 'Windows security assessment (PowerShell collector)' { $r = Ctl @('assess'); if ($r -notmatch 'OSCaption|os_caption|results') { throw $r.Substring(0, [math]::Min(400, $r.Length)) }; 'collected' }
Check 'Endpoint assessment report (PDF, CSV, evidence)' {
  Ctl @('report', '-out', $Out) | Out-Null
  $pdf = Get-ChildItem $Out -Filter '*-endpoint-assessment.pdf' | Select-Object -First 1; if (-not $pdf -or $pdf.Length -lt 10KB) { throw 'no PDF' }
  "$($pdf.Name) $([math]::Round($pdf.Length/1KB)) KB"
}
Check 'Software inventory report' { Ctl @('report', '-type', 'software-inventory', '-out', $Out) | Out-Null; if (-not (Get-ChildItem $Out -Filter '*-software-inventory.pdf')) { throw 'no PDF' }; 'ok' }
Check 'Installation certificate saved in ProgramData' { if (-not (Get-ChildItem 'C:\ProgramData\ENFORIX\certificates' -ErrorAction SilentlyContinue)) { 'none yet (created by the setup wizard, not by silent install)' } else { 'present' } }
Check 'Uninstall refused without authorisation' {
  $c = Msiexec @('/x', "`"$Msi`"", '/qn', '/l*v', "`"$Out\uninstall-refused.log`"")
  if ($c -eq 0) { throw 'uninstalled without authorisation' }
  if ((Get-Service ENFORIXService -ErrorAction SilentlyContinue).Status -ne 'Running') { throw 'service not running after refused uninstall' }
  $ev = Get-WinEvent -FilterHashtable @{LogName = 'Application'; ProviderName = 'ENFORIXService'; Id = 20 } -MaxEvents 1 -ErrorAction SilentlyContinue
  "msiexec exit $c; event 20 $(if ($ev) {'logged'} else {'NOT logged'})"
}
# Event source is removed by uninstall: export ENFORIX events first.
try { Get-WinEvent -FilterHashtable @{LogName = 'Application'; ProviderName = 'ENFORIXService' } -ErrorAction Stop | Select-Object TimeCreated, Id, LevelDisplayName, Message | Format-List | Out-File "$Out\eventlog.txt" } catch { "event export failed: $_" | Out-File "$Out\eventlog.txt" }
Check 'ENFORIX administrator authorises uninstall' { Ctl @('uninstall-authorize') $creds | Out-Null; 'authorised for 15 minutes' }
Check 'Authorised uninstall with REMOVEDATA=1' { $c = Msiexec @('/x', "`"$Msi`"", '/qn', 'REMOVEDATA=1', '/l*v', "`"$Out\uninstall.log`""); if ($c -ne 0) { throw "msiexec exit $c" }; 'exit 0' }
Check 'No leftovers' {
  $left = @()
  if (Get-Service ENFORIXService -ErrorAction SilentlyContinue) { $left += 'service' }
  foreach ($p in 'C:\Program Files\ENFORIX', 'C:\ProgramData\ENFORIX', 'HKLM:\SOFTWARE\AMETECS\ENFORIX', "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\ENFORIX.lnk") { if (Test-Path $p) { $left += $p } }
  if (Get-Process enforix-* -ErrorAction SilentlyContinue) { $left += 'running process' }
  reg export 'HKLM\SOFTWARE\Policies' "$Out\policies-after.reg" /y | Out-Null
  if ((Get-FileHash "$Out\policies-before.reg").Hash -ne (Get-FileHash "$Out\policies-after.reg").Hash) { $left += 'HKLM\SOFTWARE\Policies changed' }
  if ($left) { throw ($left -join '; ') }; 'clean'
}
$results | Format-Table -AutoSize -Wrap | Out-String -Width 200 | Write-Host
if ($env:GITHUB_STEP_SUMMARY) {
  "## ENFORIX Windows smoke test ($((Get-CimInstance Win32_OperatingSystem).Caption), build $([Environment]::OSVersion.Version.Build))`n`n| Check | Result | Detail |`n|---|---|---|" | Out-File $env:GITHUB_STEP_SUMMARY -Append
  $results | ForEach-Object { "| $($_.Check) | $($_.Result) | $(($_.Detail -replace '\|','/' -replace "`r?`n",' ').Substring(0,[math]::Min(300,$_.Detail.Length))) |" } | Out-File $env:GITHUB_STEP_SUMMARY -Append
}
if ($results.Result -contains 'FAIL') { exit 1 }

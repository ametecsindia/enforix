# ENFORIX Windows smoke test for a disposable CI VM (GitHub windows-latest).
# Installs the MSI silently, exercises service, IPC, admin auth, diagnostics,
# assessment and reports, the uninstall gate, and checks removal leaves nothing.
# Never run on a real customer PC.
param([Parameter(Mandatory)][string]$Msi, [string]$Out = "$PWD\smoke-out",
  [string]$LicenceFile = '',   # CI-only evaluation licence signed by a throwaway CI key
  [string]$IssuerKeys = '',    # matching public key, for the Audit Consolidator
  [string]$Consolidator = '',
  [string]$UpgradeMsi = '',
  [string]$OldDesktop = '')   # 0.1.0 desktop exe, to reproduce the blank-window report   # newer package: tested as an in-place upgrade before uninstall
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force $Out | Out-Null
$results = [System.Collections.Generic.List[object]]::new()
$soft = @{}   # checks that record what the runner allows but do not fail the job
function Check($name, [scriptblock]$test) {
  try { $detail = & $test; $results.Add([pscustomobject]@{Check = $name; Result = 'PASS'; Detail = "$detail" }) ; Write-Host "PASS  $name  $detail" }
  catch { $r = if ($soft[$name]) { 'SKIP' } else { 'FAIL' }; $results.Add([pscustomobject]@{Check = $name; Result = $r; Detail = $_.Exception.Message }); Write-Host "$r  $name  $($_.Exception.Message)" }
}
function Msiexec([string[]]$a) { (Start-Process msiexec.exe -ArgumentList $a -Wait -PassThru).ExitCode }
$ctl = 'C:\Program Files\ENFORIX\enforixctl.exe'
$user = 'ciadmin'; $pw = 'Ci-Smoke-Pass-2026'
$creds = "$user`n$pw`n"
function Ctl([string[]]$a, [string]$stdin = '') {
  $err = "$Out\ctl-stderr.txt"
  $o = if ($stdin) { $stdin | & $ctl @a 2>$err } else { & $ctl @a 2>$err }
  $o = ($o | Out-String); if ($LASTEXITCODE -ne 0) { throw "enforixctl $($a -join ' ') exit $LASTEXITCODE`: $((Get-Content $err -Raw) -replace '.*Password: ','')" }; $o
}
reg export 'HKLM\SOFTWARE\Policies' "$Out\policies-before.reg" /y | Out-Null
$camBefore = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam' -ErrorAction SilentlyContinue).Value
# Same mechanism as the client handover pack: a signed licence file next to the MSI is used at first start.
if ($LicenceFile) { Copy-Item $LicenceFile (Join-Path (Split-Path $Msi) 'enforix-licence.json') -Force }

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
Check 'Application log (Help & Support) shows the service messages' {
  $r = Ctl @('logs', '-lines', '100'); if ($r -notmatch 'ENFORIX service \S+ starting') { throw "no start-up line: $r" }
  if (-not (Test-Path 'C:\ProgramData\ENFORIX\logs\enforix.log')) { throw 'log file missing' }; ($r -split "`n" | Select-Object -Last 1)
}
Check 'Windows security assessment (PowerShell collector)' { $r = Ctl @('assess'); if ($r -notmatch 'OSCaption|os_caption|results') { throw $r.Substring(0, [math]::Min(400, $r.Length)) }; 'collected' }
Check 'Endpoint assessment report (PDF, CSV, evidence)' {
  Ctl @('report', '-out', $Out) | Out-Null
  $pdf = Get-ChildItem $Out -Filter '*-endpoint-assessment.pdf' | Select-Object -First 1; if (-not $pdf -or $pdf.Length -lt 10KB) { throw 'no PDF' }
  "$($pdf.Name) $([math]::Round($pdf.Length/1KB)) KB"
}
Check 'All reports: every report type from one assessment' {
  $d = "$Out\all-reports"; New-Item -ItemType Directory $d -Force | Out-Null
  Ctl @('report', '-type', 'all', '-out', $d) | Out-Null
  $n = (Get-ChildItem $d -Filter *.pdf).Count; if ($n -ne 14) { throw "$n PDFs" }; "$n PDFs"
}
Check 'Software inventory report' { Ctl @('report', '-type', 'software-inventory', '-out', $Out) | Out-Null; if (-not (Get-ChildItem $Out -Filter '*-software-inventory.pdf')) { throw 'no PDF' }; 'ok' }
# ---------------------------------------------------------------- enforcement
$rsa = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}'
$roots = @('HKLM:\SOFTWARE\Policies\Google\Chrome', 'HKLM:\SOFTWARE\Policies\Microsoft\Edge')
function RegVal($k, $n) { (Get-ItemProperty -Path $k -Name $n -ErrorAction SilentlyContinue).$n }
function Fails($controls) { @($controls | Where-Object { $_.status -eq 'FAIL' }) }
Check 'Licence active from enforix-licence.json next to the MSI' {
  $deadline = (Get-Date).AddSeconds(60)
  do { $l = Ctl @('licence', 'status') | ConvertFrom-Json; if ($l.state -in 'active', 'expiring_soon') { break }; Start-Sleep 3 } while ((Get-Date) -lt $deadline)
  if ($l.state -notin 'active', 'expiring_soon') {
    $files = (Get-ChildItem 'C:\ProgramData\ENFORIX' -Name) -join ', '
    $ev = (Ctl @('events', '-kind', 'admin', '-days', '1') | ConvertFrom-Json | Select-Object -First 8 | ForEach-Object { "$($_.type)/$($_.outcome) $($_.detail | ConvertTo-Json -Compress)" }) -join ' | '
    throw "state $($l.state) $($l.reason); data files: $files; admin events: $ev"
  }
  "$($l.state), $($l.days_remaining) days, trial=$($l.licence.trial)"
}
# Live production servers (read-only calls; recorded, a server outage does not fail the build).
$soft['Live licence server answers the installed service (invalid code refused)'] = $true
Check 'Live licence server answers the installed service (invalid code refused)' {
  try { Ctl @('licence', 'activate', 'ENFX-CICI-TEST-NOTA-REAL-CODE') $creds | Out-Null } catch { $m = "$_"; if ($m -match 'not recognised|invalid_code|\(404\)') { return "refused as expected: $(($m -split 'licence server: ')[-1].Trim())" }; throw $m }
  throw 'a made-up activation code was accepted'
}
$soft['Live update server: update check'] = $true
Check 'Live update server: update check' { $u = Ctl @('update', 'check') | ConvertFrom-Json; if ($u.available) { "update offered: $($u.available.version) (signature verified)" } else { "no newer version (latest $($u.latest))" } }
Check 'Apply Audit Only template (baseline, writes nothing)' {
  $r = Ctl @('apply', 'audit-only') $creds | ConvertFrom-Json; if ($r.status -notin 'applied', 'verified') { throw "status $($r.status) $($r.error)" }
  if (Test-Path $rsa) { throw 'audit mode wrote removable-storage values' }; $r.status
}
Check 'Apply Banking Recovery Agency template (enforce)' {
  $r = Ctl @('apply', 'banking-recovery-agency') $creds | ConvertFrom-Json
  if ($r.status -notin 'applied', 'verified') { throw "status $($r.status) $($r.error)" }
  $f = Fails $r.controls; $by = $r.controls | Group-Object status | ForEach-Object { "$($_.Name)=$($_.Count)" }
  if ($f) { throw "FAIL controls: $(($f | ForEach-Object { $_.id + ' ' + $_.detail }) -join '; ')" }; "$($r.status); $($by -join ' ')"
}
Check 'Removable storage policy values written' {
  $w, $rd = (RegVal $rsa 'Deny_Write'), (RegVal $rsa 'Deny_Read'); if ($w -ne 1 -and $rd -ne 1) { throw "Deny_Write=$w Deny_Read=$rd" }; "Deny_Read=$rd Deny_Write=$w"
}
Check 'Chrome and Edge URLBlocklist + DNS-over-HTTPS off written' {
  $o = foreach ($r in $roots) { $n = @((Get-Item "$r\URLBlocklist" -ErrorAction Stop).Property).Count; $doh = RegVal $r 'DnsOverHttpsMode'; if ($n -lt 1 -or $doh -ne 'off') { throw "$r blocklist=$n doh=$doh" }; "$(Split-Path $r -Leaf): $n entries, DoH $doh" }; $o -join '; '
}
# Real browsers under the policy: a blocked category site must show the administrator block page,
# a site outside every category must open. Headless, fresh profile, no sign-in.
function BrowserDom($exe, $url) {
  $prof = Join-Path $env:TEMP ("bp" + (Get-Random)); $o = "$prof.html"
  $p = Start-Process $exe -ArgumentList '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', "--user-data-dir=$prof", '--virtual-time-budget=8000', '--dump-dom', $url -RedirectStandardOutput $o -PassThru -WindowStyle Hidden
  if (-not $p.WaitForExit(45000)) { Stop-Process $p -Force -ErrorAction SilentlyContinue; return 'TIMEOUT' }
  Get-Content $o -Raw -ErrorAction SilentlyContinue
}
$browsers = @(@('Edge', "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"), @('Chrome', "$env:ProgramFiles\Google\Chrome\Application\chrome.exe")) | Where-Object { Test-Path $_[1] }
foreach ($b in $browsers) {
  $soft["$($b[0]): website outside the template (example.com) still opens"] = $true
  Check "$($b[0]): blocked website (streaming: netflix.com) shows the administrator block page" {
    $d = BrowserDom $b[1] 'https://www.netflix.com/'
    if ($d -notmatch 'BLOCKED_BY_ADMINISTRATOR|blocked by your organi[sz]ation|administrator has blocked') { throw "page was not blocked: $(($d -replace '\s+',' ').Substring(0, [math]::Min(200, "$d".Length)))" }
    'ERR_BLOCKED_BY_ADMINISTRATOR'
  }
  Check "$($b[0]): website outside the template (example.com) still opens" {
    $d = BrowserDom $b[1] 'https://example.com/'; if ($d -notmatch 'Example Domain') { throw "did not open: $(($d -replace '\s+',' ').Substring(0, [math]::Min(200, "$d".Length)))" }; 'opened'
  }
}
Check 'Verification reads values back (no FAIL)' {
  $v = Ctl @('verify') | ConvertFrom-Json; $f = Fails $v.controls; $by = $v.controls | Group-Object status | ForEach-Object { "$($_.Name)=$($_.Count)" }
  if ($f) { throw "FAIL: $(($f | ForEach-Object { $_.id }) -join ', ')" }; $by -join ' '
}
Check 'Value changed by someone else is reported (REVIEW conflict, not overwritten)' {
  Set-ItemProperty -Path $rsa -Name 'Deny_Write' -Value 0
  $v = Ctl @('verify') | ConvertFrom-Json; $rv = @($v.controls | Where-Object { $_.status -in 'REVIEW', 'FAIL' -and $_.detail -match 'Deny_Write|conflict|mismatch' })
  Set-ItemProperty -Path $rsa -Name 'Deny_Write' -Value 1
  if (-not $rv) { throw "not reported: $(($v.controls | Group-Object status | ForEach-Object { $_.Name + '=' + $_.Count }) -join ' ')" }
  "$($rv[0].status): $($rv[0].detail)"
}
Check 'Deleted value is put back within seconds and recorded in Security Events' {
  $sw = [Diagnostics.Stopwatch]::StartNew(); Remove-ItemProperty -Path $rsa -Name 'Deny_Write'
  while ((RegVal $rsa 'Deny_Write') -ne 1 -and $sw.Elapsed.TotalSeconds -lt 60) { Start-Sleep -Milliseconds 500 }
  if ((RegVal $rsa 'Deny_Write') -ne 1) { throw 'not put back within 60 s' }
  $t = $sw.Elapsed.TotalSeconds
  $ev = (Ctl @('events', '-kind', 'security', '-days', '1') | ConvertFrom-Json) | Where-Object { $_.type -eq 'policy.reconciled' } | Select-Object -First 1
  if (-not $ev) { throw "put back after $([int]$t) s but no Security Events entry" }
  "put back after $([math]::Round($t,1)) s; Security Events: $($ev.title): $($ev.summary)"
}
$soft['App Control (WDAC) audit policy deployed'] = $true
Check 'App Control (WDAC) audit policy deployed' {
  $cip = Get-ChildItem "$env:SystemRoot\System32\CodeIntegrity\CiPolicies\Active" -Filter '*.cip' -ErrorAction SilentlyContinue
  $lp = if (Test-Path "$env:SystemRoot\System32\CiTool.exe") { & "$env:SystemRoot\System32\CiTool.exe" -lp 2>&1 | Out-String } else { '' }
  $m = ($lp -split "`n" | Select-String 'ENFORIX' | ForEach-Object { $_.Line.Trim() }) -join ' / '
  if (-not $m) { throw "no ENFORIX policy in CiTool -lp ($(@($cip).Count) active .cip files)" }; "CiTool: $m"
}
Check 'Rollback to previous policy removes the values' {
  $r = Ctl @('rollback') $creds | ConvertFrom-Json; if ($r.status -notin 'applied', 'verified') { throw "status $($r.status) $($r.error)" }
  $left = @(); if ((RegVal $rsa 'Deny_Write') -or (RegVal $rsa 'Deny_Read')) { $left += 'removable storage' }
  foreach ($r2 in $roots) { if (Test-Path "$r2\URLBlocklist") { $left += "$r2\URLBlocklist" }; if (RegVal $r2 'DnsOverHttpsMode') { $left += "$r2 DoH" } }
  if ($left) { throw "still set: $($left -join ', ')" }; 'all ENFORIX values removed'
}
# 0.1.7 "Only allowed websites": URLBlocklist "*" + URLAllowlist; PC-wide upload block (AllowFileSelectionDialogs=0).
Check 'Only allowed websites mode + browser upload block written' {
  $rule = { param($id, $cat, $t, $a) @{ id = $id; category = $cat; target = $t; action = $a; priority = 100; audit = $true } }
  $p = @{ schema = 1; id = 'CI-WEB-ONLY'; name = 'CI only allowed websites'; version = '1.0.0'; mode = 'enforce'; created_at = (Get-Date).ToUniversalTime().ToString('o')
    rules = @((& $rule 'CI-WEB-ALL' 'web_domain' @{ any = $true } 'block'), (& $rule 'CI-WEB-OK' 'web_domain' @{ domain = 'example.com' } 'allow'), (& $rule 'CI-UPLOAD' 'browser_upload' @{ any = $true } 'block')) }
  $p | ConvertTo-Json -Depth 10 | Set-Content "$Out\ci-web-only.json" -Encoding utf8
  $r = Ctl @('apply', '-file', "$Out\ci-web-only.json") $creds | ConvertFrom-Json; if ($r.status -notin 'applied', 'verified') { throw "apply: $($r.status) $($r.error)" }
  $o = foreach ($k in $roots) {
    $bl = Get-ItemProperty "$k\URLBlocklist" -ErrorAction Stop; $al = Get-ItemProperty "$k\URLAllowlist" -ErrorAction Stop
    if ($bl.'1' -ne '*' -or $al.'1' -ne 'example.com' -or (RegVal $k 'AllowFileSelectionDialogs') -ne 0) { throw "$k block=$($bl.'1') allow=$($al.'1') upload=$(RegVal $k 'AllowFileSelectionDialogs')" }
    "$(Split-Path $k -Leaf): block *, allow example.com, file chooser off" }
  $o -join '; '
}
foreach ($b in $browsers) {
  Check "$($b[0]): Only allowed websites - allowed site (example.com) opens" {
    $d = BrowserDom $b[1] 'https://example.com/'; if ($d -notmatch 'Example Domain') { throw "did not open: $(($d -replace '\s+',' ').Substring(0, [math]::Min(200, "$d".Length)))" }; 'opened'
  }
  Check "$($b[0]): Only allowed websites - any other site (wikipedia.org) is blocked" {
    $d = BrowserDom $b[1] 'https://www.wikipedia.org/'
    if ($d -notmatch 'BLOCKED_BY_ADMINISTRATOR|blocked by your organi[sz]ation|administrator has blocked') { throw "page was not blocked: $(($d -replace '\s+',' ').Substring(0, [math]::Min(200, "$d".Length)))" }
    'ERR_BLOCKED_BY_ADMINISTRATOR'
  }
}
Check 'Speed: status, templates and verification answer quickly (what every app page loads)' {
  Ctl @('verify') | Out-Null   # first run fills the App Control status cache
  $t = foreach ($c in @(@('status'), @('templates'), @('verify'), @('verify'))) { $sw = [Diagnostics.Stopwatch]::StartNew(); Ctl $c | Out-Null; "$($c -join ' ')=$([int]$sw.Elapsed.TotalMilliseconds)ms" }
  $slow = $t | Where-Object { [int](($_ -split '=')[1] -replace 'ms') -gt 3000 }; if ($slow) { throw "slow: $($t -join ', ')" }; $t -join ', '
}
Check 'Re-apply Banking template for the next checks' { $r = Ctl @('apply', 'banking-recovery-agency') $creds | ConvertFrom-Json; $r.status }
Check 'Approved read-only pen drive stays readable (USB storage blocked)' {
  $r = Ctl @('exception', 'add', '-category', 'usb_storage', '-vid', '0781', '-pid', '5581', '-readonly', '-reason', 'CI read-only pen drive', '-minutes', '15') $creds | ConvertFrom-Json
  if ($r.status -notin 'applied', 'verified') { throw "add: $($r.status) $($r.error)" }
  $di = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions'
  $allow = (Get-ItemProperty "$di\AllowDeviceIDs" -ErrorAction SilentlyContinue).PSObject.Properties.Value
  $deny = (Get-ItemProperty "$di\DenyDeviceIDs" -ErrorAction SilentlyContinue).PSObject.Properties.Value
  if ($allow -notcontains 'USB\VID_0781&PID_5581') { throw "approved drive not in AllowDeviceIDs: $allow" }
  if ($deny -notcontains 'USBSTOR\Disk') { throw "other USB disks not denied: $deny" }
  $w, $rd = (RegVal $rsa 'Deny_Write'), (RegVal $rsa 'Deny_Read'); if ($rd -eq 1 -or $w -ne 1) { throw "Deny_Read=$rd Deny_Write=$w (approved drive must be readable, not writable)" }
  'approved by ID, other USB disks denied, read allowed, write denied'
}
Check 'Saving a policy refreshes Windows Group Policy at once (Chrome/Edge re-read URL lists)' {
  $t0 = Get-Date; Start-Sleep 1
  $r = Ctl @('exception', 'add', '-category', 'web_category', '-domain', 'example.org', '-reason', 'CI refresh test', '-minutes', '15') $creds | ConvertFrom-Json
  if ($r.status -notin 'applied', 'verified') { throw "add: $($r.status) $($r.error)" }
  $deadline = (Get-Date).AddSeconds(60)
  do { Start-Sleep 2; $ev = Get-WinEvent -FilterHashtable @{LogName = 'Microsoft-Windows-GroupPolicy/Operational'; Id = 4004, 4006, 8004, 8006; StartTime = $t0 } -ErrorAction SilentlyContinue | Select-Object -First 1 } while (-not $ev -and (Get-Date) -lt $deadline)
  if (-not $ev) { throw 'no Group Policy refresh within 60 s of saving' }
  "Group Policy refresh event $($ev.Id) $([int]($ev.TimeCreated - $t0).TotalSeconds) s after saving"
}
Check 'Blocked program: running copy is stopped within seconds and cannot start again' {
  $d = 'C:\enfxci'; New-Item -ItemType Directory $d -Force | Out-Null; Copy-Item "$env:SystemRoot\System32\waitfor.exe" "$d\waitfor.exe" -Force
  $p = Start-Process "$d\waitfor.exe" -ArgumentList '/t', '300', 'enfxcisignal' -PassThru -WindowStyle Hidden
  Start-Sleep 1; if ($p.HasExited) { throw 'test program did not start' }
  $cur = (Ctl @('current') | ConvertFrom-Json).policy; $orig = "$Out\ci-before-app.json"; $cur | ConvertTo-Json -Depth 30 | Set-Content $orig -Encoding UTF8
  $cur.rules += [pscustomobject]@{ id = 'CI-APP-001'; category = 'app_execution'; title = 'CI block'; target = @{ path = 'waitfor.exe' }; action = 'block'; priority = 100; audit = $false }
  $f = "$Out\ci-app.json"; $cur | ConvertTo-Json -Depth 30 | Set-Content $f -Encoding UTF8
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $r = Ctl @('apply', '-file', $f) $creds | ConvertFrom-Json; if ($r.status -notin 'applied', 'verified') { throw "apply: $($r.status) $($r.error)" }
  $saved = $sw.Elapsed.TotalSeconds
  while (-not $p.HasExited -and $sw.Elapsed.TotalSeconds -lt 20) { Start-Sleep -Milliseconds 250 }
  if (-not $p.HasExited) { throw "running program still open $([int]$sw.Elapsed.TotalSeconds) s after saving" }
  $stopped = $sw.Elapsed.TotalSeconds
  $again = $null; try { $again = Start-Process "$d\waitfor.exe" -ArgumentList '/t', '30', 'enfxcisignal2' -PassThru -WindowStyle Hidden -ErrorAction Stop; Start-Sleep 4 } catch { $blockedMsg = $_.Exception.Message }
  if ($again -and -not $again.HasExited) { Stop-Process $again -Force; throw 'program started again after being blocked' }
  $ev = (Ctl @('events', '-kind', 'security', '-days', '1') | ConvertFrom-Json) | Where-Object { $_.type -eq 'app.blocked' } | Select-Object -First 1
  if (-not $ev) { throw 'no "Blocked program stopped" event' }
  if ($blockedMsg) {
    $lb = $null; $w = [Diagnostics.Stopwatch]::StartNew()
    while (-not $lb -and $w.Elapsed.TotalSeconds -lt 15) { Start-Sleep 1; $lb = (Ctl @('events', '-kind', 'security', '-days', '1') | ConvertFrom-Json) | Where-Object { $_.type -eq 'app.launch_blocked' -and $_.summary -match 'waitfor' } | Select-Object -First 1 }
    if (-not $lb) { throw 'App Control stopped the program but Security Events has no "Program blocked from starting" entry' }
    $launchEv = "; Security Events: $($lb.title) ($([math]::Round($w.Elapsed.TotalSeconds,1)) s)"
  }
  $r = Ctl @('apply', '-file', $orig) $creds | ConvertFrom-Json; if ($r.status -notin 'applied', 'verified') { throw "restore: $($r.status) $($r.error)" }
  Start-Sleep 3; $ok = Start-Process "$d\waitfor.exe" -ArgumentList '/t', '30', 'enfxcisignal3' -PassThru -WindowStyle Hidden; Start-Sleep 3
  if ($ok.HasExited) { throw 'program still blocked after the rule was removed' }; Stop-Process $ok -Force
  "saved in $([math]::Round($saved,1)) s; running copy stopped $([math]::Round($stopped,1)) s after saving; new start refused ($(if ($blockedMsg) { 'App Control' } else { 'stopped at once' }))$launchEv; runs again after the rule is removed"
}

Check 'Windows without the ConfigCI module: program blocking still applies (no roll back), running copy stopped' {
  # Tester 2026-12-11: Windows 11 PC without ConfigCI rolled the whole policy back. Hide the module like that PC.
  $m = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules\ConfigCI"; $h = "$m.enfxci-hidden"
  if (-not (Test-Path $m)) { throw "ConfigCI not on this runner: $m" }
  takeown /f $m /r /d y | Out-Null; icacls $m /grant '*S-1-5-32-544:(OI)(CI)F' /t /q | Out-Null; Rename-Item $m $h
  try {
    if (powershell -NoProfile -Command 'if (Get-Module -ListAvailable ConfigCI) { 1 }') { throw 'ConfigCI still found' }
    $p = Start-Process "C:\enfxci\waitfor.exe" -ArgumentList '/t', '300', 'enfxcisig4' -PassThru -WindowStyle Hidden; Start-Sleep 1
    $cur = (Ctl @('current') | ConvertFrom-Json).policy; $orig = "$Out\ci-before-noci.json"; $cur | ConvertTo-Json -Depth 30 | Set-Content $orig -Encoding UTF8
    $cur.rules += [pscustomobject]@{ id = 'CI-APP-002'; category = 'app_execution'; title = 'CI block'; target = @{ path = 'waitfor.exe' }; action = 'block'; priority = 100; audit = $false }
    $f = "$Out\ci-noci.json"; $cur | ConvertTo-Json -Depth 30 | Set-Content $f -Encoding UTF8
    $r = Ctl @('apply', '-file', $f) $creds | ConvertFrom-Json; if ($r.status -notin 'applied', 'verified') { throw "apply: $($r.status) $($r.error)" }
    $sw = [Diagnostics.Stopwatch]::StartNew(); while (-not $p.HasExited -and $sw.Elapsed.TotalSeconds -lt 20) { Start-Sleep -Milliseconds 250 }
    if (-not $p.HasExited) { Stop-Process $p -Force; throw 'running program still open' }
    $again = Start-Process "C:\enfxci\waitfor.exe" -ArgumentList '/t', '30', 'enfxcisig5' -PassThru -WindowStyle Hidden; Start-Sleep 4
    if (-not $again.HasExited) { Stop-Process $again -Force; throw 'program started again' }
    $v = Ctl @('verify') | ConvertFrom-Json; $c = @($v.controls | Where-Object { $_.detail -match 'service stops blocked programs' })
    if (-not $c) { throw "verification does not say the service blocks programs: $(($v.controls | ForEach-Object { "$($_.status) $($_.detail)" }) -join ' | ')" }
    if (@(Fails $v.controls).Count) { throw "FAIL after apply: $((Fails $v.controls | ForEach-Object { $_.detail }) -join ' | ')" }
    $line = "$($c[0].status): $($c[0].detail)"
    $r = Ctl @('apply', '-file', $orig) $creds | ConvertFrom-Json; if ($r.status -notin 'applied', 'verified') { throw "restore: $($r.status) $($r.error)" }
    "applied ($($r.status)); running copy stopped; new start stopped; verification: $($line.Trim())"
  } finally { Rename-Item $h $m }
}

# ------------------------------------------------- office network reports (0.1.8)
$lanRule = 'ENFORIX office network reports'
$otherPC = 'ENFX-CI00-0000-0000-0001'   # a collecting PC that is not this one
function LanListening { [bool](Get-NetTCPConnection -LocalPort 47820 -State Listen -ErrorAction SilentlyContinue) }
Check 'Office network sharing off by default: no port, no firewall rule' {
  if (LanListening) { throw 'port 47820 open' }; if (Get-NetFirewallRule -DisplayName $lanRule -ErrorAction SilentlyContinue) { throw 'firewall rule exists' }; 'closed'
}
Check 'Sharing on: port 47820 open, firewall rule for the service on Domain/Private only' {
  Ctl @('lan', 'share', $otherPC) $creds | Out-Null
  $deadline = (Get-Date).AddSeconds(20); while (-not (LanListening)) { if ((Get-Date) -gt $deadline) { throw "not listening: $(Ctl @('lan','status'))" }; Start-Sleep 1 }
  $r = Get-NetFirewallRule -DisplayName $lanRule -ErrorAction Stop
  $prof = [string]$r.Profile; if ($prof -match 'Public' -or $prof -match 'Any') { throw "profile $prof" }
  $app = ($r | Get-NetFirewallApplicationFilter).Program; if ($app -notmatch 'enforix-service.exe') { throw "program $app" }
  $port = ($r | Get-NetFirewallPortFilter).LocalPort; if ($port -ne '47820') { throw "port $port" }
  "rule: $prof, $app, TCP $port"
}
Check 'Collect over TLS: combined report built, PC that shares with another collector refuses' {
  $o = Ctl @('lan', 'collect', '-out', $Out, '127.0.0.1') $creds
  if ($o -notmatch 'shares its reports only with ' + [regex]::Escape($otherPC)) { throw "unexpected: $o" }
  $pdf = Get-ChildItem $Out -Filter 'ENFORIX-office-report-*.pdf' | Select-Object -First 1; if (-not $pdf -or $pdf.Length -lt 2000) { throw 'no combined PDF' }
  "$($pdf.Name) $([math]::Round($pdf.Length/1KB)) KB; this PC included, 127.0.0.1 refused (wrong collector)"
}
Check 'Sharing off: port closed and firewall rule removed' {
  Ctl @('lan', 'stop') $creds | Out-Null
  $deadline = (Get-Date).AddSeconds(20); while (LanListening) { if ((Get-Date) -gt $deadline) { throw 'still listening' }; Start-Sleep 1 }
  if (Get-NetFirewallRule -DisplayName $lanRule -ErrorAction SilentlyContinue) { throw 'rule still there' }; 'closed'
}
Check 'Sharing left on for the uninstall check' { Ctl @('lan', 'share', $otherPC) $creds | Out-Null; Start-Sleep 3; if (-not (Get-NetFirewallRule -DisplayName $lanRule -ErrorAction SilentlyContinue)) { throw 'no rule' }; 'on' }

# ------------------------------------------------- temporary exception + restart
Check 'Temporary exception expires across a service restart' {
  $r = Ctl @('exception', 'add', '-category', 'web_category', '-domain', 'facebook.com', '-reason', 'CI expiry test', '-minutes', '1') $creds | ConvertFrom-Json
  if ($r.status -notin 'applied', 'verified') { throw "add: $($r.status) $($r.error)" }
  $allowed = foreach ($r2 in $roots) { (Get-ItemProperty "$r2\URLAllowlist" -ErrorAction SilentlyContinue).PSObject.Properties.Value -contains 'facebook.com' }
  if ($allowed -contains $false) { throw 'exception not written to URLAllowlist' }
  # 0.1.15: administrators may not stop the service; ending the process makes Windows restart it.
  taskkill.exe /F /IM enforix-service.exe | Out-Null
  $deadline = (Get-Date).AddSeconds(60); do { Start-Sleep 2 } while ((Get-Service ENFORIXService).Status -ne 'Running' -and (Get-Date) -lt $deadline)
  $deadline = (Get-Date).AddSeconds(180)
  do { Start-Sleep 5; $still = foreach ($r2 in $roots) { (Get-ItemProperty "$r2\URLAllowlist" -ErrorAction SilentlyContinue).PSObject.Properties.Value -contains 'facebook.com' } } while (($still -contains $true) -and (Get-Date) -lt $deadline)
  if ($still -contains $true) { throw 'exception still in URLAllowlist 3 minutes after expiry' }
  $bl = @((Get-Item "$($roots[0])\URLBlocklist").Property).Count; if ($bl -lt 1) { throw 'blocklist lost after expiry' }
  'written, service restarted, removed after expiry; blocklist intact'
}

# ------------------------------------------------------- tamper hardening (0.1.15)
Check 'Windows administrator cannot stop, disable or delete ENFORIX' {
  $o = (sc.exe stop ENFORIXService | Out-String); if ($o -notmatch '\b5\b|denied') { throw "stop not refused: $o" }
  $o = (sc.exe config ENFORIXService start= disabled | Out-String); if ($o -notmatch '\b5\b|denied') { throw "disable not refused: $o" }
  $o = (sc.exe delete ENFORIXService | Out-String); if ($o -notmatch '\b5\b|denied') { throw "delete not refused: $o" }
  if ((Get-Service ENFORIXService).Status -ne 'Running') { throw 'service not running' }
  'stop, disable and delete refused (access denied); still running'
}
Check 'Ended ENFORIX process restarts and is recorded' {
  taskkill.exe /F /IM enforix-service.exe | Out-Null
  $deadline = (Get-Date).AddSeconds(60); do { Start-Sleep 2 } while ((Get-Service ENFORIXService).Status -ne 'Running' -and (Get-Date) -lt $deadline)
  if ((Get-Service ENFORIXService).Status -ne 'Running') { throw 'not restarted within 60 s' }
  $deadline = (Get-Date).AddSeconds(30); do { Start-Sleep 2; $ev = try { (Ctl @('events', '-kind', 'security', '-days', '1') | ConvertFrom-Json) | Where-Object { $_.type -eq 'service.unclean_stop' } | Select-Object -First 1 } catch { $null } } while (-not $ev -and (Get-Date) -lt $deadline)
  if (-not $ev) { throw 'no service.unclean_stop event' }
  "restarted; event: $($ev.summary)"
}
Check 'Disabled in the registry: put back and recorded' {
  Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\ENFORIXService' -Name Start -Value 4
  Start-Sleep 12
  $v = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\ENFORIXService').Start; if ($v -ne 2) { throw "Start is $v" }
  $ev = (Ctl @('events', '-kind', 'security', '-days', '1') | ConvertFrom-Json) | Where-Object { $_.type -eq 'service.config_restored' } | Select-Object -First 1
  if (-not $ev) { throw 'no service.config_restored event' }
  "Start back to 2; event: $($ev.summary)"
}
Check 'Watchdog task registered (SYSTEM)' {
  $t = Get-ScheduledTask -TaskPath '\ENFORIX\' -TaskName Watchdog -ErrorAction Stop
  if ($t.Principal.UserId -notmatch 'SYSTEM') { throw "runs as $($t.Principal.UserId)" }; "$($t.Actions[0].Execute) $($t.Actions[0].Arguments)"
}

# ---------------------------------------------- policy export / import round trip
Check 'Policy export / import round trip' {
  $f = "$Out\ci-policy.enfxpolicy"; Ctl @('export', $f) $creds | Out-Null; if ((Get-Item $f).Length -lt 200) { throw 'export too small' }
  $before = (Ctl @('status') | ConvertFrom-Json).policy
  $r = Ctl @('import', $f) $creds | ConvertFrom-Json; if ($r.status -notin 'applied', 'verified') { throw "import: $($r.status) $($r.error)" }
  $after = (Ctl @('status') | ConvertFrom-Json).policy; if ($after.id -ne $before.id) { throw "policy id $($before.id) -> $($after.id)" }
  "$($before.id) $($before.version) -> $($after.version)"
}
$tampered = "$Out\ci-policy-tampered.enfxpolicy"
Check 'Tampered policy package refused' {
  $j = Get-Content "$Out\ci-policy.enfxpolicy" -Raw | ConvertFrom-Json
  $txt = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($j.policy.payload)) -replace '"block"', '"allow"'
  $j.policy.payload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($txt)); $j | ConvertTo-Json -Depth 30 | Set-Content $tampered
  try { Ctl @('import', $tampered) $creds | Out-Null } catch { return 'refused' }; throw 'tampered package accepted'
}

# ------------------------------- device controls (Device Installation Restrictions + camera)
$cam = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam'
$di = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions'
Check 'Custom policy: Bluetooth/printer/tethering/camera blocked, approved printer allowed' {
  $rule = { param($id, $cat, $t, $a) @{ id = $id; category = $cat; target = $t; action = $a; priority = 100; audit = $true } }
  $p = @{ schema = 1; id = 'CI-DEVICES'; name = 'CI device controls'; version = '1.0.0'; mode = 'enforce'; created_at = (Get-Date).ToUniversalTime().ToString('o')
    rules = @((& $rule 'CI-BT' 'bluetooth_adapter' @{ any = $true } 'block'), (& $rule 'CI-PRN' 'printer' @{ any = $true } 'block'),
      (& $rule 'CI-PRN-OK' 'printer' @{ vendor_id = '03F0'; product_id = '0C17' } 'allow'), (& $rule 'CI-NET' 'usb_network' @{ any = $true } 'block'),
      (& $rule 'CI-CAM' 'webcam' @{ any = $true } 'block')) }
  $p | ConvertTo-Json -Depth 10 | Set-Content "$Out\ci-devices.json" -Encoding utf8
  $r = Ctl @('apply', '-file', "$Out\ci-devices.json") $creds | ConvertFrom-Json; if ($r.status -notin 'applied', 'verified') { throw "apply: $($r.status) $($r.error)" }
  $bad = @()
  if ((RegVal $di 'AllowDenyLayered') -ne 1) { $bad += 'AllowDenyLayered' }
  if ((RegVal $di 'DenyDeviceClasses') -ne 1) { $bad += 'DenyDeviceClasses' }
  $cls = @((Get-ItemProperty "$di\DenyDeviceClasses" -ErrorAction SilentlyContinue).PSObject.Properties | Where-Object Name -match '^\d+$' | ForEach-Object Value)
  foreach ($g in '{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}', '{4d36e979-e325-11ce-bfc1-08002be10318}') { if ($cls -notcontains $g) { $bad += "class $g" } }
  $ids = @((Get-ItemProperty "$di\DenyDeviceIDs" -ErrorAction SilentlyContinue).PSObject.Properties | Where-Object Name -match '^\d+$' | ForEach-Object Value)
  if ($ids -notcontains 'USB\Class_E0&SubClass_01&Prot_03') { $bad += 'RNDIS tethering ID' }
  $ok = @((Get-ItemProperty "$di\AllowDeviceIDs" -ErrorAction SilentlyContinue).PSObject.Properties | Where-Object Name -match '^\d+$' | ForEach-Object Value)
  if ($ok -notcontains 'USB\VID_03F0&PID_0C17') { $bad += 'approved printer' }
  if ((RegVal 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy' 'LetAppsAccessCamera') -ne 2) { $bad += 'LetAppsAccessCamera' }
  if ((RegVal $cam 'Value') -ne 'Deny') { $bad += 'camera consent' }
  if ($bad) { throw "missing: $($bad -join ', ')" }; "classes=$($cls.Count) denyIDs=$($ids.Count) allowIDs=$($ok.Count) camera=Deny"
}
Check 'Device controls read back by verification (no FAIL)' {
  $v = Ctl @('verify') | ConvertFrom-Json; $f = Fails $v.controls
  if ($f) { throw "FAIL: $(($f | ForEach-Object { "$($_.id) $($_.detail)" }) -join '; ')" }; ($v.controls | Group-Object status | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '
}

# ------------------------------------------------------- in-place upgrade (0.1.0 -> newer)
if ($UpgradeMsi) {
  Check 'In-place upgrade (installer pages) skips the administrator page and keeps administrator, policy, licence and enforcement' {
    $before = Ctl @('status') | ConvertFrom-Json; $di = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions'
    # Setup marks the PC as having an ENFORIX administrator. Remove the mark to upgrade like a 0.1.5 PC
    # (which has none): the installer must still skip the administrator page because ENFORIX is installed.
    $mk = 'HKLM:\SOFTWARE\AMETECS\ENFORIX'
    if ((RegVal $mk 'AdminConfigured') -ne '1') { throw 'setup did not record AdminConfigured' }
    Remove-ItemProperty $mk 'AdminConfigured'
    # Upgrade through the installer's own pages, as a person would (Welcome -> Licence -> Install).
    $ui = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$PSScriptRoot\msi-ui.ps1" -Msi $UpgradeMsi -Mode upgrade -Out $Out | Out-String
    if ($LASTEXITCODE -ne 0) { throw "installer UI: $ui (see msi-ui-upgrade.log and msi-upgrade-*.png)" }
    $deadline = (Get-Date).AddSeconds(60); while ((Get-Service ENFORIXService).Status -ne 'Running') { if ((Get-Date) -gt $deadline) { throw 'service not running after upgrade' }; Start-Sleep 2 }
    $after = Ctl @('status') | ConvertFrom-Json; $bad = @()
    if ($after.installation_id -ne $before.installation_id) { $bad += "installation id $($before.installation_id) -> $($after.installation_id)" }
    if ($after.policy.id -ne $before.policy.id -or $after.policy.version -ne $before.policy.version) { $bad += "policy $($before.policy.id) $($before.policy.version) -> $($after.policy.id) $($after.policy.version)" }
    if ((Ctl @('admin', 'status')) -notmatch $user) { $bad += 'administrator lost' }
    $l = Ctl @('licence', 'status') | ConvertFrom-Json; if ($l.state -notin 'active', 'expiring_soon') { $bad += "licence $($l.state)" }
    if ((RegVal $di 'DenyDeviceClasses') -ne 1) { $bad += 'device block values removed by upgrade' }
    foreach ($x in 'enforix-service.exe', 'enforix-desktop.exe', 'enforixctl.exe', 'enforix-consolidator.exe') { if (-not (Test-Path "C:\Program Files\ENFORIX\$x")) { $bad += "$x missing after upgrade" } }
    $prods = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like 'ENFORIX*' }); if ($prods.Count -ne 1) { $bad += "$($prods.Count) ENFORIX entries in Apps" }
    if ((RegVal $mk 'AdminConfigured') -ne '1') { $bad += 'AdminConfigured not recorded after upgrade' }
    if ($bad) { throw ($bad -join '; ') }; $script:Msi = $UpgradeMsi; "upgraded to $($prods[0].DisplayVersion) without the administrator page; id, admin, policy, licence and enforcement kept"
  }
}

# --------------------------------------------------- Audit Consolidator tamper test
if ($Consolidator) {
  Check 'Audit Consolidator: valid accepted, tampered rejected' {
    New-Item -ItemType Directory -Force "$Out\fresh" | Out-Null; Ctl @('report', '-out', "$Out\fresh") | Out-Null
    $d = "$Out\consolidate"; New-Item -ItemType Directory -Force $d | Out-Null
    $ev = Get-ChildItem "$Out\fresh" -Filter '*.enfxevidence' | Select-Object -First 1; Copy-Item $ev.FullName "$d\good.enfxevidence"
    $j = Get-Content $ev.FullName -Raw | ConvertFrom-Json
    $txt = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($j.evidence.payload)) -replace '"FAIL"', '"PASS"' -replace '"NOT VERIFIED"', '"PASS"'
    $j.evidence.payload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($txt + ' ')); $j | ConvertTo-Json -Depth 30 | Set-Content "$d\tampered.enfxevidence"
    $a = @('-in', $d, '-out', "$d\result"); if ($IssuerKeys) { $a += @('-issuer-keys', $IssuerKeys) }
    $o = & $Consolidator @a 2>&1 | Out-String; if ($LASTEXITCODE -ne 0) { throw "consolidator exit $LASTEXITCODE`: $o" }
    $csv = Import-Csv "$d\result.csv"; $g = $csv | Where-Object file -eq 'good.enfxevidence'; $t = $csv | Where-Object file -eq 'tampered.enfxevidence'
    if (-not $g -or $g.state -eq 'INVALID') { throw "good file: $($g.state) $($g.reason)" }
    if (-not $t -or $t.state -ne 'INVALID') { throw "tampered file: $($t.state)" }
    "good=$($g.state); tampered=INVALID ($($t.reason))"
  }
}

# ------------------------------------------------------------ desktop app (WebView2)
$wv = (Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}' -ErrorAction SilentlyContinue).pv
if ($OldDesktop) {
  # Reproduction record: the 0.1.0 desktop app on this runtime (expected to show the tester bug).
  $soft['Reproduce: 0.1.0 desktop app on this WebView2 (record only)'] = $true
  Check 'Reproduce: 0.1.0 desktop app on this WebView2 (record only)' {
    $s = & "$PSScriptRoot\webview-dom.ps1" -Exe $OldDesktop -Label 'desktop-0.1.0' -Out $Out
    "WebView2 $wv; nav=$($s.nav); scripts=$($s.scriptsRan); main='$(($s.main -replace '\s+',' ').Substring(0, [math]::Min(120, "$($s.main)".Length)))'"
  }
}
Check 'Desktop app draws its menu inside WebView2 (DOM check + screenshot)' {
  $s = & "$PSScriptRoot\webview-dom.ps1" -Exe 'C:\Program Files\ENFORIX\enforix-desktop.exe' -Label 'desktop-new' -Out $Out
  # Evidence from the page itself (plain launch, as from the Start menu), recorded in desktop.log.
  if ($s.log -notmatch 'page alive') { throw "no page script ran (plain launch). WebView2 $wv. desktop.log: $($s.log)" }
  if ($s.log -match 'page jserr|CSP violation') { throw "page errors. desktop.log: $($s.log)" }
  if ($s.log -notmatch 'page rendered: [1-9]|page wizard: step') { throw "scripts ran but nothing drawn. desktop.log: $($s.log)" }
  if ($s.cdp -and $s.nav -lt 1 -and "$($s.main)" -notmatch 'Setup|Step') { throw "DevTools view: no menu or wizard. main='$($s.main)'" }
  if ($s.cdp -and ($s.help -ne 'object' -or $s.info -lt 1)) { throw "help icons missing: help=$($s.help) info=$($s.info)" }
  "WebView2 $wv; $(($s.log -split ' \| ' | Select-String 'page rendered|page wizard' | Select-Object -First 2) -join '; '); devtools nav=$($s.nav) ($($s.navText)); main starts '$(($s.main -replace '\s+',' ').Substring(0, [math]::Min(80, "$($s.main)".Length)))'"
}
Check 'First run in the desktop app: no second sign-in after the installer, recovery key, all setup wizard steps, Finish' {
  $f = & "$PSScriptRoot\firstrun.ps1" -Exe 'C:\Program Files\ENFORIX\enforix-desktop.exe' -User $user -Password $pw -Out $Out
  if ($f.result -notmatch 'selftest: PASS:') { throw "$($f.result). Steps: $(($f.lines | Select-Object -Last 4) -join ' | ')" }
  if ($f.lines -match 'page jserr|CSP violation') { throw "page errors: $($f.lines -match 'jserr|CSP')" }
  if (-not ($f.lines -match 'no second sign-in')) { throw 'asked for the ENFORIX administrator password again after the installer' }
  $steps = @($f.lines | Select-String 'Step \d+ of \d+').Count
  "$steps wizard steps shown; $(($f.result -split 'selftest: ')[1])"
}
Check 'Recovery key saved from the app (Documents\ENFORIX)' { $k = Get-ChildItem "$env:USERPROFILE\Documents\ENFORIX\ENFORIX-recovery-key-*.txt" -ErrorAction SilentlyContinue; if (-not $k) { throw 'no recovery key file' }; "$($k[0].Name), $((Get-Content $k[0].FullName -Raw).Length) bytes" }
Check 'Initial audit report saved from the wizard (Documents\ENFORIX)' { $r = Get-ChildItem "$env:USERPROFILE\Documents\ENFORIX\*.pdf" -ErrorAction SilentlyContinue; if (-not $r) { throw 'no report PDF' }; ($r | ForEach-Object { "$($_.Name) $($_.Length) bytes" }) -join '; ' }
Check 'Installation certificate PDF (ProgramData + Documents\ENFORIX), no password or recovery key inside' {
  $pd = @(Get-ChildItem 'C:\ProgramData\ENFORIX\certificates' -Filter *.pdf -ErrorAction SilentlyContinue); $ud = @(Get-ChildItem "$([Environment]::GetFolderPath('MyDocuments'))\ENFORIX" -Filter '*ertificate*.pdf' -ErrorAction SilentlyContinue)
  if (-not $pd -or -not $ud) { throw "ProgramData copies: $($pd.Count); Documents\ENFORIX copies: $($ud.Count)" }
  if (Get-ChildItem "$env:USERPROFILE\Desktop" -Filter '*ertificate*.pdf' -ErrorAction SilentlyContinue) { throw 'a certificate was still saved on the Desktop' }
  $c = $pd + $ud
  $key = (Get-Content (Get-ChildItem "$env:USERPROFILE\Documents\ENFORIX\ENFORIX-recovery-key-*.txt")[0].FullName | Select-String '^[A-Z0-9]{5}-').Line
  foreach ($x in $c) { $t = [Text.Encoding]::Latin1.GetString([IO.File]::ReadAllBytes($x.FullName)); if ($t.Contains($pw) -or ($key -and $t.Contains($key))) { throw "$($x.FullName) contains the password or recovery key" } }
  ($c | ForEach-Object { "$($_.FullName) $($_.Length) bytes" }) -join '; '
}
Check 'Light on the PC: ENFORIX service CPU and memory over 60 s with a policy enforced' {
  $p = Get-Process enforix-service; $c0 = $p.TotalProcessorTime.TotalSeconds; Start-Sleep 60; $p.Refresh()
  $cpu = ($p.TotalProcessorTime.TotalSeconds - $c0) / 60 * 100 / [Environment]::ProcessorCount
  $mb = [math]::Round($p.WorkingSet64 / 1MB)
  if ($cpu -gt 2) { throw "service used $([math]::Round($cpu,2))% CPU on average (limit 2%), $mb MB" }
  "average CPU $([math]::Round($cpu,2))% of the PC ($([Environment]::ProcessorCount) cores), memory $mb MB"
}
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
  if (Get-ScheduledTask -TaskPath '\ENFORIX\' -ErrorAction SilentlyContinue) { $left += 'watchdog task' }
  if (Get-NetFirewallRule -DisplayName 'ENFORIX office network reports' -ErrorAction SilentlyContinue) { $left += 'office network firewall rule' }
  $camAfter = (Get-ItemProperty $cam -ErrorAction SilentlyContinue).Value; if ($camAfter -ne $camBefore) { $left += "camera consent $camBefore -> $camAfter" }
  if (Test-Path "$env:SystemRoot\System32\CiTool.exe") { $lp = & "$env:SystemRoot\System32\CiTool.exe" -lp 2>&1 | Out-String; if ($lp -match 'ENFORIX') { $left += 'ENFORIX App Control policy still active' } }
  reg export 'HKLM\SOFTWARE\Policies' "$Out\policies-after.reg" /y | Out-Null
  $diff = Compare-Object (Get-Content "$Out\policies-before.reg") (Get-Content "$Out\policies-after.reg") | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" }
  if ($diff) { $left += "HKLM\SOFTWARE\Policies changed: $($diff -join ' ; ')" }
  if ($left) { throw ($left -join '; ') }; 'clean'
}
Check 'New install (installer pages) still asks for the ENFORIX administrator' {
  $ui = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$PSScriptRoot\msi-ui.ps1" -Msi $Msi -Mode fresh -Out $Out | Out-String
  if ($LASTEXITCODE -ne 0) { throw "installer UI: $ui" }
  if (Get-Service ENFORIXService -ErrorAction SilentlyContinue) { throw 'cancelled install left the service' }
  'administrator page shown; cancelled'
}
# Installer-page screenshots into the job log (artifacts are not always downloadable): EVIDENCE <file> <base64>
Get-ChildItem "$Out\msi-*.png" -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "EVIDENCE $($_.Name) $([Convert]::ToBase64String([IO.File]::ReadAllBytes($_.FullName)))" }
Get-ChildItem "$Out\msi-ui-*-elements.txt" -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "ELEMENTS $($_.Name)"; Get-Content $_.FullName | ForEach-Object { Write-Host "ELEMENTS $_" } }
$results | Format-Table -AutoSize -Wrap | Out-String -Width 200 | Write-Host
if ($env:GITHUB_STEP_SUMMARY) {
  "## ENFORIX Windows smoke test ($((Get-CimInstance Win32_OperatingSystem).Caption), build $([Environment]::OSVersion.Version.Build))`n`n| Check | Result | Detail |`n|---|---|---|" | Out-File $env:GITHUB_STEP_SUMMARY -Append
  $results | ForEach-Object { "| $($_.Check) | $($_.Result) | $(($_.Detail -replace '\|','/' -replace "`r?`n",' ').Substring(0,[math]::Min(300,$_.Detail.Length))) |" } | Out-File $env:GITHUB_STEP_SUMMARY -Append
}
if ($results.Result -contains 'FAIL') { exit 1 }

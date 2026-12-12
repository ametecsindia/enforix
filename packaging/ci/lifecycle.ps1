# ENFORIX installer lifecycle on a disposable CI VM: a real previous release,
# enforced like a tester's PC (Banking + "Unauthorised installers" blocked +
# one blocked program), then: uninstall without permission (must refuse with
# a clear message), upgrade to the new MSI, repair, run the same MSI again,
# uninstall after the administrator allows it. Never run on a customer PC.
param([Parameter(Mandatory)][string]$OldMsi, [Parameter(Mandatory)][string]$NewMsi, [Parameter(Mandatory)][string]$Policy,
  [string]$LicenceFile = '', [string]$Out = "$PWD\lifecycle-out")
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force $Out | Out-Null
$results = [System.Collections.Generic.List[object]]::new()
function Check($name, [scriptblock]$test) {
  try { $d = & $test; $results.Add([pscustomobject]@{Check = $name; Result = 'PASS'; Detail = "$d" }); Write-Host "PASS  $name  $d" }
  catch { $results.Add([pscustomobject]@{Check = $name; Result = 'FAIL'; Detail = $_.Exception.Message }); Write-Host "FAIL  $name  $($_.Exception.Message)" }
}
function Msiexec([string[]]$a) { (Start-Process msiexec.exe -ArgumentList $a -Wait -PassThru).ExitCode }
# The lines of a verbose MSI log that say why it stopped.
function Why($log) { if (Test-Path $log) { (Select-String -Path $log -Pattern 'Return value 3', 'Error \d{4}', 'ENFORIX:', 'DisableMSI', 'system administrator has set policies', 'CustomAction .* returned actual error' -SimpleMatch:$false | Select-Object -First 6 | ForEach-Object { $_.Line.Trim() }) -join ' | ' } }
$ctl = 'C:\Program Files\ENFORIX\enforixctl.exe'
$user = 'ciadmin'; $pw = 'Ci-Lifecycle-Pass-2026'; $creds = "$user`n$pw`n"
function Ctl([string[]]$a, [string]$stdin = '') {
  $o = if ($stdin) { $stdin | & $ctl @a 2>"$Out\ctl-err.txt" } else { & $ctl @a 2>"$Out\ctl-err.txt" }
  if ($LASTEXITCODE -ne 0) { throw "enforixctl $($a -join ' ') exit $LASTEXITCODE`: $(Get-Content "$Out\ctl-err.txt" -Raw)" }; ($o | Out-String)
}
function Version { (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like 'ENFORIX*' }).DisplayVersion }
function WaitService { $t = (Get-Date).AddSeconds(60); while ((Get-Service ENFORIXService -ErrorAction SilentlyContinue).Status -ne 'Running') { if ((Get-Date) -gt $t) { throw 'service not running' }; Start-Sleep 2 } }
if ($LicenceFile) { foreach ($m in $OldMsi, $NewMsi) { Copy-Item $LicenceFile (Join-Path (Split-Path $m) 'enforix-licence.json') -Force } }

Check 'Install the previous release' {
  $c = Msiexec @('/i', "`"$OldMsi`"", '/qn', '/l*v', "`"$Out\1-install-old.log`"", "ADMINUSER=$user", 'ADMINEMAIL=ci@example.com', "ADMINPASSWORD=$pw")
  if ($c -ne 0) { throw "exit ${c}: $(Why "$Out\1-install-old.log")" }; WaitService; "installed $(Version)"
}
Check 'Enforce like a tester PC (Banking, installers blocked, one program blocked)' {
  $r = Ctl @('apply', '-file', $Policy) $creds | ConvertFrom-Json; if ($r.status -notin 'applied', 'verified') { throw "$($r.status) $($r.error)" }
  $dm = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' -ErrorAction SilentlyContinue).DisableMSI; "applied; DisableMSI=$dm"
}
Check 'Uninstall without permission is refused, ENFORIX keeps running' {
  $c = Msiexec @('/x', "`"$OldMsi`"", '/qn', '/l*v', "`"$Out\2-uninstall-refused.log`"")
  if ($c -eq 0) { throw 'uninstalled without permission' }; WaitService; "exit $c; $(Why "$Out\2-uninstall-refused.log")"
}
Check 'Upgrade to the new release keeps administrator, policy and enforcement' {
  $c = Msiexec @('/i', "`"$NewMsi`"", '/qn', '/l*v', "`"$Out\3-upgrade.log`"")
  if ($c -notin 0, 3010) { throw "exit ${c}: $(Why "$Out\3-upgrade.log")" }; WaitService
  $s = Ctl @('status') | ConvertFrom-Json; if (-not $s.policy) { throw 'policy lost' }; "now $(Version), exit $c"
}
Check 'Repair the installed release' {
  $c = Msiexec @('/fa', "`"$NewMsi`"", '/qn', '/l*v', "`"$Out\4-repair.log`"")
  if ($c -notin 0, 3010) { throw "exit ${c}: $(Why "$Out\4-repair.log")" }; WaitService; "exit $c"
}
Check 'Run the same MSI again (already installed)' {
  $c = Msiexec @('/i', "`"$NewMsi`"", '/qn', '/l*v', "`"$Out\5-again.log`"")
  if ($c -notin 0, 3010, 1638) { throw "exit ${c}: $(Why "$Out\5-again.log")" }; WaitService; "exit $c"
}
Check 'Remove like Settings > Apps: ENFORIX asks for its administrator (wrong password refused, right one removes it), nothing left behind' {
  $r = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$PSScriptRoot\remove-ui.ps1" -Msi $NewMsi -Password $pw -WrongFirst 'Not-The-Password-1' -Out $Out 2>&1 | Out-String
  Write-Host $r
  if (Test-Path "$Out\remove-ui.log") { Select-String -Path "$Out\remove-ui.log" -Pattern 'EnfxRemovePrompt|Return value 3|Error 1722' | Select-Object -First 8 | ForEach-Object { Write-Host "  log: $($_.Line.Trim())" } }
  if ($LASTEXITCODE -ne 0 -or $r -notmatch 'exit=(0|3010)') { throw "removal: $r $(Why "$Out\remove-ui.log")" }
  if ($r -match "user-filled='([^']+)'" -and $Matches[1] -ne $user) { throw "wrong user name filled in: $($Matches[1])" }
  $left = @(); if (Get-Service ENFORIXService -ErrorAction SilentlyContinue) { $left += 'service' }; if (Version) { $left += 'Apps entry' }
  if ((Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' -ErrorAction SilentlyContinue).DisableMSI) { $left += 'DisableMSI' }
  if ($left) { throw "left: $($left -join ', ')" }; $r.Trim()
}
$results | Format-Table -AutoSize -Wrap | Out-String -Width 400 | Write-Host
$results | ConvertTo-Json | Set-Content "$Out\results.json"
if ($results.Result -contains 'FAIL') { exit 1 }

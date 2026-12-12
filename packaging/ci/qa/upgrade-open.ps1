# Upgrade while the ENFORIX window is open (user report 2026-12-12: old pop-ups after updating 0.1.12 -> 0.1.13).
# Installs -OldMsi, starts enforix-desktop.exe, installs -NewMsi over it and checks: the old window process was closed,
# the program on disk is the new build (hash of -NewDesktop), no reboot pending for ENFORIX files, exit code not 3010,
# no console window during the upgrade, and the app starts again as the new build.
param([Parameter(Mandatory)][string]$OldMsi, [Parameter(Mandatory)][string]$NewMsi, [Parameter(Mandatory)][string]$NewDesktop,
      [Parameter(Mandatory)][string]$LicenceFile, [string]$Out = "$PWD\upgrade-open-out")
$ErrorActionPreference = 'Stop'; New-Item -ItemType Directory -Force $Out | Out-Null
$res = @(); function Rec($n, $ok, $d) { $script:res += [pscustomobject]@{ Check = $n; Result = $(if ($ok) { 'PASS' } else { 'FAIL' }); Detail = $d }; Write-Host "$(if ($ok) { 'PASS' } else { 'FAIL' })  $n  $d" }
$exe = 'C:\Program Files\ENFORIX\enforix-desktop.exe'
foreach ($m in $OldMsi, $NewMsi) { Copy-Item $LicenceFile (Join-Path (Split-Path $m) 'enforix-licence.json') -Force }
$c = (Start-Process msiexec.exe -ArgumentList '/i', "`"$OldMsi`"", '/qn', '/l*v', "`"$Out\old.log`"", 'ADMINUSER=qaadmin', 'ADMINEMAIL=qa@example.com', 'ADMINPASSWORD=Qa-Admin-Pass-2026' -Wait -PassThru).ExitCode
Rec 'Old release installed' ($c -eq 0) "msiexec exit $c ($(Split-Path $OldMsi -Leaf))"
$t = (Get-Date).AddSeconds(60); while ((Get-Service ENFORIXService -ErrorAction SilentlyContinue).Status -ne 'Running' -and (Get-Date) -lt $t) { Start-Sleep 2 }
$oldHash = (Get-FileHash $exe).Hash
$app = Start-Process $exe -PassThru; Start-Sleep 15; $app.Refresh()
Rec 'ENFORIX window open before the upgrade' (-not $app.HasExited) "pid $($app.Id), window '$($app.MainWindowTitle)'"
# console watcher (same as the QA suite)
$cw = "$Out\console.txt"; $st = "$cw.stop"
$w = Start-Process powershell.exe -ArgumentList '-NoProfile', '-File', "`"$PSScriptRoot\console-watch.ps1`"", '-Out', "`"$cw`"", '-Stop', "`"$st`"" -WindowStyle Hidden -PassThru
$t = (Get-Date).AddSeconds(20); while (-not (Test-Path $cw) -and (Get-Date) -lt $t) { Start-Sleep -Milliseconds 200 }
$sw = [Diagnostics.Stopwatch]::StartNew()
$c = (Start-Process msiexec.exe -ArgumentList '/i', "`"$NewMsi`"", '/qn', '/norestart', '/l*v', "`"$Out\new.log`"" -Wait -PassThru).ExitCode
$secs = [math]::Round($sw.Elapsed.TotalSeconds, 1); Start-Sleep 3; Set-Content $st 'x'; $w | Wait-Process -Timeout 10 -ErrorAction SilentlyContinue
Rec 'Upgrade with the window open finishes without a restart (exit 0, not 3010)' ($c -eq 0) "msiexec exit $c in $secs s"
$app.Refresh(); Rec 'Old ENFORIX window was closed by the upgrade' ($app.HasExited) "old pid $($app.Id) $(if ($app.HasExited) { 'ended' } else { 'STILL RUNNING' })"
$newHash = (Get-FileHash $exe).Hash; $want = (Get-FileHash $NewDesktop).Hash
Rec 'enforix-desktop.exe on disk is the new build' ($newHash -eq $want) "disk $($newHash.Substring(0,12)) new $($want.Substring(0,12)) old $($oldHash.Substring(0,12))"
$pend = @((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations | Where-Object { $_ -match 'ENFORIX' })
Rec 'No reboot pending for ENFORIX files (PendingFileRenameOperations)' (-not $pend) $(if ($pend) { $pend -join '; ' } else { 'none' })
$cons = @(Get-Content $cw -ErrorAction SilentlyContinue | Where-Object { $_ }); Rec 'No console window during the upgrade' (-not $cons) $(if ($cons) { $cons -join ' ;; ' } else { 'none' })
$running = @(Get-CimInstance Win32_Process -Filter "Name='enforix-desktop.exe'"); Rec 'No old ENFORIX window left running' (-not ($running | Where-Object { $_.ProcessId -eq $app.Id })) "$($running.Count) enforix-desktop running now"
$a2 = Start-Process $exe -PassThru; Start-Sleep 12; $a2.Refresh()
Rec 'App starts again after the upgrade' (-not $a2.HasExited) "window '$($a2.MainWindowTitle)'"; if (-not $a2.HasExited) { Stop-Process $a2 -Force }
$res | ConvertTo-Json | Set-Content "$Out\results.json"
$f = @($res | Where-Object Result -eq 'FAIL').Count; Write-Host "UPGRADE-OPEN TOTALS PASS=$(@($res).Count - $f) FAIL=$f"; if ($f) { exit 1 }

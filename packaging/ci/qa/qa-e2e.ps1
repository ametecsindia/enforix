# ENFORIX independent QA (CI only, disposable Windows VM). Regression tests for the bugs testers
# reported on 2026-12-11 plus end-to-end checks the smoke test does not make:
# real Chrome/Edge kept open while a policy changes (time from save to effect), "allow" inside a
# blocked category (ChatGPT), Audit vs Enforce in the browser, real AnyDesk blocked while running,
# Security Events / Audit Logs written at once and shown live, installer block for a standard user,
# Quick check, routine changes without pop-ups or repeated sign-in, and plain wording on every page.
# Results: PASS / FAIL / GAP (requirement not met by design yet) / SKIP (runner cannot do it).
param([Parameter(Mandatory)][string]$Msi, [Parameter(Mandatory)][string]$LicenceFile, [string]$Out = "$PWD\qa-out")
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force $Out | Out-Null
$results = [System.Collections.Generic.List[object]]::new()
function Check($name, [scriptblock]$test, [string]$onFail = 'FAIL') {
  $sw = [Diagnostics.Stopwatch]::StartNew()
  try { $d = & $test; $r = 'PASS' } catch { $d = $_.Exception.Message; $r = $onFail }
  $results.Add([pscustomobject]@{ Check = $name; Result = $r; Seconds = [int]$sw.Elapsed.TotalSeconds; Detail = "$d" }); Write-Host "$r  $name  $d"
}
$ctl = 'C:\Program Files\ENFORIX\enforixctl.exe'; $user = 'qaadmin'; $pw = 'Qa-Admin-Pass-2026'; $creds = "$user`n$pw`n"
function Ctl([string[]]$a, [string]$stdin = '') {
  $o = if ($stdin) { $stdin | & $ctl @a 2>"$Out\ctl-err.txt" } else { & $ctl @a 2>"$Out\ctl-err.txt" }
  if ($LASTEXITCODE -ne 0) { throw "enforixctl $($a[0]) exit $LASTEXITCODE`: $((Get-Content "$Out\ctl-err.txt" -Raw) -replace '.*Password: ','')" }; ($o | Out-String)
}
# Browsers started by node inherit its stderr handle and keep the file open: one file per call.
function QaUi([string[]]$a) { $e = "$Out\node-err-$((Get-Date).Ticks).txt"; $o = & node.exe "$PSScriptRoot\qa-ui.mjs" @a 2>$e; if ($LASTEXITCODE -ne 0) { throw "qa-ui $($a[0]): $(((Get-Content $e -Raw -ErrorAction SilentlyContinue) -replace '\s+',' ').Substring(0,[math]::Min(200,((Get-Content $e -Raw -ErrorAction SilentlyContinue) -replace '\s+',' ').Length))) $(if ($a[0] -in 'crawl','change','quick','events') { $script:appDiag })" }; ($o | Select-Object -Last 1) | ConvertFrom-Json }
function Policy { (Ctl @('current') | ConvertFrom-Json).policy }
$script:rid = 0
function Apply($p) {
  $f = "$Out\policy-$((Get-Date).Ticks).json"; $p | ConvertTo-Json -Depth 30 | Set-Content $f -Encoding UTF8
  $sw = [Diagnostics.Stopwatch]::StartNew(); $r = Ctl @('apply', '-file', $f) $creds | ConvertFrom-Json
  if ($r.status -notin 'applied', 'verified') { throw "apply: $($r.status) $($r.error) $(($r | ConvertTo-Json -Depth 6 -Compress).Substring(0, [math]::Min(600, ($r | ConvertTo-Json -Depth 6 -Compress).Length)))" }; $el = $sw.Elapsed.TotalSeconds
  # 0.1.12 restarts open Chrome ~3 s after a website change: let that pass so it does not hit the next headless check,
  # and close any Chrome the service brought back.
  if (-not $script:keepChrome) { Start-Sleep 6; Get-Process chrome -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue } # Chrome the service relaunched
  $el
}
function Rule($cat, $target, $action, $title = 'QA') { $script:rid++; [pscustomobject]@{ id = "QA-$($cat.ToUpper())-$script:rid"; category = $cat; title = $title; target = $target; action = $action; priority = 100; audit = $false } }
function Events($kind) { @(Ctl @('events', '-kind', $kind, '-days', '1') | ConvertFrom-Json) }
function NewEvents($kind, [datetime]$since) { @(Events $kind | Where-Object { ([datetime]$_.ts).ToUniversalTime() -ge $since.ToUniversalTime().AddSeconds(-1) }) }
$browsers = @(@('Chrome', 'chrome', "$env:ProgramFiles\Google\Chrome\Application\chrome.exe"), @('Edge', 'msedge', "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe")) | Where-Object { Test-Path $_[2] }
function Blocked($ch, [string[]]$urls) { @(QaUi (@('check', $ch) + $urls)) }
function Expect($ch, [string[]]$block, [string[]]$open) {
  $r = Blocked $ch ($block + $open); $bad = @()
  foreach ($x in $r) { $want = $block -contains $x.url; if ($x.blocked -ne $want) { $bad += "$($x.url) $(if ($want) { 'OPENED (should be blocked)' } else { "BLOCKED (should open) $($x.error)" })" } }
  if ($bad) { throw ($bad -join '; ') }; "$(@($block).Count) blocked, $(@($open).Count) open as expected"
}
# Starts a real browser kept open on $url, runs $change, returns seconds from the change until the open browser shows $want.
# Chrome (0.1.12, user decision): after a website-rule save the service closes the user's open Chrome
# and starts it again with --restore-last-session. Real Chrome with the normal profile (not Playwright),
# tab on $url; pass = old Chrome closed, Chrome back with --restore-last-session, and the restored tab shows
# $want (window title = bare host name means Chrome's error page = blocked). Screenshot kept in $Out.
function ChromeRestart($url, [scriptblock]$change, [string]$want, [int]$limit = 30, [string]$second = '') {
  $exe = "$env:ProgramFiles\Google\Chrome\Application\chrome.exe"; $hostname = ([uri]$url).Host
  $closeChrome = { Get-Process chrome -ErrorAction SilentlyContinue | Where-Object MainWindowHandle -ne 0 | ForEach-Object { $_.CloseMainWindow() | Out-Null }; $t = (Get-Date).AddSeconds(15); while ((Get-Process chrome -ErrorAction SilentlyContinue) -and (Get-Date) -lt $t) { Start-Sleep 1 }; Get-Process chrome -ErrorAction SilentlyContinue | Stop-Process -Force }
  & $closeChrome; Start-Sleep 2
  if (-not $script:chromeWarm) {
    # warm-up: a real user's Chrome is past first run and What's New; open once, let it settle, close gracefully
    Start-Process $exe -ArgumentList '--no-first-run', '--no-default-browser-check' | Out-Null; Start-Sleep 12; & $closeChrome; Start-Sleep 2
    Start-Process $exe | Out-Null; Start-Sleep 10; & $closeChrome; Start-Sleep 2; $script:chromeWarm = $true
  }
  # a real user's Chrome has finished first run; the service relaunch has no --no-first-run, so mark it done
  $ud = "$env:LOCALAPPDATA\Google\Chrome\User Data"; New-Item -ItemType Directory -Force $ud | Out-Null; if (-not (Test-Path "$ud\First Run")) { New-Item -ItemType File "$ud\First Run" | Out-Null }
  Start-Process $exe -ArgumentList '--no-first-run', '--no-default-browser-check', $url | Out-Null
  $title = { (Get-Process chrome -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle } | Select-Object -First 1).MainWindowTitle -replace ' - Google Chrome$', '' }
  $t = (Get-Date).AddSeconds(30); do { Start-Sleep 1; $before = & $title } while ((-not $before -or $before -eq 'New Tab') -and (Get-Date) -lt $t)
  Start-Sleep 3; $before = & $title
  if ($second) { Start-Process $exe -ArgumentList '--new-window', $second | Out-Null; Start-Sleep 8; $before += " + second window $second" }
  $old = @(Get-Process chrome | ForEach-Object Id); $sess = (Get-Process -Id $old[0]).SessionId
  $sessDir = "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Sessions"
  $sessList = { @(Get-ChildItem $sessDir -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | ForEach-Object { "$($_.Name) $($_.Length)B $($_.LastWriteTime.ToString('HH:mm:ss'))" }) -join ', ' }
  $sessBefore = "now $((Get-Date).ToString('HH:mm:ss')): " + (& $sessList)
  $sw = [Diagnostics.Stopwatch]::StartNew(); $script:keepChrome = $true; try { & $change | Out-Null } finally { $script:keepChrome = $false }
  $closed = $null; $back = $null; $shown = $null; $now = $null; $streak = 0
  $trace = @(); $lastN = -1
  while ($sw.Elapsed.TotalSeconds -lt $limit -and -not $shown) {
    Start-Sleep -Milliseconds 500
    if (-not $back) { $cp = @(Get-Process chrome -ErrorAction SilentlyContinue); $n = $cp.Count; $nw = @($cp | Where-Object MainWindowHandle -ne 0).Count; if ($n -ne $lastN) { $trace += "$([math]::Round($sw.Elapsed.TotalSeconds,1))s:$n procs/$nw win"; $lastN = $n } }
    if (-not $closed -and -not (Get-Process -Id $old -ErrorAction SilentlyContinue)) { $closed = $sw.Elapsed.TotalSeconds }
    if ($closed -and -not $back) { $np = @(Get-CimInstance Win32_Process -Filter "Name='chrome.exe'" | Where-Object { $_.CommandLine -notmatch '--type=' }); if ($np) { $back = $sw.Elapsed.TotalSeconds; $relaunch = ($np[0].CommandLine -replace '^"[^"]*"\s*', '').Trim() } }
    if ($back) {
      Start-Sleep 1; $now = "window '$(& $title)'; tabs '$(& powershell.exe -NoProfile -File "$PSScriptRoot\chrome-tabs.ps1")'"
      $hit = $now -match "'$([regex]::Escape($hostname))\b|\|$([regex]::Escape($hostname))\b"
      # OPEN = a tab whose title names the site (e.g. 'Wikipedia', 'ChatGPT ...') and is not the host error page.
      # The What's New page's own section tabs and 'New Tab' do not count: they mean the user's tab was lost.
      $sld = ($hostname -split '\.')[-2]
      $real = @((($now -split "tabs '")[1].TrimEnd("'") -split '\|') | Where-Object { ($_ -match [regex]::Escape($sld) -or $_ -match '^Just a moment') -and $_ -notmatch "^$([regex]::Escape($hostname))" }) # 'Just a moment...' = the site's own Cloudflare check, i.e. it opened
      $ok = (($want -eq 'BLOCKED') -and $hit) -or (($want -eq 'OPEN') -and -not $hit -and $real); $streak = if ($ok) { $streak + 1 } else { 0 }
      if ($second -and $now -notmatch [regex]::Escape(([uri]$second).Host.Split('.')[-2])) { $streak = 0 }
      if ($streak -ge 2) { $shown = $sw.Elapsed.TotalSeconds }
    }
  }
  Add-Type -AssemblyName System.Windows.Forms, System.Drawing; $bd = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
  $bmp = New-Object System.Drawing.Bitmap $bd.Width, $bd.Height; [System.Drawing.Graphics]::FromImage($bmp).CopyFromScreen($bd.Location, [System.Drawing.Point]::Empty, $bd.Size)
  $bmp.Save("$Out\chrome-restart-$hostname-$want.jpg", [System.Drawing.Imaging.ImageFormat]::Jpeg)
  $d = "before: '$before'; closed $(if ($closed) { "$([math]::Round($closed,1)) s" } else { 'NO' }); restarted $(if ($back) { "$([math]::Round($back,1)) s" } else { 'NO' }) with [$relaunch]; restored: $now (session $sess); Sessions before save [$sessBefore]; after restore [$(& $sessList)]; chrome.exe count after save: $($trace -join ' ')"
  & $closeChrome
  if (-not $shown) { throw "Chrome did not come back showing $want within $limit s: $d" }
  "$([math]::Round($shown,1)) s from save to restored tab showing $want ($d)"
}
function LiveEffect($ch, $url, [scriptblock]$change, [string]$want, [int]$limit = 45) {
  if ($ch -eq 'chrome') { return ChromeRestart $url $change $want }
  $log = "$Out\live-$ch-$((Get-Date).Ticks).log"
  $p = Start-Process node.exe -ArgumentList "`"$PSScriptRoot\qa-ui.mjs`"", 'live', $ch, $url, "`"$log`"", ($limit + 200) -PassThru -WindowStyle Hidden
  $t = (Get-Date).AddSeconds(30); while (-not (Test-Path $log) -and (Get-Date) -lt $t) { Start-Sleep 1 }; Start-Sleep 4
  $first = (Get-Content $log -ErrorAction SilentlyContinue | Select-Object -Last 1)
  $t0 = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds(); & $change | Out-Null
  $tStart = Get-Date
  $find = { param($after) Get-Content $log | Where-Object { [int64]($_ -split ' ')[0] -gt $after -and ($_ -split ' ')[1] -eq $want } | Select-Object -First 1 }
  $hit = $null; $deadline = (Get-Date).AddSeconds($limit)
  while (-not $hit -and (Get-Date) -lt $deadline) { Start-Sleep 1; $hit = & $find $t0 }
  $gp = @(Get-WinEvent -FilterHashtable @{LogName = 'Microsoft-Windows-GroupPolicy/Operational'; Id = 4004, 4006, 8004, 8006; StartTime = $tStart.AddSeconds(-1) } -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Id)@+$([int]($_.TimeCreated - $tStart).TotalSeconds)s" }) -join ','
  if (-not $hit) {
    # Diagnosis, in order, each 30 s: gpupdate as SYSTEM, gpupdate as admin, the browser's own Reload policies.
    $diag = @(); $hit2 = $null
    foreach ($how in 'gpupdate as SYSTEM', 'gpupdate as admin', 'chrome://policy Reload policies') {
      $t1 = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
      switch ($how) {
        'gpupdate as SYSTEM' { schtasks /create /tn EnfxQaGp /ru SYSTEM /sc once /st 23:59 /tr 'gpupdate.exe /target:computer /force' /f | Out-Null; schtasks /run /tn EnfxQaGp | Out-Null }
        'gpupdate as admin' { gpupdate /target:computer /force | Out-Null }
        default { Set-Content "$log.reload" 'x' }
      }
      $d2 = (Get-Date).AddSeconds(30); while (-not $hit2 -and (Get-Date) -lt $d2) { Start-Sleep 1; $hit2 = & $find $t1 }
      $diag += "$how -> $(if ($hit2) { "$want after $([math]::Round(([int64]($hit2 -split ' ')[0] - $t1)/1000,1)) s" } else { 'no change' })"
      if ($hit2) { break }
    }
    schtasks /delete /tn EnfxQaGp /f 2>$null | Out-Null
    $rl = (Get-Content $log | Select-String 'RELOAD' | ForEach-Object { $_.Line }) -join ' '
    Stop-Process $p -Force -ErrorAction SilentlyContinue
    $gi = (Get-Content "$env:SystemRoot\System32\GroupPolicy\gpt.ini" -Raw -ErrorAction SilentlyContinue) -replace '\s+', ' '
    $rp = Get-Item "$env:SystemRoot\System32\GroupPolicy\Machine\Registry.pol" -ErrorAction SilentlyContinue
    $gpev = @(Get-WinEvent -FilterHashtable @{LogName = 'Microsoft-Windows-GroupPolicy/Operational'; StartTime = $tStart.AddSeconds(-1) } -MaxEvents 15 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Id)@+$([int]($_.TimeCreated - $tStart).TotalSeconds)s" }) -join ','
    Write-Host "GPDIAG gpt.ini=[$gi] Registry.pol=$(if ($rp) { "$($rp.Length) bytes $($rp.LastWriteTime.ToString('HH:mm:ss'))" } else { 'missing' }) events=$gpev"
    throw "still not $want in the open browser $limit s after saving (GP refresh events after save: $(if ($gp) { $gp } else { 'none' })); then: $($diag -join '; ') $rl"
  }
  Stop-Process $p -Force -ErrorAction SilentlyContinue
  "$([math]::Round(([int64]($hit -split ' ')[0] - $t0) / 1000, 1)) s (GP refresh events: $gp)"
}

function KeyDump($k) { if (-not (Test-Path $k)) { return 'absent' }; $o = @(); foreach ($i in @(Get-Item $k) + @(Get-ChildItem $k -Recurse -ErrorAction SilentlyContinue)) { foreach ($n in $i.Property) { $o += "$($i.Name -replace '^.*?\\Policies\\','')\$n=$($i.GetValue($n))" }; if (-not $i.Property) { $o += "$($i.Name -replace '^.*?\\Policies\\','') (empty key)" } }; $o -join '; ' }
$preKeys = @{}; foreach ($k in 'HKLM:\SOFTWARE\Policies\Google\Chrome', 'HKLM:\SOFTWARE\Policies\Microsoft\Edge') { $preKeys[$k] = KeyDump $k; Write-Host "PRE-INSTALL $k : $($preKeys[$k])" }
# ------------------------------------------------------------------ install
Copy-Item $LicenceFile (Join-Path (Split-Path $Msi) 'enforix-licence.json') -Force
Check 'Silent install with licence file' {
  $c = (Start-Process msiexec.exe -ArgumentList '/i', "`"$Msi`"", '/qn', '/l*v', "`"$Out\install.log`"", "ADMINUSER=$user", 'ADMINEMAIL=qa@example.com', "ADMINPASSWORD=$pw" -Wait -PassThru).ExitCode
  if ($c -ne 0) { throw "msiexec exit $c" }
  $t = (Get-Date).AddSeconds(60); while ((Get-Service ENFORIXService).Status -ne 'Running') { if ((Get-Date) -gt $t) { throw 'service not running' }; Start-Sleep 2 }
  $t = (Get-Date).AddSeconds(60); do { $l = Ctl @('licence', 'status') | ConvertFrom-Json; if ($l.state -in 'active', 'expiring_soon') { break }; Start-Sleep 3 } while ((Get-Date) -lt $t)
  "licence $($l.state)"
}
function StartApp { Get-Process enforix-desktop, msedgewebview2 -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue; Start-Sleep 2
  $port = Get-Random -Minimum 20000 -Maximum 40000; $env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS = "--remote-debugging-port=$port"; $env:ENFX_DESKTOP_DEBUG = '1'
  $pf = "$env:LOCALAPPDATA\ENFORIX\WebView2\EBWebView\DevToolsActivePort"; Remove-Item $pf -ErrorAction SilentlyContinue
  $p = Start-Process 'C:\Program Files\ENFORIX\enforix-desktop.exe' -PassThru; $env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS = ''; $env:ENFX_DESKTOP_DEBUG = ''
  $t = (Get-Date).AddSeconds(40); do { Start-Sleep 2; if (Test-Path $pf) { $port = [int](Get-Content $pf -First 1) }; try { if (Invoke-RestMethod "http://127.0.0.1:$port/json/list" | Where-Object type -eq 'page') { break } } catch { } } while ((Get-Date) -lt $t)
  $alive = -not $p.HasExited; $w = (Get-Process enforix-desktop -ErrorAction SilentlyContinue | Select-Object -First 1).MainWindowTitle
  $f = @(Get-ChildItem $env:LOCALAPPDATA, $env:TEMP, "$env:ProgramData\ENFORIX" -Recurse -Filter DevToolsActivePort -ErrorAction SilentlyContinue | ForEach-Object { "$($_.FullName)=$((Get-Content $_.FullName -First 1))@$($_.LastWriteTime.ToString('HH:mm:ss'))" }) -join ', '
  $wv = @(Get-CimInstance Win32_Process -Filter "Name='msedgewebview2.exe'" | Where-Object { $_.CommandLine -notmatch '--type=' } | ForEach-Object { ($_.CommandLine -replace '\s+', ' ').Substring(0, [math]::Min(400, $_.CommandLine.Length)) }) -join ' || '
  $dp = @(Get-CimInstance Win32_Process -Filter "Name='enforix-desktop.exe'" | ForEach-Object { "pid $($_.ProcessId) parent $($_.ParentProcessId) [$($_.CommandLine)]" }) -join ' || '
  $script:appDiag = "APPDIAG desktop procs: [$dp] mine pid $($p.Id) alive=$alive window='$w' port=$port DevToolsActivePort: [$f] expected $pf exists=$(Test-Path $pf); webview2 browser procs: [$wv]"; Write-Host $script:appDiag
  Start-Sleep 8; @($p, $port) }
function StopApp($p) { if (-not $p.HasExited) { Stop-Process $p -Force }; Get-Process msedgewebview2 -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue; Start-Sleep 2 }
# Watches for console windows while $block runs (0.1.13: every helper runs hidden). Returns the lines seen.
function NoConsole([scriptblock]$block) {
  $o = "$Out\console-$((Get-Date).Ticks).txt"; $st = "$o.stop"
  $w = Start-Process powershell.exe -ArgumentList '-NoProfile', '-File', "`"$PSScriptRoot\console-watch.ps1`"", '-Out', "`"$o`"", '-Stop', "`"$st`"" -WindowStyle Hidden -PassThru
  $t = (Get-Date).AddSeconds(20); while (-not (Test-Path $o) -and (Get-Date) -lt $t) { Start-Sleep -Milliseconds 200 }
  try { $r = & $block } finally { Start-Sleep 3; Set-Content $st 'x'; $w | Wait-Process -Timeout 10 -ErrorAction SilentlyContinue }
  if (-not (Test-Path $o)) { throw 'console watcher did not start' }
  # Chrome/Edge windows come and go by design (Chrome is restarted after website changes); anything else is a new window.
  $seen = @(Get-Content $o | Where-Object { $_ -and $_ -notmatch ' pid \d+ (chrome|msedge)\.exe ' })
  if ($seen) { throw "window(s) shown: $($seen -join ' ;; ')" }; "$r; no console or other new window"
}
# Desktop debug port before any policy is applied (QA-CDP diagnosis)
$p0, $port0 = StartApp; Write-Host "APPDIAG-BEFORE-POLICY $script:appDiag json/list=$(try { (Invoke-RestMethod "http://127.0.0.1:$port0/json/list" -TimeoutSec 5 | Measure-Object).Count } catch { 'refused' })"; StopApp $p0
Check 'Banking Recovery Agency template applied (Enforce), no console window on screen (USB, firewall, Group Policy helpers)' { NoConsole { $s = Ctl @('apply', 'banking-recovery-agency') $creds | ConvertFrom-Json; if ($s.status -notin 'applied', 'verified') { throw "$($s.status) $($s.error)" }; $s.status } }
Check 'Technical detail of a template apply is in the Application log (not on screen)' {
  $l = Ctl @('logs', '-lines', '400'); $n = @($l -split "`n" | Where-Object { $_ -match '  change: ' }).Count
  if (-not ($l -match 'policy ".*" version')) { throw 'no "policy ... version" line in the Application log after applying a template' }; "$n change lines"
}

# ------------------------------------------------------------------ websites (LAPTOP-ALTAF, ChatGPT allow)
$ai = @('https://chatgpt.com/', 'https://gemini.google.com/'); $okSites = @('https://example.com/')
foreach ($b in $browsers) { Check "$($b[0]): Generative AI category blocked - chatgpt.com and gemini.google.com show the block page" { Expect $b[1] $ai $okSites } }
foreach ($b in $browsers) { Check "$($b[0]): category block covers sub-sites (m.youtube.com, www.netflix.com)" { Expect $b[1] @('https://m.youtube.com/', 'https://www.netflix.com/') @() } }
Check 'Allowed website chatgpt.com saved while Generative AI is blocked' { $p = Policy; $p.rules += Rule 'web_domain' @{ domain = 'chatgpt.com' } 'allow' 'Allowed website: chatgpt.com'; "saved in $([math]::Round((Apply $p),1)) s" }
foreach ($b in $browsers) {
  Check "$($b[0]): ChatGPT allowed - chatgpt.com opens, its sign-in (auth.openai.com) and files (cdn.oaistatic.com) are not blocked, Gemini still blocked" {
    Expect $b[1] @('https://gemini.google.com/') @('https://chatgpt.com/', 'https://auth.openai.com/', 'https://cdn.oaistatic.com/')
  }
}
Check 'Allowed website removed again' { $p = Policy; $p.rules = @($p.rules | Where-Object { -not ($_.category -eq 'web_domain' -and $_.target.domain -eq 'chatgpt.com') }); "saved in $([math]::Round((Apply $p),1)) s" }
Check 'Temporary exception for chatgpt.com (2 minutes): opens now, blocked again after it ends' {
  $r = Ctl @('exception', 'add', '-category', 'web_category', '-domain', 'chatgpt.com', '-reason', 'QA expiry', '-minutes', '2') $creds | ConvertFrom-Json
  if ($r.status -notin 'applied', 'verified') { throw "add: $($r.status) $($r.error)" }
  Start-Sleep 6 # 0.1.12 restarts open Chrome ~3 s after a website change
  $b = $browsers[0]; $now = Blocked $b[1] @('https://chatgpt.com/'); if ($now[0].blocked) { throw 'still blocked while the exception is active' }
  $t = (Get-Date).AddSeconds(240); do { Start-Sleep 10; $x = Blocked $b[1] @('https://chatgpt.com/') } while (-not $x[0].blocked -and (Get-Date) -lt $t)
  if (-not $x[0].blocked) { throw 'chatgpt.com still opens 4 minutes after a 2-minute exception' }; 'opened during the exception, blocked after it ended'
}
foreach ($b in $browsers) {
  Check "$($b[0]) left open: newly blocked website (wikipedia.org) is blocked in the already-open browser - seconds from save" {
    $s = LiveEffect $b[1] 'https://www.wikipedia.org/' { $p = Policy; $p.rules += Rule 'web_domain' @{ domain = 'wikipedia.org' } 'block' 'Blocked website: wikipedia.org'; Apply $p } 'BLOCKED'
    if ([double]($s -split ' ')[0] -gt 30) { throw "took $s (over 30 s)" }; $s
  }
  Check "$($b[0]) left open: unblocked website opens again in the already-open browser - seconds from save" {
    $s = LiveEffect $b[1] 'https://www.wikipedia.org/' { $p = Policy; $p.rules = @($p.rules | Where-Object { -not ($_.target.domain -eq 'wikipedia.org') }); Apply $p } 'OPEN'
    if ([double]($s -split ' ')[0] -gt 30) { throw "took $s (over 30 s)" }; $s
  }
}
if ($browsers | Where-Object { $_[1] -eq 'chrome' }) {
  Check 'Chrome left open with TWO windows (wikipedia.org + example.com): after blocking wikipedia.org both pages come back (one window is fine), wikipedia shows the block page' {
    $s = ChromeRestart 'https://www.wikipedia.org/' { $p = Policy; $p.rules += Rule 'web_domain' @{ domain = 'wikipedia.org' } 'block' 'Blocked website: wikipedia.org'; Apply $p } 'BLOCKED' 30 'https://example.com/'
    $p = Policy; $p.rules = @($p.rules | Where-Object { -not ($_.target.domain -eq 'wikipedia.org') }); Apply $p | Out-Null; "$s (one window with both tabs is accepted, documented)"
  }
}
Check 'Audit mode: blocked categories open in the browser (recorded only)' {
  $p = Policy; $p.mode = 'audit'; Apply $p | Out-Null
  Expect $browsers[0][1] @() @('https://www.netflix.com/', 'https://chatgpt.com/')
}
foreach ($b in $browsers) {
  Check "$($b[0]) left open: switching Audit -> Enforce blocks netflix.com in the open browser - seconds from save" {
    $key = if (Test-Path "HKLM:\SOFTWARE\Policies\$(if ($b[1] -eq 'chrome') { 'Google\Chrome' } else { 'Microsoft\Edge' })\URLBlocklist") { 'block list present while in Audit' } else { 'no block list while in Audit' }
    $s = try { LiveEffect $b[1] 'https://www.netflix.com/' { $p = Policy; $p.mode = 'enforce'; Apply $p } 'BLOCKED' } catch { $err = "$_" }
    $p = Policy; $p.mode = 'audit'; Apply $p | Out-Null; Start-Sleep 3
    if ($err) { throw "$key; $err" }; if ([double]($s -split ' ')[0] -gt 30) { throw "$key; took $s (over 30 s)" }; "$key; $s"
  }
}
Check 'Back to Enforce' { $p = Policy; $p.mode = 'enforce'; "saved in $([math]::Round((Apply $p),1)) s" }
foreach ($b in $browsers) {
  Check "$($b[0]) left open: temporary exception for chatgpt.com opens it in the already-open browser - seconds from save" {
    LiveEffect $b[1] 'https://chatgpt.com/' { Ctl @('exception', 'add', '-category', 'web_category', '-domain', 'chatgpt.com', '-reason', 'QA live', '-minutes', '15') $creds } 'OPEN'
  }
}
# ------------------------------------------------------------------ blocked website visits in Security Events (0.1.15: web.blocked from the browsers' saved tabs)
function WebVisit($exe, [string[]]$args2, $proc, $want, [int]$limit) {
  # let a Chrome restart from the previous save finish first (the service closes and reopens Chrome ~4 s after a website save)
  if (-not $script:webSettled) { $script:webSettled = $true; Start-Sleep 20 }
  $bname = @{ chrome = 'Google Chrome'; msedge = 'Microsoft Edge'; firefox = 'Firefox' }[$proc]
  Get-Process $proc -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue; Start-Sleep 2
  if (-not $script:wtsType) { $script:wtsType = Add-Type -PassThru -Name Wts -Namespace Qa -MemberDefinition '[DllImport("kernel32.dll")] public static extern uint WTSGetActiveConsoleSessionId();' }
  $me = (Get-Process -Id $PID).SessionId; $con = [Qa.Wts]::WTSGetActiveConsoleSessionId(); $script:sessInfo = "runner session $me, console session $con"
  $t0 = Get-Date; Start-Process $exe -ArgumentList $args2 | Out-Null
  $e = $null; $sw = [Diagnostics.Stopwatch]::StartNew()
  while (-not $e -and $sw.Elapsed.TotalSeconds -lt $limit) { Start-Sleep 1; $e = @(NewEvents 'security' $t0 | Where-Object { $_.type -eq 'web.blocked' -and $_.detail.browser -eq $bname -and "$($_.detail | ConvertTo-Json -Compress)" -match $want }) | Select-Object -First 1 }
  $s = $sw.Elapsed.TotalSeconds; $script:titles = (@(Get-Process chrome, msedge, firefox, enforix-web -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle -or $_.ProcessName -eq 'enforix-web' } | ForEach-Object { "$($_.ProcessName)[s$($_.SessionId)] '$($_.MainWindowTitle)'" }) | Select-Object -Unique) -join ', '
  Get-Process $proc -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  if (-not $e) { $all = @(NewEvents 'security' $t0 | ForEach-Object { "$($_.type) $($_.detail | ConvertTo-Json -Compress)" }) -join '; '; $sf = @(Get-ChildItem "$env:LOCALAPPDATA\Google\Chrome\User Data\*\Sessions\Session_*", "$env:LOCALAPPDATA\Microsoft\Edge\User Data\*\Sessions\Session_*", "$env:APPDATA\Mozilla\Firefox\Profiles\*\sessionstore-backups\recovery.jsonlz4" -ErrorAction SilentlyContinue | Where-Object LastWriteTime -gt $t0 | ForEach-Object { "$($_.FullName.Replace($env:USERPROFILE,'~')) $($_.LastWriteTime.ToString('HH:mm:ss'))" }) -join ', '
    $fd = @(foreach ($f in Get-ChildItem "$env:LOCALAPPDATA\Google\Chrome\User Data\*\Sessions\Session_*", "$env:LOCALAPPDATA\Microsoft\Edge\User Data\*\Sessions\Session_*" -ErrorAction SilentlyContinue | Where-Object LastWriteTime -gt $t0) {
      $rd = try { $fs = [IO.File]::Open($f.FullName, 'Open', 'Read', 'ReadWrite'); $buf = New-Object byte[] $fs.Length; [void]$fs.Read($buf, 0, $buf.Length); $fs.Close(); $txt = [Text.Encoding]::ASCII.GetString($buf); "read ok $($buf.Length) bytes, netflix in file: $($txt -match 'netflix'), created $($f.CreationTime.ToString('HH:mm:ss'))" } catch { "read failed: $($_.Exception.Message)" }
      "$($f.Name): $rd" }) -join '; '
    $bl = Get-Item 'HKLM:\SOFTWARE\Policies\Google\Chrome\URLBlocklist' -ErrorAction SilentlyContinue; $nb = @(if ($bl) { $bl.Property | ForEach-Object { $bl.GetValue($_) } | Where-Object { $_ -match 'netflix' } }) -join ','
    $svc = (Get-Process enforix-service -ErrorAction SilentlyContinue).StartTime; $lg = ((Ctl @('logs', '-lines', '400')) -split "`n" | Where-Object { $_ -match 'website watcher|web\.seen|enforix-web|web\.' } | Select-Object -Last 10) -join ' / '
    throw "no $bname web.blocked event within $limit s (windows open at the end: $script:titles; $script:sessInfo; service started $($svc.ToString('HH:mm:ss')); Chrome list netflix entries: $nb; file check: $fd; app log: $lg; session files written since start: $(if ($sf) { $sf } else { 'none' }); security events since: $(if ($all) { $all } else { 'none' }))" }
  $e | Add-Member -NotePropertyName sess -NotePropertyValue $script:sessInfo -Force
  $lg = ((Ctl @('logs', '-lines', '400')) -split "`n" | Where-Object { $_ -match 'website watcher|web\.seen|enforix-web' } | Select-Object -Last 4) -join ' / '
  "entry after $([math]::Round($s,1)) s: $($e.detail | ConvertTo-Json -Compress) ($script:sessInfo; app log: $lg)"
}
$chromeExe = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe' -ErrorAction SilentlyContinue).'(default)'
$edgeExe = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe' -ErrorAction SilentlyContinue).'(default)'
$ffExe = @("$env:ProgramFiles\Mozilla Firefox\firefox.exe", "${env:ProgramFiles(x86)}\Mozilla Firefox\firefox.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
Check 'Security Events: blocked website visit in Chrome recorded as "Website blocked" (web.blocked)' { WebVisit $chromeExe @('--no-first-run', '--no-default-browser-check', 'https://www.netflix.com/') 'chrome' 'netflix' 45 }
Check 'Security Events: blocked website visit in Edge recorded as "Website blocked" (web.blocked)' { WebVisit $edgeExe @('--no-first-run', '--no-default-browser-check', 'https://www.netflix.com/') 'msedge' 'netflix' 45 }
Check 'Website helper runs hidden in the signed-in session from ProgramData\ENFORIX-web (users can only read and run it)' {
  $p = @(Get-Process enforix-web -ErrorAction SilentlyContinue); if (-not $p) { throw 'enforix-web.exe not running while websites are blocked' }
  $acl = (Get-Acl "$env:ProgramData\ENFORIX-web\enforix-web.exe").Access | Where-Object { $_.IdentityReference -match 'Users|Everyone|Authenticated' -and $_.FileSystemRights -match 'Write|Modify|FullControl' }
  if ($acl) { throw "users can change it: $($acl | ForEach-Object { "$($_.IdentityReference) $($_.FileSystemRights)" })" }
  $w = @(Get-Process -Id $p.Id | Where-Object { $_.MainWindowHandle -ne 0 }); "pid $($p.Id -join ',') in session $($p[0].SessionId); visible windows: $($w.Count); users read+run only"
}
Check 'Firefox: block list and private browsing policy written (WebsiteFilter, DisablePrivateBrowsing)' {
  $k = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox'; $i = Get-Item "$k\WebsiteFilter\Block" -ErrorAction SilentlyContinue
  $v = @(if ($i) { $i.Property | ForEach-Object { $i.GetValue($_) } }); $dp = (Get-ItemProperty $k -ErrorAction SilentlyContinue).DisablePrivateBrowsing
  if (-not ($v -match 'netflix')) { throw "WebsiteFilter\Block has no netflix entry ($($v.Count) entries)" }; if ($dp -ne 1) { throw "DisablePrivateBrowsing = '$dp'" }
  "$($v.Count) block entries; DisablePrivateBrowsing = 1"
}
Check 'Firefox: blocked website visit recorded as "Website blocked" (web.blocked)' { if (-not $ffExe) { throw 'Firefox not installed on this runner' }; WebVisit $ffExe @('-new-window', 'https://www.netflix.com/') 'firefox' 'netflix|not shown' 60 }
Check 'Brave: same block list written; Tor windows off' {
  $k = 'HKLM:\SOFTWARE\Policies\BraveSoftware\Brave'; $i = Get-Item "$k\URLBlocklist" -ErrorAction SilentlyContinue
  $v = @(if ($i) { $i.Property | ForEach-Object { $i.GetValue($_) } }); $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
  if (-not ($v -match 'netflix')) { throw "Brave URLBlocklist has no netflix entry ($($v.Count) entries)" }; if ($p.TorDisabled -ne 1) { throw "TorDisabled = '$($p.TorDisabled)'" }
  "$($v.Count) entries; TorDisabled = 1; IncognitoModeAvailability = $($p.IncognitoModeAvailability)"
}
Check 'Private windows switched off while websites are blocked (Chrome Incognito, Edge InPrivate)' {
  $c = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Google\Chrome' -ErrorAction SilentlyContinue).IncognitoModeAvailability
  $e = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' -ErrorAction SilentlyContinue).InPrivateModeAvailability
  if ($c -ne 1 -or $e -ne 1) { throw "Chrome IncognitoModeAvailability = '$c', Edge InPrivateModeAvailability = '$e'" }; 'Chrome 1, Edge 1'
}

# ------------------------------------------------------------------ bare website name (0.1.13)
Check 'Bare website name "youtube" saved as Blocked (expands to every ending), no console window' { NoConsole { $p = Policy; $p.rules += Rule 'web_domain' @{ domain = 'youtube' } 'block' 'Blocked website: youtube'; "saved in $([math]::Round((Apply $p),1)) s" } }
Check 'Bare name "youtube": Chrome/Edge block lists hold youtube.com, youtube.co.in, youtube.de and the other endings' {
  $bad = @(); foreach ($k in 'HKLM:\SOFTWARE\Policies\Google\Chrome\URLBlocklist', 'HKLM:\SOFTWARE\Policies\Microsoft\Edge\URLBlocklist') {
    $i = Get-Item $k -ErrorAction SilentlyContinue; $v = @(if ($i) { $i.Property | ForEach-Object { $i.GetValue($_) } }); $y = @($v | Where-Object { $_ -match '(^|[./])youtube\.' })
    foreach ($want in 'youtube.com', 'youtube.co.in', 'youtube.de') { if (-not ($y | Where-Object { $_ -match "(^|[./])$([regex]::Escape($want))(/|$)" })) { $bad += "$k has no $want" } }
    $last = "$($k.Split('\')[-2]): $($y.Count) youtube entries of $($v.Count)" }
  if ($bad) { throw ($bad -join '; ') }; $last
}
foreach ($b in $browsers) { Check "$($b[0]): bare name 'youtube' blocks youtube.com, m.youtube.com, youtube.co.in, youtube.de; example.com still opens" { Expect $b[1] @('https://www.youtube.com/', 'https://m.youtube.com/', 'https://www.youtube.co.in/', 'https://www.youtube.de/') @('https://example.com/') } }
Check 'Bare name "youtube" removed again' { $p = Policy; $p.rules = @($p.rules | Where-Object { -not ($_.category -eq 'web_domain' -and $_.target.domain -eq 'youtube') }); "saved in $([math]::Round((Apply $p),1)) s" }
# ------------------------------------------------------------------ emergency recovery with an end time (0.1.14)
Check 'Emergency recovery for 1 min 30 s: blocking stops at once, then comes back by itself' {
  $p = Policy; if ($p.mode -ne 'enforce') { $p.mode = 'enforce'; Apply $p | Out-Null }
  $t0 = Get-Date; Ctl @('recovery', 'enter', '-reason', 'QA timed recovery', '-for', '00:01:30') $creds | Out-Null
  $off = $null; $t = (Get-Date).AddSeconds(40); do { Start-Sleep 3; $x = Blocked $browsers[0][1] @('https://www.netflix.com/'); if (-not $x[0].blocked) { $off = ((Get-Date) - $t0).TotalSeconds } } while (-not $off -and (Get-Date) -lt $t)
  if (-not $off) { throw 'netflix.com still blocked 40 s after entering recovery' }
  $on = $null; $t = (Get-Date).AddSeconds(240); do { Start-Sleep 10; $x = Blocked $browsers[0][1] @('https://www.netflix.com/'); if ($x[0].blocked) { $on = ((Get-Date) - $t0).TotalSeconds } } while (-not $on -and (Get-Date) -lt $t)
  if (-not $on) { Ctl @('recovery', 'exit') $creds | Out-Null; throw "opened after $([int]$off) s but still open $([int]((Get-Date) - $t0).TotalSeconds) s after a 90 s recovery" }
  "unblocked after $([int]$off) s; blocked again by itself after $([int]$on) s (asked: 90 s)"
}
# ------------------------------------------------------------------ AnyDesk (real program)
$ad = "$env:USERPROFILE\Downloads\AnyDesk.exe"
$haveAD = $false; try { Invoke-WebRequest 'https://download.anydesk.com/AnyDesk.exe' -OutFile $ad -UseBasicParsing; $haveAD = (Get-Item $ad).Length -gt 1MB } catch { Write-Host "AnyDesk download failed: $_" }
function AdRunning { @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and (Split-Path $_.Path -Leaf) -match '^AnyDesk' }) }
function WaitGone([int]$s) { $sw = [Diagnostics.Stopwatch]::StartNew(); while ((AdRunning).Count -and $sw.Elapsed.TotalSeconds -lt $s) { Start-Sleep -Milliseconds 250 }; if ((AdRunning).Count) { -1 } else { [math]::Round($sw.Elapsed.TotalSeconds, 1) } }
if ($haveAD) {
  $v = (Get-Item $ad).VersionInfo
  Check 'AnyDesk (real download) cannot start while remote-access tools are blocked' {
    $t0 = Get-Date; try { Start-Process $ad -ErrorAction Stop | Out-Null } catch { $msg = "$_" }; Start-Sleep 1; $g = WaitGone 10
    if ($g -lt 0) { throw "AnyDesk $($v.ProductVersion) (product '$($v.ProductName)') is running 10 s after start" }
    $e = NewEvents 'security' $t0 | Where-Object { $_.type -match 'app' }
    "refused ($(if ($msg) { 'Windows refused to start it' } else { "ended after $g s" })); event: $(if ($e) { $e[0].type } else { 'NONE' })"
  }
  Check 'Renamed download "AnyDesk (1).exe" is blocked too' {
    $r = "$env:USERPROFILE\Downloads\AnyDesk (1).exe"; Copy-Item $ad $r -Force; try { Start-Process $r -ErrorAction Stop | Out-Null } catch { }; Start-Sleep 1; $g = WaitGone 10
    if ($g -lt 0) { throw 'renamed AnyDesk still running' }; 'blocked'
  }
  Check 'AnyDesk already running is ended within seconds of Block being saved, and the Security Events entry is written at once' {
    $p = Policy; $orig = $p | ConvertTo-Json -Depth 30
    $p.rules = @($p.rules | ForEach-Object { if ($_.category -eq 'remote_access_apps') { $_.action = 'allow' }; $_ }); Apply $p | Out-Null; Start-Sleep 3
    Start-Process $ad | Out-Null; Start-Sleep 8; if (-not (AdRunning).Count) { throw 'AnyDesk did not stay open when allowed' }
    $t0 = Get-Date; $s = Apply ($orig | ConvertFrom-Json); $g = WaitGone 20; if ($g -lt 0) { Get-Process AnyDesk* | Stop-Process -Force -ErrorAction SilentlyContinue; throw 'AnyDesk still running 20 s after Block was saved' }
    $sw = [Diagnostics.Stopwatch]::StartNew(); do { $e = NewEvents 'security' $t0 | Where-Object type -eq 'app.blocked'; if ($e) { break }; Start-Sleep -Milliseconds 500 } while ($sw.Elapsed.TotalSeconds -lt 10)
    if (-not $e) { throw "ended $g s after saving, but no Security Events entry within 10 s" }
    "saved in $([math]::Round($s,1)) s; ended $g s later; event after $([math]::Round($sw.Elapsed.TotalSeconds,1)) s"
  }
  Check 'Audit mode: AnyDesk keeps running and a "would block" entry is recorded' {
    $p = Policy; $p.mode = 'audit'; Apply $p | Out-Null; $t0 = Get-Date; Start-Process $ad | Out-Null; Start-Sleep 10
    $run = (AdRunning).Count; Get-Process AnyDesk* -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    $p = Policy; $p.mode = 'enforce'; Apply $p | Out-Null
    if (-not $run) { throw 'AnyDesk was stopped in Audit mode' }
    $e = NewEvents 'security' $t0 | Where-Object { $_.type -match 'app' }; if (-not $e) { throw 'kept running (correct) but nothing recorded' }; "running; recorded $($e[0].type)"
  } 'GAP'
} else { $results.Add([pscustomobject]@{ Check = 'AnyDesk tests'; Result = 'SKIP'; Seconds = 0; Detail = 'download failed' }) }

# ------------------------------------------------------------------ installer block for a standard user
Check 'Unauthorised software installation = Block: a standard Windows user cannot run an MSI (exit 1625)' {
  $p = Policy; $p.rules = @($p.rules | ForEach-Object { if ($_.category -eq 'app_installers') { $_.action = 'block' }; $_ }); Apply $p | Out-Null
  $pwU = 'Qa-Std-User-2026!'; New-LocalUser qastd -Password (ConvertTo-SecureString $pwU -AsPlainText -Force) -PasswordNeverExpires -ErrorAction SilentlyContinue | Out-Null
  $msiCopy = 'C:\Users\Public\qa-test.msi'; Copy-Item $Msi $msiCopy -Force
  $cred = [pscredential]::new("$env:COMPUTERNAME\qastd", (ConvertTo-SecureString $pwU -AsPlainText -Force))
  $pr = Start-Process msiexec.exe -ArgumentList '/i', $msiCopy, '/qn' -Credential $cred -Wait -PassThru -LoadUserProfile -WorkingDirectory 'C:\Users\Public'
  if ($pr.ExitCode -ne 1625) { throw "exit $($pr.ExitCode) (1625 = refused by policy)" }; 'refused by Windows Installer policy (1625)'
}

# ------------------------------------------------------------------ Audit Logs written at once
Check 'Audit Logs: policy change recorded within 3 s with the ENFORIX administrator' {
  $t0 = Get-Date; $p = Policy; $p.rules += Rule 'web_domain' @{ domain = 'qa-audit.example.com' } 'block'; Apply $p | Out-Null
  $sw = [Diagnostics.Stopwatch]::StartNew(); do { $e = NewEvents 'admin' $t0 | Where-Object type -eq 'policy.applied'; if ($e) { break }; Start-Sleep -Milliseconds 300 } while ($sw.Elapsed.TotalSeconds -lt 3)
  if (-not $e) { throw 'no policy.applied entry within 3 s' }; if ("$($e[0].actor)" -notmatch $user) { throw "by '$($e[0].actor)'" }; "$([math]::Round($sw.Elapsed.TotalSeconds,1)) s, by $($e[0].actor)"
}
Check 'Audit Logs: exception approval recorded' {
  $t0 = Get-Date; Ctl @('exception', 'add', '-category', 'web_category', '-domain', 'qa-exc.example.com', '-reason', 'QA', '-minutes', '15') $creds | Out-Null
  $e = NewEvents 'admin' $t0 | Where-Object type -eq 'exception.created'; if (-not $e) { throw 'not recorded' }; 'recorded'
}
Check 'Drift: a Windows setting removed behind ENFORIX is restored and recorded within 60 s (no restart)' {
  # wait for the last save's forced Group Policy refresh to finish (it rewrites every value), then make sure the delete sticks
  Start-Sleep 15; $k = 'HKLM:\SOFTWARE\Policies\Google\Chrome'; $t0 = Get-Date; $tries = 0
  do { $tries++; Remove-Item "$k\URLBlocklist" -Recurse -Force -ErrorAction SilentlyContinue } while ((Test-Path "$k\URLBlocklist") -and $tries -lt 5)
  if (Test-Path "$k\URLBlocklist") { throw 'could not delete URLBlocklist (rewritten at once 5 times)' }
  $sw = [Diagnostics.Stopwatch]::StartNew(); while (-not (Test-Path "$k\URLBlocklist") -and $sw.Elapsed.TotalSeconds -lt 60) { Start-Sleep 2 }
  $back = Test-Path "$k\URLBlocklist"; $e = @(NewEvents 'security' $t0) + @(NewEvents 'admin' $t0) | Where-Object type -match 'reconcil|drift'
  if (-not $back) { taskkill /F /IM enforix-service.exe | Out-Null; Start-Sleep 15; throw 'Chrome block list not restored within 60 s' }
  if (-not $e) { throw "restored after $([int]$sw.Elapsed.TotalSeconds) s but not recorded (delete tries: $tries)" }; "restored after $([int]$sw.Elapsed.TotalSeconds) s; $($e[0].type) (delete tries: $tries)"
}

# ------------------------------------------------------------------ tamper protection (0.1.15)
Check 'Opera and Vivaldi blocked as programs (rule the "Block Opera and Vivaldi" button adds)' {
  $p = Policy; foreach ($f in 'opera.exe', 'vivaldi.exe') { $p.rules += Rule 'app_execution' @{ path = $f } 'block' "Application: $f" }; Apply $p | Out-Null
  $d = "$env:TEMP\qa-opera"; New-Item -ItemType Directory -Force $d | Out-Null; Copy-Item "$env:SystemRoot\System32\PING.EXE" "$d\opera.exe" -Force; $t0 = Get-Date
  $x = $null; try { $x = Start-Process "$d\opera.exe" -ArgumentList '-n', '60', '127.0.0.1' -PassThru -WindowStyle Hidden -ErrorAction Stop } catch { $why = "Windows refused to start it" }
  if ($x) { Start-Sleep 6; if (-not $x.HasExited) { $x | Stop-Process -Force; throw 'a program named opera.exe is still running 6 s after start' }; $why = "ended $([math]::Round(($x.ExitTime - $x.StartTime).TotalSeconds,1)) s after start" }
  $e = NewEvents 'security' $t0 | Where-Object { $_.type -match '^app\.' } | Select-Object -First 1; "refused: $why; event: $(if ($e) { $e.type } else { 'none' })"
}
Check 'Windows administrator cannot stop, disable or delete the ENFORIX service (sc stop / config / delete, Restart-Service)' {
  $bad = @(); $o = @()
  foreach ($a in @(@('stop', 'ENFORIXService'), @('config', 'ENFORIXService', 'start=', 'disabled'), @('delete', 'ENFORIXService'))) { $r = (& sc.exe @a) -join ' '; $o += "sc $($a[0]): exit $LASTEXITCODE"; if ($LASTEXITCODE -eq 0) { $bad += "sc $($a[0]) worked: $r" } }
  try { Restart-Service ENFORIXService -Force -ErrorAction Stop; $bad += 'Restart-Service worked' } catch { $o += 'Restart-Service refused' }
  Start-Sleep 3; $s = Get-Service ENFORIXService -ErrorAction SilentlyContinue
  if (-not $s -or $s.Status -ne 'Running') { $bad += "service now: $(if ($s) { $s.Status } else { 'gone' })" }
  if ($bad) { throw ($bad -join '; ') }; $o -join '; '
}
Check 'Service killed (taskkill /F) comes back within 10 s and "stopped without a normal shutdown" is recorded' {
  $old = (Get-Process enforix-service).Id; $t0 = Get-Date; taskkill /F /IM enforix-service.exe | Out-Null
  $sw = [Diagnostics.Stopwatch]::StartNew(); $new = $null
  while (-not $new -and $sw.Elapsed.TotalSeconds -lt 30) { Start-Sleep -Milliseconds 500; $new = Get-Process enforix-service -ErrorAction SilentlyContinue | Where-Object Id -ne $old }
  if (-not $new) { throw 'not running again 30 s after taskkill' }; $back = $sw.Elapsed.TotalSeconds
  $t = (Get-Date).AddSeconds(60); while ((Get-Service ENFORIXService).Status -ne 'Running' -and (Get-Date) -lt $t) { Start-Sleep 1 }; Start-Sleep 5
  $e = $null; $t = (Get-Date).AddSeconds(30); while (-not $e -and (Get-Date) -lt $t) { $e = NewEvents 'security' $t0 | Where-Object type -eq 'service.unclean_stop'; if (-not $e) { Start-Sleep 2 } }
  if ($back -gt 10) { throw "back after $([math]::Round($back,1)) s (more than 10 s)" }; if (-not $e) { throw "back after $([math]::Round($back,1)) s but service.unclean_stop not recorded" }
  "back after $([math]::Round($back,1)) s; service.unclean_stop recorded"
}
Check 'Service start type changed to Disabled in the registry is put back within 10 s and recorded' {
  $k = 'HKLM:\SYSTEM\CurrentControlSet\Services\ENFORIXService'; $before = (Get-ItemProperty $k).Start; $t0 = Get-Date
  try { Set-ItemProperty $k Start 4 -ErrorAction Stop } catch { return "registry write refused for an administrator: $_" }
  $sw = [Diagnostics.Stopwatch]::StartNew(); while ((Get-ItemProperty $k).Start -eq 4 -and $sw.Elapsed.TotalSeconds -lt 30) { Start-Sleep -Milliseconds 500 }
  $now = (Get-ItemProperty $k).Start; $s = $sw.Elapsed.TotalSeconds
  $e = $null; $t = (Get-Date).AddSeconds(15); while (-not $e -and (Get-Date) -lt $t) { $e = NewEvents 'security' $t0 | Where-Object type -eq 'service.config_restored'; if (-not $e) { Start-Sleep 1 } }
  if ($now -eq 4) { Set-ItemProperty $k Start $before; throw 'still Disabled after 30 s' }; if ($s -gt 10) { throw "put back after $([math]::Round($s,1)) s" }
  if (-not $e) { throw "put back to $now after $([math]::Round($s,1)) s but service.config_restored not recorded" }
  "put back to $now after $([math]::Round($s,1)) s; service.config_restored recorded"
}
Check 'Watchdog scheduled task \ENFORIX\Watchdog present (runs as SYSTEM)' {
  $t = Get-ScheduledTask -TaskPath '\ENFORIX\' -TaskName Watchdog -ErrorAction SilentlyContinue; if (-not $t) { throw 'task missing' }
  "state $($t.State); runs as $($t.Principal.UserId)"
}

# ------------------------------------------------------------------ Quick check + Application log
Check 'Application log: no ERROR lines after normal use' { $l = Ctl @('logs', '-level', 'ERROR', '-lines', '50'); $n = @($l -split "`n" | Where-Object { $_ -match 'ERROR' }).Count; if ($n) { throw "$n ERROR lines: $((($l -split "`n") | Select-Object -Last 3) -join ' | ')" }; 'none' }


# ------------------------------------------------------------------ does ENFORIX slow the PC?
function Sample([int]$sec) {
  $c = (Get-Counter '\Processor(_Total)\% Processor Time' -ErrorAction SilentlyContinue).CounterSamples.CookedValue
  $p0 = Get-Process enforix-service; $t0 = $p0.TotalProcessorTime.TotalSeconds; Start-Sleep $sec; $p1 = Get-Process enforix-service
  [pscustomobject]@{ cpu = [math]::Round(($p1.TotalProcessorTime.TotalSeconds - $t0) / $sec / [Environment]::ProcessorCount * 100, 2); mem = [math]::Round($p1.WorkingSet64 / 1MB, 1); priv = [math]::Round($p1.PrivateMemorySize64 / 1MB, 1) }
}
Check 'Performance: ENFORIX service at idle (60 s) - CPU % of the PC and memory' { $x = Sample 60; Write-Host "PERF idle cpu=$($x.cpu)% mem=$($x.mem)MB"; if ($x.cpu -gt 2) { throw "CPU $($x.cpu)% at idle" }; "CPU $($x.cpu)% of all cores, memory $($x.mem) MB (private $($x.priv) MB), $([Environment]::ProcessorCount) cores" }
Check 'Performance: ENFORIX service while saving a policy (10 s window)' {
  $p0 = Get-Process enforix-service; $t0 = $p0.TotalProcessorTime.TotalSeconds; $sw = [Diagnostics.Stopwatch]::StartNew()
  $pol = Policy; $pol.rules += Rule 'web_domain' @{ domain = 'qa-perf.example.com' } 'block'; Apply $pol | Out-Null
  while ($sw.Elapsed.TotalSeconds -lt 10) { Start-Sleep -Milliseconds 200 }; $p1 = Get-Process enforix-service
  $cpu = [math]::Round(($p1.TotalProcessorTime.TotalSeconds - $t0) / 10 / [Environment]::ProcessorCount * 100, 2)
  "CPU $cpu% averaged over the 10 s after saving; memory $([math]::Round($p1.WorkingSet64/1MB,1)) MB"
}
Check 'Performance: desktop app open (memory incl. WebView2)' {
  $a = Start-Process 'C:\Program Files\ENFORIX\enforix-desktop.exe' -PassThru; Start-Sleep 20
  $wv = @(Get-Process msedgewebview2 -ErrorAction SilentlyContinue); $m = ((Get-Process -Id $a.Id).WorkingSet64 + ($wv | Measure-Object WorkingSet64 -Sum).Sum) / 1MB
  Stop-Process $a -Force -ErrorAction SilentlyContinue; $wv | Stop-Process -Force -ErrorAction SilentlyContinue
  "app + WebView2 $([math]::Round($m,0)) MB while open; nothing runs when closed"
}
# ------------------------------------------------------------------ desktop app (real WebView2 window)
& "$PSScriptRoot\..\firstrun.ps1" -Exe 'C:\Program Files\ENFORIX\enforix-desktop.exe' -User $user -Password $pw -Out $Out | Out-Null
Check 'Every page: no internal labels, raw errors or empty pages; no pop-ups while browsing' {
  $p, $port = StartApp; try { $c = QaUi @('crawl', $port, $Out) } finally { StopApp $p }
  $c | ConvertTo-Json -Depth 6 | Set-Content "$Out\ui-crawl.json"
  $bad = @($c.pages | Where-Object { $_.issues.Count }); $c.pages | ForEach-Object { Write-Host "UIPAGE $($_.page) [$($_.label)] $($_.chars) chars $($_.issues -join ' / ')" }
  if ($c.dialogs.Count) { throw "pop-ups: $($c.dialogs -join ' | ')" }
  if ($bad) { throw "$($bad.Count) of $(@($c.pages).Count) pages: $(($bad | ForEach-Object { "$($_.page): $($_.issues -join ', ')" }) -join ' || ')" }; "$(@($c.pages).Count) pages clean"
}
Check 'Routine changes in the app: one sign-in, no pop-ups, "Settings saved" each time' {
  $p, $port = StartApp; try { $c = QaUi @('change', $port, $user, $pw) } finally { StopApp $p }
  $c | ConvertTo-Json -Depth 6 | Set-Content "$Out\ui-change.json"; $bad = @()
  if ($c.signInPrompts -gt 1) { $bad += "asked to sign in $($c.signInPrompts) times" }
  if ($c.dialogs.Count) { $bad += "pop-ups: $($c.dialogs -join ' | ')" }
  foreach ($s in $c.steps) { if ($s.error -or -not $s.saved) { $bad += "$($s.name): $(if ($s.error) { $s.error } else { 'no Settings saved line' })" } }
  if ($bad) { throw ($bad -join '; ') }; "sign-ins: $($c.signInPrompts); $(($c.steps | ForEach-Object { "$($_.name) $([math]::Round($_.ms/1000,1)) s" }) -join ', ')"
}
Check 'Quick check (Help & Support): Enforce PC shows no problem; Audit mode is flagged' {
  $p, $port = StartApp; try { $e = QaUi @('quick', $port) } finally { StopApp $p }
  $pol = Policy; $pol.mode = 'audit'; Apply $pol | Out-Null
  $p, $port = StartApp; try { $a = QaUi @('quick', $port) } finally { StopApp $p }
  $pol = Policy; $pol.mode = 'enforce'; Apply $pol | Out-Null
  Write-Host "QUICK-ENFORCE $($e.text -replace '\s+',' ')"; Write-Host "QUICK-AUDIT $($a.text -replace '\s+',' ')"
  $bad = @(); if ($e.text -match 'Not working|not applied|problem|Fix it') { $bad += 'Enforce PC reported a problem' }
  if ($a.text -notmatch 'Audit') { $bad += 'Audit mode not flagged' }; if ($e.dialogs.Count + $a.dialogs.Count) { $bad += 'pop-ups' }
  if ($bad) { throw ($bad -join '; ') }; 'Enforce: clean; Audit: flagged'
}
if ($haveAD) {
  Check 'Security Events page open: a blocked AnyDesk appears without reloading (live)' {
    $p, $port = StartApp; $ready = "$Out\events-ready.txt"; Remove-Item $ready -ErrorAction SilentlyContinue
    $jo = "$Out\events-out.txt"; $je = "$Out\events-err.txt"
    $j = Start-Process node.exe -ArgumentList "`"$PSScriptRoot\qa-ui.mjs`"", 'events', $port, "`"$ready`"", 'AnyDesk', 45 -PassThru -WindowStyle Hidden -RedirectStandardOutput $jo -RedirectStandardError $je
    $t = (Get-Date).AddSeconds(40); while (-not (Test-Path $ready) -and (Get-Date) -lt $t) { Start-Sleep 1 }
    try { Start-Process $ad -ErrorAction Stop | Out-Null } catch { }; WaitGone 10 | Out-Null
    $j.WaitForExit(120000) | Out-Null; StopApp $p
    $r = (Get-Content $jo -ErrorAction SilentlyContinue | Select-Object -Last 1) | ConvertFrom-Json
    if (-not $r) { throw "no result from the page: $((Get-Content $je -Raw -ErrorAction SilentlyContinue) -replace '\s+',' ')" }
    if ($null -eq $r.seenAfterMs) { throw "not shown within 45 s without reloading (after reload: $($r.afterReload))" }
    if ($r.seenAfterMs -gt 5000) { throw "shown after $([math]::Round($r.seenAfterMs/1000,1)) s (over 5 s)" }; "shown after $([math]::Round($r.seenAfterMs/1000,1)) s"
  }
}

# ------------------------------------------------------------------ uninstall leaves no browser policy behind
Check 'Export, import, exception add, rollback, recovery enter/exit: no console window and no other new window' {
  NoConsole {
    $f = "$Out\qa.enfxpolicy"; $done = @()
    foreach ($step in @(@('export', @('export', $f)), @('exception', @('exception', 'add', '-category', 'web_domain', '-domain', 'example.org', '-reason', 'QA window check', '-minutes', '1')), @('rollback', @('rollback')), @('import', @('import', $f)), @('recovery enter', @('recovery', 'enter', '-reason', 'QA window check', '-for', '00:00:30')), @('recovery exit', @('recovery', 'exit')))) {
      $done += try { Ctl $step[1] $creds | Out-Null; "$($step[0]) ok" } catch { "$($step[0]) refused ($(("$_" -split "`n")[0].Substring(0, [math]::Min(80, ("$_" -split "`n")[0].Length))))" }; Start-Sleep 2
    }
    $p = Policy; if ($p.mode -ne 'enforce') { $p.mode = 'enforce'; Apply $p | Out-Null }
    $done -join ", "
  }
}
Check 'Sign-in with the recovery e-mail in other letter case and with spaces ("  QA@Example.COM ")' { Ctl @('uninstall-authorize') "  QA@Example.COM `n$pw`n" | Out-Null; 'accepted' }
Check 'Licence still usable after the 5-minute online checks (not REVOKED / RELEASED / TRANSFERRED, settings not locked)' { $l = Ctl @('licence', 'status') | ConvertFrom-Json; if ($l.state -match 'revoked|released|transferred|locked') { throw "licence $($l.state): $($l.reason) $($l.message)" }; "licence $($l.state)" }
Check 'Reinstall keeping data with a different admin name: earlier ENFORIX admin kept, new one refused, recorded as "ignored"; recovery left by uninstall ends; blocking back' {
  $p = Policy; if ($p.mode -ne 'enforce') { $p.mode = 'enforce'; Apply $p | Out-Null }
  Ctl @('uninstall-authorize') $creds | Out-Null
  $c = (Start-Process msiexec.exe -ArgumentList '/x', "`"$Msi`"", '/qn', '/l*v', "`"$Out\uninstall-keep.log`"" -Wait -PassThru).ExitCode
  if ($c -notin 0, 3010) { throw "uninstall (keep data) exit $c" }
  $t0 = Get-Date; $c = (Start-Process msiexec.exe -ArgumentList '/i', "`"$Msi`"", '/qn', '/l*v', "`"$Out\reinstall.log`"", 'ADMINUSER=otheradmin', 'ADMINEMAIL=other@example.com', 'ADMINPASSWORD=Other-Admin-Pass-2026' -Wait -PassThru).ExitCode
  if ($c -notin 0, 3010) { throw "reinstall exit $c" }
  $t = (Get-Date).AddSeconds(60); while ((Get-Service ENFORIXService).Status -ne 'Running') { if ((Get-Date) -gt $t) { throw 'service not running after reinstall' }; Start-Sleep 2 }; Start-Sleep 5
  $old = try { Ctl @('uninstall-authorize') $creds | Out-Null; 'earlier admin qaadmin signs in' } catch { throw "earlier admin refused after reinstall: $_" }
  $new = try { Ctl @('uninstall-authorize') "otheradmin`nOther-Admin-Pass-2026`n" | Out-Null; 'ACCEPTED' } catch { 'refused' }
  if ($new -eq 'ACCEPTED') { throw 'the new installer admin also works (two admins)' }
  $e = @(NewEvents 'admin' $t0 | Where-Object { $_.type -eq 'admin.created' })
  $ig = $e | Where-Object { "$($_.outcome) $($_ | ConvertTo-Json -Compress -Depth 5)" -match 'ignored|refused|not used|unused' }
  if (-not $ig) { throw "$old; new admin $new; no admin.created 'ignored' entry (admin.created entries: $($e.Count))" }
  $p = Policy; $b = Blocked $browsers[0][1] @('https://www.netflix.com/'); if (-not $b[0].blocked) { throw "$old; policy $($p.name) ($($p.mode)) but netflix.com opens after reinstall (recovery left over from uninstall?)" }
  "$old; otheradmin $new; recorded admin.created ignored; policy kept: $($p.name) ($($p.mode)); blocking active again"
}
Check 'Diagnostics zip created without a console window' { NoConsole { New-Item -ItemType Directory -Force "$Out\diag" | Out-Null; Ctl @('diagnostics', '-out', "$Out\diag") | Out-Null; $z = Get-ChildItem "$Out\diag" -Filter 'ENFORIX-diagnostics-*.zip' | Select-Object -First 1; if (-not $z) { throw 'no zip' }; "$([int]($z.Length/1KB)) KB" } }
$script:uninstConsole = $null
Check 'Uninstall with the administrator: no Chrome/Edge policy left (registry, Local Group Policy) after a Group Policy refresh' {
  Ctl @('uninstall-authorize') $creds | Out-Null
  $c = $null; $script:uninstConsole = try { NoConsole { $script:uc = (Start-Process msiexec.exe -ArgumentList '/x', "`"$Msi`"", '/qn', 'REMOVEDATA=1', '/l*v', "`"$Out\uninstall.log`"" -Wait -PassThru).ExitCode; "msiexec exit $script:uc" } } catch { "FAIL $_" }; $c = $script:uc
  if ($c -notin 0, 3010) { throw "msiexec exit $c" }
  gpupdate /target:computer /force | Out-Null; Start-Sleep 5
  $left = @(); foreach ($k in 'HKLM:\SOFTWARE\Policies\Google\Chrome', 'HKLM:\SOFTWARE\Policies\Microsoft\Edge') { $now = KeyDump $k; if ($now -ne $preKeys[$k]) { $left += "$k after uninstall: $now | before install: $($preKeys[$k])" } }
  $rp = "$env:SystemRoot\System32\GroupPolicy\Machine\Registry.pol"
  if (Test-Path $rp) { $t = [Text.Encoding]::Unicode.GetString([IO.File]::ReadAllBytes($rp)); if ($t -match 'Google\\Chrome|Microsoft\\Edge') { $left += 'Registry.pol still has Chrome/Edge records' } }
  if ($left) { throw ($left -join ' ;; ') }; "same as before install (Chrome: $($preKeys['HKLM:\SOFTWARE\Policies\Google\Chrome']); Edge: $($preKeys['HKLM:\SOFTWARE\Policies\Microsoft\Edge']))"
}
Check 'Uninstall removes the Watchdog task, the Firefox/Brave website lists and the website helper (ProgramData\ENFORIX-web, enforix-web.exe)' {
  $left = @(); if (Get-ScheduledTask -TaskPath '\ENFORIX\' -TaskName Watchdog -ErrorAction SilentlyContinue) { $left += 'Watchdog task' }
  foreach ($k in 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\WebsiteFilter', 'HKLM:\SOFTWARE\Policies\BraveSoftware\Brave\URLBlocklist') { if (Test-Path $k) { $left += $k } }
  if (Get-Service ENFORIXService -ErrorAction SilentlyContinue) { $left += 'service' }
  if (Test-Path "$env:ProgramData\ENFORIX-web") { $left += "$env:ProgramData\ENFORIX-web" }; if (Get-Process enforix-web -ErrorAction SilentlyContinue) { $left += 'enforix-web.exe running' }
  if ($left) { throw "left behind: $($left -join ', ')" }; 'nothing left'
}
Check 'Uninstall shows no console window' { if (-not $script:uninstConsole) { throw 'uninstall did not run' }; if ($script:uninstConsole -like 'FAIL*') { throw $script:uninstConsole.Substring(5) }; $script:uninstConsole }
# ------------------------------------------------------------------ report
$results | Format-Table -AutoSize -Wrap | Out-String -Width 300 | Write-Host
$results | ConvertTo-Json -Depth 4 | Set-Content "$Out\qa-results.json"
$by = $results | Group-Object Result | ForEach-Object { "$($_.Name)=$($_.Count)" }; Write-Host "QA TOTALS $($by -join ' ')"
if ($env:GITHUB_STEP_SUMMARY) {
  "## ENFORIX independent QA ($((Get-CimInstance Win32_OperatingSystem).Caption))`n`n$($by -join ', ')`n`n| Check | Result | s | Detail |`n|---|---|---|---|" | Out-File $env:GITHUB_STEP_SUMMARY -Append
  $results | ForEach-Object { "| $($_.Check) | $($_.Result) | $($_.Seconds) | $(($_.Detail -replace '\|','/' -replace "`r?`n",' ').Substring(0,[math]::Min(400,$_.Detail.Length))) |" } | Out-File $env:GITHUB_STEP_SUMMARY -Append
}
Get-ChildItem "$Out\ui-*.png" -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "EVIDENCE $($_.Name) $([Convert]::ToBase64String([IO.File]::ReadAllBytes($_.FullName)))" }
if ($results.Result -contains 'FAIL') { exit 1 }

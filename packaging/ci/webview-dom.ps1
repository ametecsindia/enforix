# Starts an ENFORIX desktop exe with WebView2 remote debugging on a loopback port, then reads
# what is actually inside the window over the DevTools protocol: menu items, page text, script
# errors, and a JPEG screenshot (printed as base64 between markers so it can be recovered from
# the job log). CI only; never on customer PCs.
param([Parameter(Mandatory)][string]$Exe, [Parameter(Mandatory)][string]$Label, [string]$Out = "$PWD", [int]$Wait = 40)
$ErrorActionPreference = 'Stop'
$port = Get-Random -Minimum 20000 -Maximum 40000
$env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS = "--remote-debugging-port=$port"
$p = Start-Process $Exe -PassThru
$env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS = ''
$target = $null; $deadline = (Get-Date).AddSeconds(30)
while (-not $target -and (Get-Date) -lt $deadline) {
  Start-Sleep 2
  try { $target = @(Invoke-RestMethod "http://127.0.0.1:$port/json/list" | Where-Object type -eq 'page')[0] } catch { }
}
if (-not $target) { if (-not $p.HasExited) { Stop-Process $p -Force }; throw "$Label`: no WebView2 page found on the debugging port (exited=$($p.HasExited))" }
Start-Sleep $Wait   # let the page start, talk to the service and draw
$ws = [System.Net.WebSockets.ClientWebSocket]::new(); $ct = [Threading.CancellationToken]::None
$ws.ConnectAsync([Uri]$target.webSocketDebuggerUrl, $ct).Wait()
$script:id = 0
function Cdp($method, $params) {
  $script:id++; $msg = @{ id = $script:id; method = $method; params = $params } | ConvertTo-Json -Depth 10 -Compress
  $b = [Text.Encoding]::UTF8.GetBytes($msg); $ws.SendAsync([ArraySegment[byte]]$b, 'Text', $true, $ct).Wait()
  while ($true) {
    $sb = [Text.StringBuilder]::new(); $buf = New-Object byte[] 1048576
    do { $r = $ws.ReceiveAsync([ArraySegment[byte]]$buf, $ct).Result; [void]$sb.Append([Text.Encoding]::UTF8.GetString($buf, 0, $r.Count)) } while (-not $r.EndOfMessage)
    $j = $sb.ToString() | ConvertFrom-Json; if ($j.id -eq $script:id) { return $j }
  }
}
$expr = "JSON.stringify({url:location.href.replace(/k=[0-9a-f]+/,'k=***'),nav:document.querySelectorAll('nav a').length,navText:[...document.querySelectorAll('nav a')].map(a=>a.textContent).join('|'),main:(document.querySelector('main')||document.body).innerText.slice(0,400),errors:window.__booterr||null,scriptsRan:typeof window.ENFX})"
$r = Cdp 'Runtime.evaluate' @{ expression = $expr; returnByValue = $true }
$state = if ($r.result.result.value) { $r.result.result.value | ConvertFrom-Json } else { [pscustomobject]@{ error = ($r | ConvertTo-Json -Depth 6 -Compress) } }
$shot = Cdp 'Page.captureScreenshot' @{ format = 'jpeg'; quality = 45 }
if ($shot.result.data) { [IO.File]::WriteAllBytes("$Out\$Label.jpg", [Convert]::FromBase64String($shot.result.data)); Write-Host "=====SCREENSHOT $Label BEGIN====="; $d = $shot.result.data; for ($i = 0; $i -lt $d.Length; $i += 4000) { Write-Host $d.Substring($i, [math]::Min(4000, $d.Length - $i)) }; Write-Host "=====SCREENSHOT $Label END=====" }
$ws.Dispose(); if (-not $p.HasExited) { Stop-Process $p -Force }
Write-Host "DOMSTATE $Label $($state | ConvertTo-Json -Compress -Depth 4)"
$state

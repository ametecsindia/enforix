# CI only: runs the installed desktop app with the first-run self-test (desktop/ui/selftest.js),
# which clicks through sign-in, the recovery key dialog and all setup wizard steps in the real
# WebView2 window. Prints desktop.log self-test lines and a screen capture (base64 JPEG) of the end state.
param([Parameter(Mandatory)][string]$Exe, [Parameter(Mandatory)][string]$User, [Parameter(Mandatory)][string]$Password, [string]$Out = "$PWD", [int]$Timeout = 480)
$ErrorActionPreference = 'Stop'
$dlog = "$env:LOCALAPPDATA\ENFORIX\desktop.log"; Remove-Item $dlog -ErrorAction SilentlyContinue
$env:ENFX_DESKTOP_SELFTEST_USER = $User; $env:ENFX_DESKTOP_SELFTEST_PASSWORD = $Password
$p = Start-Process $Exe -PassThru
$env:ENFX_DESKTOP_SELFTEST_USER = ''; $env:ENFX_DESKTOP_SELFTEST_PASSWORD = ''
$deadline = (Get-Date).AddSeconds($Timeout); $end = $null
while (-not $end -and (Get-Date) -lt $deadline -and -not $p.HasExited) {
  Start-Sleep 3; if (Test-Path $dlog) { $end = Get-Content $dlog | Select-String 'page selftest: (PASS|FAIL):' | Select-Object -Last 1 }
}
Start-Sleep 3
try {
  Add-Type -AssemblyName System.Windows.Forms, System.Drawing
  $bd = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds; $bmp = New-Object System.Drawing.Bitmap $bd.Width, $bd.Height
  [System.Drawing.Graphics]::FromImage($bmp).CopyFromScreen($bd.Location, [System.Drawing.Point]::Empty, $bd.Size)
  $enc = [System.Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | Where-Object MimeType -eq 'image/jpeg'
  $ep = New-Object System.Drawing.Imaging.EncoderParameters 1; $ep.Param[0] = New-Object System.Drawing.Imaging.EncoderParameter ([System.Drawing.Imaging.Encoder]::Quality), 50L
  $ms = New-Object IO.MemoryStream; $bmp.Save($ms, $enc, $ep); $d = [Convert]::ToBase64String($ms.ToArray())
  Write-Host "=====SCREEN firstrun-end BEGIN====="; for ($i = 0; $i -lt $d.Length; $i += 4000) { Write-Host $d.Substring($i, [math]::Min(4000, $d.Length - $i)) }; Write-Host "=====SCREEN firstrun-end END====="
} catch { Write-Host "screen capture failed: $_" }
if (-not $p.HasExited) { Stop-Process $p -Force }; Start-Sleep 2
Get-Process msedgewebview2 -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
$lines = if (Test-Path $dlog) { Get-Content $dlog | Select-String 'page selftest|page jserr|CSP violation' | ForEach-Object { $_.Line } } else { @() }
$lines | ForEach-Object { Write-Host "FIRSTRUN $_" }
[pscustomobject]@{ result = if ($end) { "$end" } else { 'no result (timeout or window closed)' }; lines = $lines }

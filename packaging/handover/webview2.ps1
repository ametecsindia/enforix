#Requires -RunAsAdministrator
# Installs the Microsoft Edge WebView2 Runtime, which the ENFORIX window needs.
# Windows 11 already has it; most Windows 10 PCs get it with Microsoft Edge.
# Run once in an administrator PowerShell only if the ENFORIX window does not open.
$ErrorActionPreference = 'Stop'
$src = $PSScriptRoot
# Microsoft Edge WebView2 Runtime (ships with Windows 11; most Windows 10 PCs have it via Edge updates)
function Test-WebView2 {
  foreach ($k in 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}',
                 'HKLM:\SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}') {
    $v = (Get-ItemProperty $k -Name pv -ErrorAction SilentlyContinue).pv
    if ($v -and $v -ne '0.0.0.0') { return $true }
  }
  return $false
}
try {
  if (-not (Test-WebView2)) {
    $boot = Join-Path $src 'MicrosoftEdgeWebview2Setup.exe'
    if (-not (Test-Path $boot)) {
      Write-Host 'Downloading the Microsoft WebView2 Runtime bootstrapper from Microsoft...'
      $boot = Join-Path $env:TEMP 'MicrosoftEdgeWebview2Setup.exe'
      [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
      Invoke-WebRequest -UseBasicParsing 'https://go.microsoft.com/fwlink/p/?LinkId=2124703' -OutFile $boot
    }
    $sig = Get-AuthenticodeSignature $boot
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw 'WebView2 bootstrapper signature is not a valid Microsoft signature; not running it.' }
    Start-Process $boot -ArgumentList '/silent', '/install' -Wait
    if (-not (Test-WebView2)) { Write-Warning 'WebView2 Runtime still not detected; the ENFORIX window may not open until it is installed.' }
  }
} catch {
  Write-Warning "WebView2 Runtime could not be installed ($($_.Exception.Message)). ENFORIX protection and enforixctl still work; the ENFORIX window needs WebView2."
}
if (Test-WebView2) { Write-Host 'WebView2 Runtime is installed.' }

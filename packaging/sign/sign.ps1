# Authenticode-signs ENFORIX files with the Ametecs code-signing certificate (USB token, cloud
# signing KSP, or an imported .pfx: anything that shows up in the Windows certificate store).
# Run it on the PC where the certificate is (token plugged in). It never asks for or stores a PIN:
# the token's own window asks for it.
#
#   .\sign.ps1 -Path C:\ENFORIX-sign\0.1.15                 # every .exe / .dll / .msi in the folder
#   .\sign.ps1 -Path a.exe, b.msi -Thumbprint 0123ABCD...    # pick the certificate explicitly
#
# Certificate: -Thumbprint, else $env:ENFX_SIGN_THUMBPRINT, else the one valid code-signing
# certificate whose subject contains "Ametecs". Files already signed by that certificate are skipped,
# so running it twice is harmless. Every file is checked afterwards (signtool verify /pa /all + a
# timestamp must be present); SIGNED.txt next to the files lists what was signed.
param(
  [Parameter(Mandatory)] [string[]] $Path,
  [string] $Thumbprint = $env:ENFX_SIGN_THUMBPRINT,
  [string] $Subject = 'Ametecs',
  [string] $Description = 'ENFORIX',
  [string] $Url = 'https://enforix.in'
)
$ErrorActionPreference = 'Stop'

function Fail($m) { Write-Host "ERROR: $m" -ForegroundColor Red; exit 1 }

# signtool: PATH first, else the newest x64 one from the Windows SDK.
$signtool = (Get-Command signtool.exe -ErrorAction SilentlyContinue).Source
if (-not $signtool) {
  $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
    Sort-Object { [version]($_.Directory.Parent.Name -replace '[^\d.]', '') } | Select-Object -Last 1 -ExpandProperty FullName
}
if (-not $signtool) { Fail 'signtool.exe not found. Install the Windows SDK and tick only "Windows SDK Signing Tools for Desktop Apps": https://developer.microsoft.com/windows/downloads/windows-sdk/' }

# Certificate.
$certs = @(Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -CodeSigningCert -ErrorAction SilentlyContinue |
  Where-Object { $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) -and $_.NotBefore -lt (Get-Date) })
if ($Thumbprint) {
  $Thumbprint = ($Thumbprint -replace '[^0-9A-Fa-f]', '').ToUpper()
  $cert = $certs | Where-Object Thumbprint -eq $Thumbprint | Select-Object -First 1
  if (-not $cert) { Fail "No valid code-signing certificate with thumbprint $Thumbprint. Is the token plugged in and its software (e.g. SafeNet Authentication Client) running?" }
} else {
  $match = @($certs | Where-Object { $_.Subject -like "*$Subject*" } | Sort-Object Thumbprint -Unique)
  if ($match.Count -ne 1) {
    Write-Host "Code-signing certificates found on this PC:"
    $certs | Sort-Object Thumbprint -Unique | ForEach-Object { Write-Host "  $($_.Thumbprint)  $($_.Subject)  valid to $($_.NotAfter.ToString('dd MMM yyyy'))" }
    Fail "Expected exactly one valid certificate containing '$Subject', found $($match.Count). Run again with -Thumbprint <one of the above>."
  }
  $cert = $match[0]
}
Write-Host "Certificate: $($cert.Subject)"
Write-Host "  thumbprint $($cert.Thumbprint), valid to $($cert.NotAfter.ToString('dd MMM yyyy'))"

# Files.
$files = foreach ($p in $Path) {
  if (Test-Path $p -PathType Container) { Get-ChildItem $p -File -Include *.exe, *.dll, *.msi -Recurse }
  elseif (Test-Path $p -PathType Leaf) { Get-Item $p }
  else { Fail "Not found: $p" }
}
$files = @($files | Sort-Object FullName -Unique)
if (-not $files) { Fail 'No .exe, .dll or .msi files to sign.' }
$todo = @($files | Where-Object {
  $s = Get-AuthenticodeSignature $_.FullName
  -not ($s.Status -eq 'Valid' -and $s.SignerCertificate.Thumbprint -eq $cert.Thumbprint -and $s.TimeStamperCertificate)
})
Write-Host "$($files.Count) file(s), $($todo.Count) to sign."

# Sign all files in one call (one PIN prompt). RFC 3161 timestamp, SHA-256 file and timestamp digests:
# the signature stays valid after the certificate expires. Try the next timestamp server if one is down.
if ($todo) {
  $ok = $false
  foreach ($ts in 'http://timestamp.digicert.com', 'http://timestamp.sectigo.com', 'http://timestamp.globalsign.com/tsa/r6advanced1') {
    & $signtool sign /sha1 $cert.Thumbprint /fd sha256 /tr $ts /td sha256 /d $Description /du $Url @($todo.FullName)
    if ($LASTEXITCODE -eq 0) { $ok = $true; break }
    Write-Host "Signing with timestamp server $ts failed (exit $LASTEXITCODE); trying the next one." -ForegroundColor Yellow
  }
  if (-not $ok) { Fail 'Signing failed. Is the token plugged in, and was the PIN entered?' }
}

# Verify every file, not only the ones signed now.
$bad = 0; $report = @()
foreach ($f in $files) {
  & $signtool verify /pa /all /q $f.FullName | Out-Null
  $s = Get-AuthenticodeSignature $f.FullName
  $good = $LASTEXITCODE -eq 0 -and $s.Status -eq 'Valid' -and $s.SignerCertificate.Thumbprint -eq $cert.Thumbprint -and $s.TimeStamperCertificate
  if (-not $good) { $bad++; Write-Host "NOT OK  $($f.Name): $($s.Status) $($s.StatusMessage)" -ForegroundColor Red }
  else { Write-Host "OK      $($f.Name)" -ForegroundColor Green }
  $report += '{0}  {1}  {2}' -f (Get-FileHash $f.FullName -Algorithm SHA256).Hash.ToLower(), $(if ($good) { 'signed' } else { 'NOT-SIGNED' }), $f.Name
}
$dir = Split-Path $files[0].FullName
@("Signed $(Get-Date -Format 'yyyy-MM-dd HH:mm zzz') by $($cert.Subject)", "Certificate thumbprint $($cert.Thumbprint)", '') + $report |
  Set-Content -Encoding UTF8 (Join-Path $dir 'SIGNED.txt')
if ($bad) { Fail "$bad file(s) failed verification." }
Write-Host "All $($files.Count) file(s) signed and verified. Details: $(Join-Path $dir 'SIGNED.txt')" -ForegroundColor Green

#Requires -RunAsAdministrator
# Removes ENFORIX's own policy values first (emergency recovery), then the
# service and program files. Evidence in C:\ProgramData\ENFORIX is kept unless -RemoveData.
param([switch]$RemoveData)
$dst = Join-Path $env:ProgramFiles 'ENFORIX'
if (Get-Service ENFORIXService -ErrorAction SilentlyContinue) {
  & "$dst\enforixctl.exe" recovery enter -reason 'uninstall'
  if ($LASTEXITCODE -ne 0) { throw 'Could not remove ENFORIX policy values; uninstall stopped so no restriction is left orphaned.' }
  Stop-Service ENFORIXService -ErrorAction SilentlyContinue
  sc.exe delete ENFORIXService | Out-Null
}
Remove-Item (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\ENFORIX.lnk') -ErrorAction SilentlyContinue
Remove-Item $dst -Recurse -Force -ErrorAction SilentlyContinue
if ($RemoveData) { Remove-Item (Join-Path $env:ProgramData 'ENFORIX') -Recurse -Force -ErrorAction SilentlyContinue }
Write-Host 'ENFORIX removed.'

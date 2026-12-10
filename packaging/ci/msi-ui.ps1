# Drives the ENFORIX MSI's own dialogs (full UI, as a person would) on a CI VM.
#   -Mode upgrade : ENFORIX is installed: Welcome -> Licence -> Install (no administrator page).
#   -Mode fresh   : ENFORIX is not installed: Licence -> Next shows the administrator page; then cancel.
# Screenshots of each page go to -Out. Runs in Windows PowerShell 5.1 (UI Automation).
param([Parameter(Mandatory)][string]$Msi, [Parameter(Mandatory)][ValidateSet('upgrade', 'fresh')][string]$Mode, [string]$Out = "$PWD")
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms, System.Drawing
$AE = [Windows.Automation.AutomationElement]
New-Item -ItemType Directory -Force $Out | Out-Null

function Shot([string]$name) {
  $b = [Windows.Forms.Screen]::PrimaryScreen.Bounds
  $bmp = New-Object Drawing.Bitmap $b.Width, $b.Height
  $g = [Drawing.Graphics]::FromImage($bmp); $g.CopyFromScreen($b.Location, [Drawing.Point]::Empty, $b.Size)
  $bmp.Save("$Out\msi-$Mode-$name.png", [Drawing.Imaging.ImageFormat]::Png); $g.Dispose(); $bmp.Dispose()
}
# Visible element whose name matches this -like pattern in any "ENFORIX Setup" window, or $null.
function Visible([string]$name) {
  $wins = $AE::RootElement.FindAll([Windows.Automation.TreeScope]::Children, (New-Object Windows.Automation.PropertyCondition($AE::NameProperty, 'ENFORIX Setup')))
  foreach ($w in $wins) {
    foreach ($el in $w.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition)) {
      if ($el.Current.Name -like $name -and -not $el.Current.IsOffscreen) { return $el }
    }
  }
  $null
}
function WaitFor([string]$name, [int]$sec = 60, [string]$never = '') {
  $d = (Get-Date).AddSeconds($sec)
  while ((Get-Date) -lt $d) {
    if ($never -and (Visible $never)) { Shot 'unexpected'; throw "the page with '$never' appeared" }
    $el = Visible $name; if ($el -and $el.Current.IsEnabled) { return $el }
    Start-Sleep -Milliseconds 400
  }
  Shot "timeout"; throw "'$name' did not appear within $sec s"
}
function Press($el) { $el.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke() }
function Tick($el) { $t = $el.GetCurrentPattern([Windows.Automation.TogglePattern]::Pattern); if ($t.Current.ToggleState -ne 'On') { $t.Toggle() } }
function Untick($el) { $t = $el.GetCurrentPattern([Windows.Automation.TogglePattern]::Pattern); if ($t.Current.ToggleState -eq 'On') { $t.Toggle() } }

$p = Start-Process msiexec.exe -ArgumentList '/i', "`"$Msi`"", '/l*v', "`"$Out\msi-ui-$Mode.log`"" -PassThru
try {
  Press (WaitFor 'Next' 90); Start-Sleep 1; Shot '1-welcome-done'
  Tick (WaitFor 'I accept the terms of the ENFORIX licence agreement')
  if ($Mode -eq 'upgrade') {
    $install = WaitFor 'Install' 10
    if (Visible 'Next') { throw "licence page still shows Next (would lead to the administrator page)" }
    if (-not (Visible '*already set up on this PC*')) { throw 'keep-administrator note not shown' }
    Shot '2-licence'
    Press $install
    $finish = WaitFor 'Finish' 300 'Recovery e-mail:'
    $open = Visible 'Open ENFORIX now'; if ($open) { Untick $open }
    Shot '3-finish'; Press $finish
  } else {
    Shot '2-licence'
    if (Visible 'Install') { throw 'fresh install: licence page shows Install instead of Next' }
    Press (WaitFor 'Next' 10)
    WaitFor 'Recovery e-mail:' 30 | Out-Null; Shot '3-administrator'
    Press (WaitFor 'Cancel' 10); Press (WaitFor 'Yes' 15); Press (WaitFor 'Finish' 30)
  }
  if (-not $p.WaitForExit(120000)) { throw 'msiexec did not exit' }
  $want = if ($Mode -eq 'upgrade') { 0 } else { 1602 }
  if ($p.ExitCode -ne $want) { throw "msiexec exit $($p.ExitCode), expected $want" }
  "msiexec exit $($p.ExitCode)"
} catch {
  if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
  Write-Output "FAILED: $($_.Exception.Message)"; exit 1
}

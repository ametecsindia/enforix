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
  $w = $AE::RootElement.FindFirst([Windows.Automation.TreeScope]::Children, (New-Object Windows.Automation.PropertyCondition($AE::NameProperty, 'ENFORIX Setup')))
  if ($w) { $r = $w.Current.BoundingRectangle; if ($r.Width -gt 50) { $b = New-Object Drawing.Rectangle ([int]$r.X), ([int]$r.Y), ([int]$r.Width), ([int]$r.Height) } }
  $bmp = New-Object Drawing.Bitmap $b.Width, $b.Height
  $g = [Drawing.Graphics]::FromImage($bmp); $g.CopyFromScreen($b.Location, [Drawing.Point]::Empty, $b.Size)
  $bmp.Save("$Out\msi-$Mode-$name.png", [Drawing.Imaging.ImageFormat]::Png); $g.Dispose(); $bmp.Dispose()
}
# Visible element whose name matches this -like pattern in any "ENFORIX Setup" window, or $null.
function Visible([string]$name) {
  $wins = $AE::RootElement.FindAll([Windows.Automation.TreeScope]::Children, (New-Object Windows.Automation.PropertyCondition($AE::NameProperty, 'ENFORIX Setup')))
  foreach ($w in $wins) {
    foreach ($el in $w.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition)) {
      if ($el.Current.Name -like $name -and -not $el.Current.IsOffscreen -and $el.Current.ControlType -ne [Windows.Automation.ControlType]::TitleBar) { return $el }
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
  Shot "timeout"; Dump | Out-File "$Out\msi-ui-$Mode-elements.txt"; throw "'$name' did not appear within $sec s"
}
Add-Type -Namespace W -Name M -MemberDefinition '[DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y); [DllImport("user32.dll")] public static extern void mouse_event(int f, int x, int y, int d, int e); [DllImport("user32.dll")] public static extern bool SetForegroundWindow(System.IntPtr h);'
# Real mouse click in the middle of the element (MSI's Win32 controls do not always offer UIA patterns).
function Click($el) {
  $h = $el; while ($h -and $h.Current.NativeWindowHandle -eq 0) { $h = [Windows.Automation.TreeWalker]::ControlViewWalker.GetParent($h) }
  try { $top = [Windows.Automation.TreeWalker]::ControlViewWalker.GetParent($el); while ($top -and [Windows.Automation.TreeWalker]::ControlViewWalker.GetParent($top) -ne $AE::RootElement) { $top = [Windows.Automation.TreeWalker]::ControlViewWalker.GetParent($top) }; if ($top) { [W.M]::SetForegroundWindow([IntPtr]$top.Current.NativeWindowHandle) | Out-Null } } catch {}
  $r = $el.Current.BoundingRectangle; [W.M]::SetCursorPos([int]($r.X + $r.Width / 2), [int]($r.Y + $r.Height / 2)) | Out-Null
  Start-Sleep -Milliseconds 150; [W.M]::mouse_event(2, 0, 0, 0, 0); [W.M]::mouse_event(4, 0, 0, 0, 0); Start-Sleep -Milliseconds 300
}
function Press($el) { $o = $null; if ($el.TryGetCurrentPattern([Windows.Automation.InvokePattern]::Pattern, [ref]$o)) { $o.Invoke() } else { Click $el } }
function State($el) { $o = $null; if ($el.TryGetCurrentPattern([Windows.Automation.TogglePattern]::Pattern, [ref]$o)) { "$($o.Current.ToggleState)" } else { '?' } }
function Tick($el) { if ((State $el) -ne 'On') { Click $el }; if ((State $el) -notin 'On', '?') { throw "could not tick '$($el.Current.Name)'" } }
function Untick($el) { if ((State $el) -eq 'On') { Click $el } }
# What the installer window shows (for the log when something is not found).
function Dump {
  $wins = $AE::RootElement.FindAll([Windows.Automation.TreeScope]::Children, (New-Object Windows.Automation.PropertyCondition($AE::NameProperty, 'ENFORIX Setup')))
  foreach ($w in $wins) { foreach ($el in $w.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition)) {
    "$($el.Current.ControlType.ProgrammaticName) '$($el.Current.Name)' offscreen=$($el.Current.IsOffscreen) enabled=$($el.Current.IsEnabled) patterns=$(($el.GetSupportedPatterns() | ForEach-Object { $_.ProgrammaticName }) -join ',')" } }
}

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
    Shot '3-finish'
    if (-not (Visible '*ENFORIX was updated*')) { throw 'finish page does not say ENFORIX was updated' }
    if (Visible '*finish the setup wizard*') { throw 'finish page still asks to finish the setup wizard' }
    Press $finish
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
  Shot 'failed'; Dump | Out-File "$Out\msi-ui-$Mode-elements.txt"
  Write-Output "FAILED at line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message)"; exit 1
}

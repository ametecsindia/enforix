# Removes ENFORIX the way Settings > Apps does (Windows Installer basic UI) and answers
# ENFORIX's own "Remove ENFORIX" prompt with the administrator password, as a person would.
# Screenshots go to -Out. Windows PowerShell 5.1 (UI Automation). CI VMs only.
param([Parameter(Mandatory)][string]$Msi, [Parameter(Mandatory)][string]$Password, [string]$WrongFirst = '', [string]$Out = "$PWD")
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms, System.Drawing
$AE = [Windows.Automation.AutomationElement]
Add-Type -Namespace W -Name M -MemberDefinition '[DllImport("user32.dll")] public static extern bool SetForegroundWindow(System.IntPtr h);'
function Shot([string]$name) {
  $b = [Windows.Forms.Screen]::PrimaryScreen.Bounds; $bmp = New-Object Drawing.Bitmap $b.Width, $b.Height
  $g = [Drawing.Graphics]::FromImage($bmp); $g.CopyFromScreen($b.Location, [Drawing.Point]::Empty, $b.Size)
  $bmp.Save("$Out\remove-$name.png", [Drawing.Imaging.ImageFormat]::Png); $g.Dispose(); $bmp.Dispose()
}
function Prompt([int]$sec) {
  $d = (Get-Date).AddSeconds($sec)
  while ((Get-Date) -lt $d) {
    $w = $AE::RootElement.FindFirst([Windows.Automation.TreeScope]::Children, (New-Object Windows.Automation.PropertyCondition($AE::NameProperty, 'Remove ENFORIX')))
    if ($w) { return $w }; Start-Sleep -Milliseconds 400
  }
  Shot 'no-prompt'; throw "the 'Remove ENFORIX' prompt did not appear within $sec s"
}
function Tree($w) {
  foreach ($el in $w.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition)) {
    "  $($el.Current.ControlType.ProgrammaticName) name='$($el.Current.Name)' class='$($el.Current.ClassName)' password=$($el.Current.IsPassword) focus=$($el.Current.HasKeyboardFocus)" }
}
function Answer($w, [string]$pw, [string]$tag) {
  Start-Sleep -Milliseconds 800   # let the dialog finish creating its fields
  Write-Host "prompt window class='$($w.Current.ClassName)' pid=$($w.Current.ProcessId)"; Tree $w | ForEach-Object { Write-Host $_ }
  $edits = @($w.FindAll([Windows.Automation.TreeScope]::Descendants, (New-Object Windows.Automation.PropertyCondition($AE::ControlTypeProperty, [Windows.Automation.ControlType]::Edit))))
  $p = $edits | Where-Object { $_.Current.IsPassword } | Select-Object -First 1
  if (-not $p) {
    # Newer Windows credential UI: the user name is filled in, so the password field has the focus.
    Shot "$tag-keys"; [W.M]::SetForegroundWindow([IntPtr]$w.Current.NativeWindowHandle) | Out-Null; Start-Sleep -Milliseconds 300
    [Windows.Forms.SendKeys]::SendWait(($pw -replace '([+^%~(){}\[\]])', '{$1}')); Start-Sleep -Milliseconds 300; [Windows.Forms.SendKeys]::SendWait('{ENTER}')
    Write-Host "answered with the keyboard ($tag)"; return ''
  }
  $u = $edits | Where-Object { -not $_.Current.IsPassword } | Select-Object -First 1
  $user = if ($u) { $o = $null; if ($u.TryGetCurrentPattern([Windows.Automation.ValuePattern]::Pattern, [ref]$o)) { $o.Current.Value } } else { '' }
  $p.SetFocus(); Start-Sleep -Milliseconds 300; [Windows.Forms.SendKeys]::SendWait(($pw -replace '([+^%~(){}\[\]])', '{$1}')); Start-Sleep -Milliseconds 300
  Shot $tag
  $ok = $w.FindFirst([Windows.Automation.TreeScope]::Descendants, (New-Object Windows.Automation.PropertyCondition($AE::NameProperty, 'OK')))
  if (-not $ok) { throw 'no OK button' }; $o = $null; if ($ok.TryGetCurrentPattern([Windows.Automation.InvokePattern]::Pattern, [ref]$o)) { $o.Invoke() } else { $p.SetFocus(); [Windows.Forms.SendKeys]::SendWait('{ENTER}') }
  $user
}
try {
$proc = Start-Process msiexec.exe -ArgumentList '/x', "`"$Msi`"", '/qb', 'REMOVEDATA=1', '/l*v', "`"$Out\remove-ui.log`"" -PassThru
$filled = ''
if ($WrongFirst) { $filled = Answer (Prompt 120) $WrongFirst '1-wrong'; Start-Sleep 2 }
$u2 = Answer (Prompt 60) $Password '2-right'; if (-not $filled) { $filled = $u2 }
if (-not $proc.WaitForExit(240000)) { Shot 'stuck'; throw 'msiexec still running 4 minutes after the password' }
Shot '3-done'
"exit=$($proc.ExitCode) user-filled='$filled'"
} catch {
  Write-Output "remove-ui error: $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)"
  foreach ($t in $AE::RootElement.FindAll([Windows.Automation.TreeScope]::Children, [Windows.Automation.Condition]::TrueCondition)) { Write-Output "top window: '$($t.Current.Name)' class='$($t.Current.ClassName)'" }
  exit 1
}

# Titles of every Chrome tab on the desktop (UI Automation, Windows PowerShell 5.1), joined by '|'.
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$A = [Windows.Automation.AutomationElement]
$win = New-Object Windows.Automation.PropertyCondition($A::ClassNameProperty, 'Chrome_WidgetWin_1')
$tab = New-Object Windows.Automation.PropertyCondition($A::ControlTypeProperty, [Windows.Automation.ControlType]::TabItem)
# windows separated by ' || ', tabs by '|'
$n = foreach ($w in $A::RootElement.FindAll([Windows.Automation.TreeScope]::Children, $win)) { $t = @(foreach ($t in $w.FindAll([Windows.Automation.TreeScope]::Descendants, $tab)) { $t.Current.Name }); if ($t) { $t -join '|' } }
@($n) -join ' || '

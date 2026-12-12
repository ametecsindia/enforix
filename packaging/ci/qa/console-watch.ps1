# Records every console / terminal window, and every other titled top-level window, that becomes visible on this desktop while it runs:
# "<seconds> <class> pid <pid> <process> parent <parent process> | <title>" lines in -Out. Stops when -Stop exists.
param([Parameter(Mandatory)][string]$Out, [Parameter(Mandatory)][string]$Stop)
Add-Type @'
using System; using System.Text; using System.Collections.Generic; using System.Runtime.InteropServices;
public static class CW {
  delegate bool EnumProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc f, IntPtr l);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  public static List<string> Find() {
    var r = new List<string>();
    EnumWindows((h, l) => { if (!IsWindowVisible(h)) return true; var c = new StringBuilder(256); GetClassName(h, c, 256); var k = c.ToString();
      var t = new StringBuilder(512); GetWindowText(h, t, 512);
      if (k == "ConsoleWindowClass" || k == "CASCADIA_HOSTING_WINDOW_CLASS" || k == "PseudoConsoleWindow" || t.Length > 0) { uint p; GetWindowThreadProcessId(h, out p); r.Add(h.ToInt64() + "|" + k + "|" + p + "|" + t); }
      return true; }, IntPtr.Zero);
    return r;
  }
}
'@
$seen = @{}; foreach ($w in [CW]::Find()) { $seen[($w -split '\|')[0]] = 1 }  # already visible before: not counted
$sw = [Diagnostics.Stopwatch]::StartNew(); New-Item -ItemType File -Force $Out | Out-Null
while (-not (Test-Path $Stop)) {
  foreach ($w in [CW]::Find()) {
    $h, $k, $wpid, $t = $w -split '\|', 4; if ($seen[$h]) { continue }; $seen[$h] = 1
    $p = Get-CimInstance Win32_Process -Filter "ProcessId=$wpid" -ErrorAction SilentlyContinue
    $pp = if ($p) { (Get-CimInstance Win32_Process -Filter "ProcessId=$($p.ParentProcessId)" -ErrorAction SilentlyContinue).Name }
    Add-Content $Out "$([math]::Round($sw.Elapsed.TotalSeconds,1)) $k pid $wpid $($p.Name) parent $pp | $t"
  }
  Start-Sleep -Milliseconds 100
}

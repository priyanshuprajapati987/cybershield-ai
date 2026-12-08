"""Windows toast notifications for alerts (optional, no third-party dependencies)."""
from __future__ import annotations

import shutil
import subprocess

_PS = r"""
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$app = 'Microsoft.Windows.SecHealthUI_cw5n1h2txyewy!SecHealthUI'
try {
  $template = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent('ToastText02')
  $text = $template.GetElementsByTagName('text')
  $text.Item(0).AppendChild($template.CreateTextNode($args[0])) | Out-Null
  $text.Item(1).AppendChild($template.CreateTextNode($args[1])) | Out-Null
  $toast = [Windows.UI.Notifications.ToastNotification]::new($template)
  [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show($toast)
  Write-Output 'OK'
} catch {
  try {
    $app2 = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
    [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app2).Show($toast)
    Write-Output 'OK'
  } catch { Write-Output ('FAIL: ' + $_.Exception.Message) }
}
"""


def toast(title: str, message: str, timeout: int = 8) -> bool:
    """Best-effort Windows toast. Returns True if it looked successful."""
    ps = shutil.which("powershell")
    if not ps:
        return False
    try:
        out = subprocess.run(
            [ps, "-NoProfile", "-NonInteractive", "-Command", _PS, title, message],
            capture_output=True, text=True, timeout=timeout,
        )
        return "OK" in (out.stdout or "")
    except Exception:
        return False

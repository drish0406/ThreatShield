"""
Native Host OS Notification Helper (Windows Toast / Balloon Fallback).
Dispatches non-blocking desktop alerts when ThreatShield blocks or quarantines threats.
"""

from __future__ import annotations

import logging
import os
import platform
import subprocess
import threading
import time

logger = logging.getLogger("HostAlert")

# Rate-limiting state so bulk scans do not flood the desktop
_LAST_ALERT_TIME: float = 0.0
_ALERT_LOCK = threading.Lock()
MIN_ALERT_INTERVAL_SECONDS = 3.0


def _sanitize_ps(text: str) -> str:
    """Escapes single quotes and strips control characters for PowerShell XML/string safety."""
    cleaned = "".join(ch if ch.isprintable() else " " for ch in str(text))
    return cleaned.replace("'", "''").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _dispatch_windows_toast(title: str, message: str) -> None:
    """Runs a Windows native notification without spawning a visible console window."""
    safe_title = _sanitize_ps(title)
    safe_msg = _sanitize_ps(message)

    ps_script = f"""
$ErrorActionPreference = 'SilentlyContinue'
try {{
    [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
    [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
    $template = @"
<toast>
  <visual>
    <binding template="ToastText02">
      <text id="1">{safe_title}</text>
      <text id="2">{safe_msg}</text>
    </binding>
  </visual>
</toast>
"@
    $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
    $xml.LoadXml($template)
    $toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
    $notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('ThreatShield.EndpointDefense')
    $notifier.Show($toast)
}} catch {{
    Add-Type -AssemblyName System.Windows.Forms
    $notify = New-Object System.Windows.Forms.NotifyIcon
    $notify.Icon = [System.Drawing.SystemIcons]::Shield
    $notify.Visible = $true
    $notify.ShowBalloonTip(5000, '{safe_title}', '{safe_msg}', [System.Windows.Forms.ToolTipIcon]::Warning)
    Start-Sleep -Milliseconds 1500
    $notify.Dispose()
}}
"""
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    try:
        subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creation_flags,
            timeout=8,
        )
    except Exception as exc:
        logger.debug("Desktop alert dispatch skipped: %s", exc)


def send_host_alert(title: str, message: str, force: bool = False) -> bool:
    """
    Triggers an asynchronous native OS notification on Windows hosts.
    Disabled cleanly when THREATSHIELD_DISABLE_ALERTS=1 (e.g., automated test suites).
    """
    if os.environ.get("THREATSHIELD_DISABLE_ALERTS") == "1":
        return False

    if platform.system() != "Windows":
        logger.info("[ALERT] %s: %s", title, message)
        return False

    global _LAST_ALERT_TIME
    with _ALERT_LOCK:
        now = time.time()
        if not force and (now - _LAST_ALERT_TIME) < MIN_ALERT_INTERVAL_SECONDS:
            return False
        _LAST_ALERT_TIME = now

    threading.Thread(
        target=_dispatch_windows_toast,
        args=(title, message),
        daemon=True,
    ).start()
    return True


def notify_threat_quarantined(
    threat_name: str,
    filename: str,
    quarantine_id: str,
    severity: str = "High",
) -> bool:
    """Dispatches an alert specifically formatted for quarantined host payloads."""
    title = f"ThreatShield Blocked Threat ({severity})"
    message = f"Quarantined '{filename}' [{threat_name}] -> Vault ID: {quarantine_id}"
    return send_host_alert(title, message, force=True)

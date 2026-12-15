# alerts.py
"""
Alerting for the AI traffic monitor.

When the model flags traffic as an attack, we don't just print it to the
console -- we send an alert so someone can actually react. This mirrors how a
real SOC pipeline notifies an analyst instead of relying on a human watching
a terminal all day.

Two delivery channels, both optional and configured via environment variables:
  - A webhook (Discord or Slack)  ->  set ALERT_WEBHOOK_URL
  - Email over SMTP               ->  set the ALERT_EMAIL_* / ALERT_SMTP_* vars

Every alert is ALWAYS written to alerts.log as a durable, timestamped record,
even if no channel is configured -- so there is always evidence of what fired.

To avoid alert fatigue (a single port scan is hundreds of packets), alerts are
throttled: at most one alert per source IP every ALERT_COOLDOWN seconds.
"""

import os
import json
import time
import smtplib
import urllib.request
from datetime import datetime
from email.message import EmailMessage

# ---------------------------------------------------------
# Configuration (all optional, read from environment variables)
# ---------------------------------------------------------
ALERT_LOG = "alerts.log"
COOLDOWN = int(os.environ.get("ALERT_COOLDOWN", "60"))   # seconds, per source IP
WEBHOOK_URL = os.environ.get("ALERT_WEBHOOK_URL", "")

# Remembers the last time we alerted on each source IP, so we can throttle.
_last_sent = {}


# ---------------------------------------------------------
# Throttling: don't spam one alert per packet
# ---------------------------------------------------------
def _should_send(src_ip, now):
    last = _last_sent.get(src_ip)
    if last is not None and now - last < COOLDOWN:
        return False
    _last_sent[src_ip] = now
    return True


# ---------------------------------------------------------
# Channel 1: always-on local log file
# ---------------------------------------------------------
def _write_log(message):
    with open(ALERT_LOG, "a") as f:
        f.write(message + "\n")


# ---------------------------------------------------------
# Channel 2: Discord / Slack webhook (optional)
# ---------------------------------------------------------
def _send_webhook(message):
    if not WEBHOOK_URL:
        return
    # Discord reads the "content" key; Slack reads "text". Sending both is
    # harmless -- each service simply ignores the key it doesn't recognise.
    data = json.dumps({"content": message, "text": message}).encode()
    req = urllib.request.Request(
        WEBHOOK_URL, data=data, headers={"Content-Type": "application/json"}
    )
    try:
        urllib.request.urlopen(req, timeout=5)
    except Exception as e:
        print(f"[alerts] webhook failed: {e}")


# ---------------------------------------------------------
# Channel 3: email over SMTP (optional)
# ---------------------------------------------------------
def _send_email(message):
    host = os.environ.get("ALERT_SMTP_HOST")
    if not host:
        return
    try:
        msg = EmailMessage()
        msg["Subject"] = "[Traffic Monitor] Attack detected"
        msg["From"] = os.environ["ALERT_EMAIL_FROM"]
        msg["To"] = os.environ["ALERT_EMAIL_TO"]
        msg.set_content(message)
        port = int(os.environ.get("ALERT_SMTP_PORT", "587"))
        with smtplib.SMTP(host, port) as s:
            s.starttls()
            s.login(os.environ["ALERT_EMAIL_FROM"], os.environ["ALERT_SMTP_PASSWORD"])
            s.send_message(msg)
    except Exception as e:
        print(f"[alerts] email failed: {e}")


# ---------------------------------------------------------
# Public function -- call this from the detection scripts
# ---------------------------------------------------------
def send_alert(src_ip, dst_ip, details=""):
    """Record and dispatch an alert for a flagged connection.

    Always appends to alerts.log; also sends to a webhook and/or email if those
    are configured. Throttled to one alert per source IP per COOLDOWN seconds.
    Returns True if an alert was sent, or False if it was throttled.
    """
    now = time.time()
    if not _should_send(src_ip, now):
        return False

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    message = f"[{timestamp}] ATTACK flagged: {src_ip} -> {dst_ip} {details}".strip()

    _write_log(message)
    _send_webhook(message)
    _send_email(message)
    return True


# ---------------------------------------------------------
# Quick self-test: run `python alerts.py` to fire a fake alert
# ---------------------------------------------------------
if __name__ == "__main__":
    sent = send_alert("10.0.0.5", "10.0.0.1", "size=60 diff_srv_rate=0.90 (TEST)")
    print(f"Test alert sent: {sent}. Check alerts.log in this folder.")

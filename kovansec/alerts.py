"""KovanSec Anlik Alarm & Bildirim Sistemi.

Yuksek/Kritik olaylarda:
  - Terminale renkli/okunakli SOC ozeti yazar,
  - Ortam degiskenleri tanimliysa Discord/Slack Webhook veya Telegram Bot API'sine
    asenkron (tuzaklari bloklamadan) bildirim gonderir.

Ortam degiskenleri (istege bagli):
  - KOVANSEC_WEBHOOK_URL       (Discord / Slack / ozel webhook adresi)
  - KOVANSEC_TELEGRAM_TOKEN    (Telegram Bot Token)
  - KOVANSEC_TELEGRAM_CHAT_ID  (Telegram hedef sohbet ID)
"""

from __future__ import annotations

import asyncio
import json
import os
import urllib.request

from kovansec.models import AttackEvent


class AlertDispatcher:
    """Konsol + istege bagli Webhook/Telegram bildirim yoneticisi."""

    def __init__(self) -> None:
        self.webhook_url = os.getenv("KOVANSEC_WEBHOOK_URL", "").strip()
        self.tg_token = os.getenv("KOVANSEC_TELEGRAM_TOKEN", "").strip()
        self.tg_chat_id = os.getenv("KOVANSEC_TELEGRAM_CHAT_ID", "").strip()

    def format_alert_message(self, event: AttackEvent) -> str:
        corr = event.details.get("correlation", [])
        corr_str = f" | Korelasyon: {'; '.join(corr)}" if corr else ""
        return (
            f"[KovanSec | {event.severity.upper()} | Skor: {event.threat_score}/100] "
            f"{event.trap_name} (:{event.target_port}) <- {event.attacker_ip} | "
            f"{event.mitre_technique} | Payload: {event.payload}{corr_str}"
        )

    def _post_json(self, url: str, body: dict) -> None:
        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json", "User-Agent": "KovanSec/1.0"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=4):
                pass
        except Exception:
            # Dis bildirim servisi ulasilamazsa tuzak motoru asla durmamali.
            pass

    async def notify(self, event: AttackEvent) -> None:
        """Olayi konsola yazar ve HIGH/CRITICAL ise harici kanallara gonderir."""
        print(
            f"[#{event.event_id or '?'} | {event.severity.upper():<8} | {event.threat_score:>3}/100] "
            f"{event.timestamp} | {event.trap_name:<12} (:{event.target_port}) | "
            f"{event.attacker_ip}:{event.attacker_src_port} | {event.mitre_technique}\n"
            f"    Payload : {event.payload}"
        )
        if event.details.get("correlation"):
            print(f"    SIEM    : {' ; '.join(event.details['correlation'])}")

        if event.severity not in ("high", "critical"):
            return

        msg = self.format_alert_message(event)

        if self.webhook_url:
            # Discord 'content', Slack 'text' alanini okur; ikisini birden yolluyoruz.
            await asyncio.to_thread(
                self._post_json,
                self.webhook_url,
                {"content": msg, "text": msg, "event": event.to_dict()},
            )

        if self.tg_token and self.tg_chat_id:
            tg_url = f"https://api.telegram.org/bot{self.tg_token}/sendMessage"
            await asyncio.to_thread(
                self._post_json,
                tg_url,
                {"chat_id": self.tg_chat_id, "text": msg},
            )

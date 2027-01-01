"""KovanSec Mini-SIEM Korelasyon, IoC Cikarimi ve Risk Skorlama Motoru.

Gelen her AttackEvent'i veritabanina yazmadan once zenginlestirir:
  1) Payload icinden otomatik IoC (malware URL, bot istemci imzasi, tarayici) cikarir.
  2) Ayni IP'nin gecmisine bakarak coklu-port taramasi / yanal hareket (lateral movement)
     ve tekrarlayan saldiri tespiti yapar.
  3) 0-100 arasi Tehdit Skoru (threat_score) hesaplayip gerekirse ciddiyeti yukseltir.
"""

from __future__ import annotations

import re

from kovansec.models import AttackEvent
from kovansec.storage import EventStorage

BASE_SEVERITY_SCORE = {
    "low": 20,
    "medium": 45,
    "high": 75,
    "critical": 95,
}

URL_PATTERN = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
BOT_SIGNATURES = ("paramiko", "libssh", "nikto", "hydra", "sqlmap", "masscan", "zgrab", "nmap")


class ThreatAnalyzer:
    """Olay korelasyonu ve risk puanlama sinifi."""

    def __init__(self, storage: EventStorage) -> None:
        self.storage = storage

    def enrich(self, event: AttackEvent) -> AttackEvent:
        """Olayi IoC, korelasyon notlari ve risk skoruyla zenginlestirir."""
        score = BASE_SEVERITY_SCORE.get(event.severity.lower(), 45)
        correlation_notes: list[str] = []
        iocs: list[str] = []

        # 1) URL / Malware IoC cikarimi (payload ve telnet komutlarindan)
        text_corpus = [event.payload]
        for cmd in event.details.get("commands", []):
            text_corpus.append(str(cmd))
        ua = str(event.details.get("user_agent", ""))
        if ua:
            text_corpus.append(ua)

        full_text = " ".join(text_corpus)
        for url in URL_PATTERN.findall(full_text):
            iocs.append(f"URL: {url}")
            score = max(score, 95)
            event.severity = "critical"

        # 2) Otomatik saldiri / tarayici arac imzasi tespiti
        lower_text = full_text.lower()
        for sig in BOT_SIGNATURES:
            if sig in lower_text:
                iocs.append(f"Tool/Bot: {sig}")
                correlation_notes.append(f"Otomatik tarama/saldiri araci imzasi ({sig})")
                score += 10

        # 3) Ayni IP'nin gecmis davranisiyla korelasyon (Mini-SIEM)
        history = self.storage.get_ip_history(event.attacker_ip)
        previous_traps = set(history["traps"])
        all_traps = previous_traps | {event.trap_name}
        total_hits = history["hit_count"] + 1

        if len(all_traps) >= 2:
            bonus = min(25, (len(all_traps) - 1) * 12)
            score += bonus
            correlation_notes.append(
                f"Coklu-tuzak hareketi tespit edildi ({len(all_traps)} farkli servis: "
                f"{', '.join(sorted(all_traps))})"
            )

        if total_hits >= 3:
            score += 10
            correlation_notes.append(f"Tekrarlayan aktif saldirgan ({total_hits}. deneme)")

        # Skor siniri (0-100) ve skora gore otomatik ciddiyet yukseltme
        score = max(0, min(100, score))
        event.threat_score = score

        if score >= 90:
            event.severity = "critical"
        elif score >= 70 and event.severity in ("low", "medium"):
            event.severity = "high"

        if iocs:
            event.details["iocs"] = sorted(set(iocs))
        if correlation_notes:
            event.details["correlation"] = correlation_notes

        return event

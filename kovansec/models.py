"""KovanSec veri modelleri (v2.0 - SIEM & Active Response)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    """SIEM/SOC standardi: UTC ISO-8601 zaman damgasi."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class TrapConfig:
    """Tek bir ag tuzaginin (listener) yapilandirmasi."""

    name: str
    port: int
    banner: bytes = b""
    host: str = "127.0.0.1"
    description: str = ""
    trap_type: str = "banner"  # 'banner' | 'http_admin' | 'telnet_shell'


@dataclass
class AttackEvent:
    """Tuzaga yakalanan her bir baglanti/saldiri olayi."""

    trap_name: str
    attacker_ip: str
    attacker_src_port: int
    target_port: int
    bytes_received: int
    payload: str
    timestamp: str = field(default_factory=utc_now_iso)
    severity: str = "medium"
    mitre_technique: str = "T1046 - Network Service Discovery"
    threat_score: int = 45
    details: dict[str, Any] = field(default_factory=dict)
    status: str = "open"  # 'open' | 'investigating' | 'resolved' | 'false_positive'
    analyst_note: str = ""
    event_id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

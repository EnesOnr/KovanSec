"""KovanSec Ana Uygulama (Tek Komutla Tum Platform).

Asagidaki bilesenleri tek bir asyncio olay dongusunde birlestirir:
  1) KovanSecEngine  -> 4 ag tuzagi (SSH:2222, FTP:2121, Telnet:2323, HTTP Admin:8080)
  2) ThreatAnalyzer  -> IoC cikarimi, coklu-tuzak korelasyonu, 0-100 risk skoru
  3) EventStorage    -> SQLite (data/kovansec.db) + SIEM JSONL (data/events.jsonl)
  4) AlertDispatcher -> Konsol + opsiyonel Discord/Slack Webhook & Telegram
  5) DashboardServer -> Canli SOC Web Paneli (http://127.0.0.1:8888)
"""

from __future__ import annotations

import argparse
import asyncio
import webbrowser
from pathlib import Path

from kovansec.alerts import AlertDispatcher
from kovansec.analyzer import ThreatAnalyzer
from kovansec.dashboard_server import DashboardServer, run_live_demo_wave
from kovansec.engine import DEFAULT_TRAPS, KovanSecEngine
from kovansec.models import AttackEvent, TrapConfig
from kovansec.storage import DEFAULT_DB_PATH, DEFAULT_JSONL_PATH, EventStorage
from kovansec.threat_intel import ThreatIntelService


class KovanSecApp:
    """Tum KovanSec platformunu orkestre eden ust sinif."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        dashboard_port: int = 8888,
        db_path: Path | str = DEFAULT_DB_PATH,
        jsonl_path: Path | str = DEFAULT_JSONL_PATH,
    ) -> None:
        self.traps = [
            TrapConfig(
                name=t.name,
                port=t.port,
                banner=t.banner,
                host=host,
                description=t.description,
                trap_type=t.trap_type,
            )
            for t in DEFAULT_TRAPS
        ]
        self.storage = EventStorage(db_path=db_path, jsonl_path=jsonl_path)
        self.intel = ThreatIntelService(self.storage)
        self.analyzer = ThreatAnalyzer(self.storage)
        self.alerts = AlertDispatcher()
        self.engine = KovanSecEngine(
            traps=self.traps,
            on_event=self._handle_event,
            check_blocked=self.storage.is_ip_blocked,
            on_blocked_hit=self.storage.increment_blocked_hit,
        )
        self.dashboard = DashboardServer(
            storage=self.storage,
            traps=self.traps,
            intel=self.intel,
            host=host,
            port=dashboard_port,
        )

    async def _handle_event(self, event: AttackEvent) -> None:
        """Olay boru hatti (Pipeline): Analiz -> Veritabani -> Alarm -> Arka Plan CTI."""
        enriched = self.analyzer.enrich(event)
        self.storage.insert_event(enriched)
        await self.alerts.notify(enriched)
        # Arka planda (tuzaklari yavaslatmadan) kaynak IP icin GeoIP/CTI onbellegini doldur
        asyncio.create_task(self.intel.lookup(enriched.attacker_ip))

    async def start(self) -> None:
        await self.engine.start()
        await self.dashboard.start()
        browse_host = "127.0.0.1" if self.dashboard.host == "0.0.0.0" else self.dashboard.host
        print(
            f"\n[KovanSec] Hazir! Tarayicidan SOC Panelini ac -> "
            f"http://{browse_host}:{self.dashboard.port}"
        )
        print(
            f"[KovanSec] Sahte VPN/Admin Panelini test et   -> "
            f"http://{browse_host}:8080\n"
        )

    async def stop(self) -> None:
        await self.dashboard.stop()
        await self.engine.stop()

    async def run_forever(
        self,
        run_demo: bool = False,
        open_browser: bool = False,
    ) -> None:
        browse_host = "127.0.0.1" if self.dashboard.host == "0.0.0.0" else self.dashboard.host
        url = f"http://{browse_host}:{self.dashboard.port}"
        try:
            await self.start()
        except OSError:
            print(f"\n[KovanSec] Portlar zaten kullanimda (KovanSec zaten calisiyor olabilir).")
            if open_browser:
                print(f"[KovanSec] Tarayici aciliyor -> {url}")
                webbrowser.open(url)
            return

        if open_browser:
            webbrowser.open(url)

        if run_demo:
            print("[KovanSec] --demo secenegi aktif: Ilk test saldiri dalgasi gonderiliyor...\n")
            await run_live_demo_wave(self.traps)
        try:
            await asyncio.Future()  # Ctrl+C gelene kadar calis
        except asyncio.CancelledError:
            pass
        finally:
            await self.stop()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="KovanSec — Deception, Honeypot & Mini-SIEM SOC Platformu"
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Dinlenecek IP adresi (varsayilan: 127.0.0.1; tum ag icin 0.0.0.0)",
    )
    parser.add_argument(
        "--dashboard-port",
        type=int,
        default=8888,
        help="SOC Web Dashboard portu (varsayilan: 8888)",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Baslangicta 4 tuzaga ornek saldiri dalgasi gonder",
    )
    parser.add_argument(
        "--open-browser",
        action="store_true",
        help="Motor acilinca SOC Dashboard'u varsayilan tarayicida otomatik ac",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    app = KovanSecApp(host=args.host, dashboard_port=args.dashboard_port)
    try:
        asyncio.run(app.run_forever(run_demo=args.demo, open_browser=args.open_browser))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

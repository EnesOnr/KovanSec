"""KovanSec uctan uca (End-to-End) sistem ve API dogrulama testi.

Tum bilesenleri (4 tuzak + korelasyon motoru + SQLite + JSONL + SOC Dashboard API)
gercek TCP baglantilariyla test eder.
"""

from __future__ import annotations

import asyncio
import json
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kovansec.app import KovanSecApp


def http_call(path: str, method: str = "GET") -> tuple[int, str, str]:
    req = urllib.request.Request(f"http://127.0.0.1:8888{path}", method=method)
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, resp.headers.get("Content-Type", ""), resp.read().decode("utf-8")


async def verify() -> None:
    app = KovanSecApp(host="127.0.0.1", dashboard_port=8888)
    app.storage.clear_events()
    await app.start()

    try:
        # 1) Dashboard HTML kontrolu
        st, ct, html = await asyncio.to_thread(http_call, "/")
        assert st == 200 and "text/html" in ct and "KovanSec SOC Komuta Merkezi" in html

        # 2) POST /api/simulate -> 4 tuzaga gercek TCP saldiri dalgasi
        st, _, sim_body = await asyncio.to_thread(http_call, "/api/simulate", "POST")
        sim_json = json.loads(sim_body)
        assert st == 200 and sim_json["attacks_launched"] == 5

        # 3) GET /api/stats kontrolu
        st, _, stats_body = await asyncio.to_thread(http_call, "/api/stats")
        stats = json.loads(stats_body)
        assert st == 200 and stats["total_events"] == 5
        assert len(stats["captured_credentials"]) >= 2
        assert len(stats["captured_iocs"]) >= 3

        # 4) GET /api/events + korelasyon ve risk skoru kontrolu
        st, _, ev_body = await asyncio.to_thread(http_call, "/api/events?limit=20")
        events = json.loads(ev_body)["events"]
        assert len(events) == 5
        assert any(e["severity"] == "critical" and e["threat_score"] >= 95 for e in events)
        assert any("correlation" in e.get("details", {}) for e in events)

        # 5) SQLite ve SIEM JSONL dosya kontrolu
        assert Path("data/kovansec.db").exists()
        jsonl_lines = Path("data/events.jsonl").read_text(encoding="utf-8").strip().splitlines()
        assert len(jsonl_lines) == 5

        print("\n=== KOVANSEC E2E DOGRULAMA BASARILI ===")
        print(f"Toplam Olay       : {stats['total_events']}")
        print(f"Ciddiyet Dagilimi : {stats['by_severity']}")
        print(f"Ortalama Skor     : {stats['avg_threat_score']}/100")
        print(f"Yakalanan Sifre   : {len(stats['captured_credentials'])} adet")
        print(f"Yakalanan IoC     : {len(stats['captured_iocs'])} adet")
    finally:
        await app.stop()


if __name__ == "__main__":
    asyncio.run(verify())

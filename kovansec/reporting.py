"""KovanSec SOC Raporlama & Disa Aktarma Motoru.

Desteklenen rapor formatlari:
  1) CSV (UTF-8 BOM — Turkce Windows Excel'de sorunsuz acilir)
  2) JSON (SIEM / Threat Intelligence paylasimi)
  3) Yazdirilabilir Kurumsal Olay Mudehale Raporu (HTML -> Tarayicidan Tek Tik PDF)
"""

from __future__ import annotations

import csv
import html
import io
import json
from typing import Any

from kovansec.models import utc_now_iso
from kovansec.storage import EventStorage


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""))


def generate_csv_report(storage: EventStorage) -> bytes:
    """Tum olaylari Excel uyumlu UTF-8 BOM CSV olarak dondurur."""
    events = storage.get_recent_events(limit=1000)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "Event_ID",
            "Timestamp_UTC",
            "Severity",
            "Threat_Score",
            "Status",
            "Trap_Name",
            "Target_Port",
            "Attacker_IP",
            "Attacker_Src_Port",
            "Bytes",
            "MITRE_ATTCK",
            "Payload",
            "Analyst_Note",
        ]
    )
    for ev in events:
        writer.writerow(
            [
                ev["event_id"],
                ev["timestamp"],
                ev["severity"].upper(),
                ev["threat_score"],
                ev["status"],
                ev["trap_name"],
                ev["target_port"],
                ev["attacker_ip"],
                ev["attacker_src_port"],
                ev["bytes_received"],
                ev["mitre_technique"],
                ev["payload"],
                ev["analyst_note"],
            ]
        )
    return ("\ufeff" + buf.getvalue()).encode("utf-8")


def generate_json_report(storage: EventStorage) -> bytes:
    """Tam SIEM ozet + olay + kara liste paketini JSON olarak dondurur."""
    bundle = {
        "report_generated_at": utc_now_iso(),
        "platform": "KovanSec SIEM & Deception v2.0",
        "summary": storage.get_stats(),
        "blocklist": storage.get_blocklist(),
        "events": storage.get_recent_events(limit=1000),
    }
    return json.dumps(bundle, ensure_ascii=False, indent=2).encode("utf-8")


def generate_executive_html_report(storage: EventStorage) -> bytes:
    """Yazdirilabilir / PDF'e donusturulebilir Kurumsal SOC Tehdit Raporu."""
    stats = storage.get_stats()
    events = storage.get_recent_events(limit=100)
    blocklist = storage.get_blocklist()
    now_utc = utc_now_iso()

    sev = stats["by_severity"]
    st = stats["by_status"]

    mitre_rows = "".join(
        f"<tr><td><code>{_esc(m['technique'])}</code></td><td><strong>{m['count']}</strong></td></tr>"
        for m in stats["by_mitre"]
    ) or "<tr><td colspan='2' class='muted'>Kayitli MITRE bulgusu yok.</td></tr>"

    attacker_rows = "".join(
        f"<tr>"
        f"<td><code>{_esc(a['ip'])}</code></td>"
        f"<td>{a['hits']}</td>"
        f"<td>{a['distinct_traps']}</td>"
        f"<td><strong>{a['max_score']}/100</strong></td>"
        f"<td>{'ENGELLI' if a['is_blocked'] else 'Izlemede'}</td>"
        f"<td><code>{_esc(a['last_seen'])}</code></td>"
        f"</tr>"
        for a in stats["top_attackers"]
    ) or "<tr><td colspan='6' class='muted'>Kayitli saldirgan yok.</td></tr>"

    cred_rows = "".join(
        f"<tr>"
        f"<td><code>{_esc(c['timestamp'])}</code></td>"
        f"<td>{_esc(c['trap_name'])}</td>"
        f"<td><code>{_esc(c['attacker_ip'])}</code></td>"
        f"<td><code>{_esc(c['username'])}</code></td>"
        f"<td><code>{_esc(c['password'])}</code></td>"
        f"</tr>"
        for c in stats["captured_credentials"]
    ) or "<tr><td colspan='5' class='muted'>Yakalanan kimlik bilgisi yok.</td></tr>"

    ioc_rows = "".join(
        f"<tr>"
        f"<td><code>{_esc(i['timestamp'])}</code></td>"
        f"<td>{_esc(i['trap_name'])}</td>"
        f"<td><code>{_esc(i['attacker_ip'])}</code></td>"
        f"<td><code>{_esc(i['indicator'])}</code></td>"
        f"</tr>"
        for i in stats["captured_iocs"]
    ) or "<tr><td colspan='4' class='muted'>Yakalanan IoC yok.</td></tr>"

    event_rows = "".join(
        f"<tr>"
        f"<td>#{ev['event_id']}</td>"
        f"<td><code>{_esc(ev['timestamp'])}</code></td>"
        f"<td><span class='pill p-{_esc(ev['severity'])}'>{_esc(ev['severity'].upper())}</span></td>"
        f"<td>{ev['threat_score']}</td>"
        f"<td>{_esc(ev['status'])}</td>"
        f"<td><code>{_esc(ev['trap_name'])}:{ev['target_port']}</code></td>"
        f"<td><code>{_esc(ev['attacker_ip'])}</code></td>"
        f"<td>{_esc(ev['mitre_technique'])}</td>"
        f"<td><code>{_esc(ev['payload'] or '(0B)')}</code>"
        f"{('<br/><small><strong>Not:</strong> ' + _esc(ev['analyst_note']) + '</small>') if ev['analyst_note'] else ''}</td>"
        f"</tr>"
        for ev in events[:50]
    ) or "<tr><td colspan='9' class='muted'>Kayitli olay yok.</td></tr>"

    html_doc = f"""<!DOCTYPE html>
<html lang="tr">
<head>
  <meta charset="UTF-8" />
  <title>KovanSec — SOC Tehdit &amp; Olay Mudehale Raporu</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{
      font-family: "Segoe UI", -apple-system, Roboto, Arial, sans-serif;
      color: #0f172a; background: #f8fafc; margin: 0; padding: 28px;
      font-size: 13px; line-height: 1.5;
    }}
    .sheet {{
      max-width: 1080px; margin: 0 auto; background: #ffffff;
      border: 1px solid #cbd5e1; padding: 34px 38px;
    }}
    .toolbar {{
      max-width: 1080px; margin: 0 auto 14px; display: flex;
      justify-content: space-between; align-items: center;
    }}
    .btn {{
      background: #0f172a; color: #fff; border: none; padding: 9px 16px;
      font-size: 13px; font-weight: 600; border-radius: 5px; cursor: pointer;
    }}
    .btn:hover {{ background: #1e293b; }}
    .hdr {{
      display: flex; justify-content: space-between; align-items: flex-start;
      border-bottom: 2px solid #0f172a; padding-bottom: 16px; margin-bottom: 22px;
    }}
    .hdr h1 {{ margin: 0; font-size: 22px; letter-spacing: -0.2px; }}
    .hdr .sub {{ color: #475569; font-size: 12.5px; margin-top: 3px; }}
    .meta {{ text-align: right; font-size: 12px; color: #334155; }}
    .kpis {{
      display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin-bottom: 22px;
    }}
    .kpi {{
      border: 1px solid #cbd5e1; padding: 12px 14px; background: #f8fafc;
    }}
    .kpi .k {{ font-size: 11px; text-transform: uppercase; color: #475569; font-weight: 600; }}
    .kpi .v {{ font-size: 24px; font-weight: 800; margin-top: 4px; color: #0f172a; }}
    h2 {{
      font-size: 14px; text-transform: uppercase; letter-spacing: 0.5px;
      border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; margin: 24px 0 10px;
      color: #0f172a;
    }}
    table {{ width: 100%; border-collapse: collapse; font-size: 12px; margin-bottom: 12px; }}
    th {{
      text-align: left; background: #f1f5f9; border-bottom: 1px solid #cbd5e1;
      padding: 7px 8px; font-size: 11px; text-transform: uppercase; color: #334155;
    }}
    td {{ border-bottom: 1px solid #e2e8f0; padding: 7px 8px; vertical-align: top; word-break: break-word; }}
    code {{ font-family: Consolas, monospace; font-size: 11.5px; background: #f1f5f9; padding: 1px 4px; }}
    .muted {{ color: #64748b; text-align: center; padding: 14px; }}
    .pill {{
      display: inline-block; padding: 2px 6px; font-size: 10px; font-weight: 700; border-radius: 3px;
    }}
    .p-critical {{ background: #fee2e2; color: #b91c1c; }}
    .p-high     {{ background: #ffedd5; color: #c2410c; }}
    .p-medium   {{ background: #fef9c3; color: #a16207; }}
    .p-low      {{ background: #dbeafe; color: #1d4ed8; }}
    .footer {{
      margin-top: 28px; padding-top: 12px; border-top: 1px solid #cbd5e1;
      font-size: 11px; color: #64748b; display: flex; justify-content: space-between;
    }}
    @media print {{
      body {{ background: #fff; padding: 0; }}
      .toolbar {{ display: none; }}
      .sheet {{ border: none; padding: 0; max-width: 100%; }}
    }}
  </style>
</head>
<body>
  <div class="toolbar">
    <span style="color:#475569; font-weight:600;">KovanSec SIEM Rapor Onizleme</span>
    <button class="btn" onclick="window.print()">Yazdir / PDF Olarak Kaydet</button>
  </div>
  <div class="sheet">
    <div class="hdr">
      <div>
        <h1>KovanSec — SOC Tehdit &amp; Olay Mudehale Raporu</h1>
        <div class="sub">Deception Sensor Agi &amp; Mini-SIEM Korelasyon Ozeti (TLP:AMBER)</div>
      </div>
      <div class="meta">
        <div><strong>Olusturulma (UTC):</strong> {_esc(now_utc)}</div>
        <div><strong>Kapsam:</strong> Son {len(events)} olay / {len(blocklist)} kara liste kaydi</div>
        <div><strong>Durum Dagilimi:</strong> Acik: {st['open']} | Inceleniyor: {st['investigating']} | Cozuldu: {st['resolved']}</div>
      </div>
    </div>

    <div class="kpis">
      <div class="kpi"><div class="k">Toplam Olay</div><div class="v">{stats['total_events']}</div></div>
      <div class="kpi"><div class="k">Kritik Alarm</div><div class="v" style="color:#b91c1c">{sev['critical']}</div></div>
      <div class="kpi"><div class="k">Yuksek Alarm</div><div class="v" style="color:#c2410c">{sev['high']}</div></div>
      <div class="kpi"><div class="k">Tekil Saldirgan</div><div class="v">{stats['unique_attackers']}</div></div>
      <div class="kpi"><div class="k">Ort. Risk Skoru</div><div class="v">{stats['avg_threat_score']}</div></div>
    </div>

    <h2>1. MITRE ATT&amp;CK Teknik Dagilimi</h2>
    <table>
      <thead><tr><th>MITRE ATT&amp;CK Teknigi</th><th>Isabet Sayisi</th></tr></thead>
      <tbody>{mitre_rows}</tbody>
    </table>

    <h2>2. En Riskli Saldirgan IP'ler &amp; Kara Liste Durumu</h2>
    <table>
      <thead><tr><th>Kaynak IP</th><th>Deneme</th><th>Farkli Tuzak</th><th>Maks. Skor</th><th>Durum</th><th>Son Gorulme (UTC)</th></tr></thead>
      <tbody>{attacker_rows}</tbody>
    </table>

    <h2>3. Yakalanan Kimlik Bilgileri (Credential Harvesting)</h2>
    <table>
      <thead><tr><th>Zaman (UTC)</th><th>Tuzak</th><th>Kaynak IP</th><th>Kullanici Adi</th><th>Sifre</th></tr></thead>
      <tbody>{cred_rows}</tbody>
    </table>

    <h2>4. Tespit Edilen IoC'ler (Malware URL &amp; Arac Imzalari)</h2>
    <table>
      <thead><tr><th>Zaman (UTC)</th><th>Tuzak</th><th>Kaynak IP</th><th>Gosterge (IoC)</th></tr></thead>
      <tbody>{ioc_rows}</tbody>
    </table>

    <h2>5. Olay Kayitlari &amp; Analist Triage Notlari (Son 50)</h2>
    <table>
      <thead>
        <tr>
          <th>ID</th><th>Zaman (UTC)</th><th>Ciddiyet</th><th>Skor</th>
          <th>Triage</th><th>Tuzak</th><th>IP</th><th>MITRE</th><th>Payload / Not</th>
        </tr>
      </thead>
      <tbody>{event_rows}</tbody>
    </table>

    <div class="footer">
      <span>KovanSec Deception &amp; SIEM Platform v2.0</span>
      <span>Rapor UTC: {_esc(now_utc)}</span>
    </div>
  </div>
</body>
</html>
"""
    return html_doc.encode("utf-8")

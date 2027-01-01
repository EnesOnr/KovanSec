"""KovanSec SIEM Kalici Veri Katmani (SQLite + SIEM JSONL + Kara Liste + Triage).

Ozellikler:
  - Olay kaydi, triage durumu (open/investigating/resolved/false_positive) ve analist notu
  - Splunk/Kibana benzeri alan-bazli arama (severity:critical, trap:http_admin, ip:..., mitre:...)
  - IP Kara Liste (Active Response / Blocklist) yonetimi ve engellenen deneme sayaci
  - Zaman cizelgesi (timeline) ve tespit kurali isabet istatistikleri
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from kovansec.models import AttackEvent, utc_now_iso

DEFAULT_DB_PATH = Path("data") / "kovansec.db"
DEFAULT_JSONL_PATH = Path("data") / "events.jsonl"

VALID_STATUSES = ("open", "investigating", "resolved", "false_positive")

# SIEM Tespit Kurallari Katalogu (Detection Rules)
DETECTION_RULES: list[dict[str, str]] = [
    {
        "id": "KS-RULE-001",
        "name": "Sessiz TCP Port Tarama / Servis Kesfi",
        "mitre": "T1046",
        "severity": "medium",
        "source": "ssh_trap / ftp_trap / telnet_shell",
        "description": "Tuzak portlara yapilan baglanti ve banner grabbing denemelerini yakalar.",
    },
    {
        "id": "KS-RULE-002",
        "name": "Hassas Web Dosyasi Taramasi (/.env, /.git, /wp-login)",
        "mitre": "T1595.003",
        "severity": "high",
        "source": "http_admin",
        "description": "Unutulmus yapilandirma ve yedek dosyalarini arayan tarayicilari tespit eder.",
    },
    {
        "id": "KS-RULE-003",
        "name": "Kimlik Bilgisi / Brute-Force Saldirisi",
        "mitre": "T1110",
        "severity": "high",
        "source": "http_admin / ftp_trap / telnet_shell",
        "description": "Sahte VPN giris paneli, FTP ve Telnet uzerinden sifre denemelerini kaydeder.",
    },
    {
        "id": "KS-RULE-004",
        "name": "Sizma Sonrasi Kabuk Komutu Calistirma",
        "mitre": "T1059.004",
        "severity": "high",
        "source": "telnet_shell",
        "description": "Etkilesimli sahte Linux/Router kabugunda calistirilan kesif komutlarini loglar.",
    },
    {
        "id": "KS-RULE-005",
        "name": "Zararli Yazilim Indirme Girisimi (wget / curl)",
        "mitre": "T1105",
        "severity": "critical",
        "source": "telnet_shell",
        "description": "Dis kaynaklardan zararli betik/binary indirme girisimini ve URL IoC'sini yakalar.",
    },
    {
        "id": "KS-RULE-006",
        "name": "Coklu-Tuzak Yanal Hareket Korelasyonu (SIEM)",
        "mitre": "TA0008 (Lateral Movement)",
        "severity": "critical",
        "source": "Mini-SIEM Analyzer",
        "description": "Ayni IP'nin 2+ farkli tuzaga dokunmasi veya 3+ deneme yapmasi halinde skoru 100'e yukseltir.",
    },
]


class EventStorage:
    """SQLite tabanli SIEM olay, triage ve kara liste deposu."""

    def __init__(
        self,
        db_path: Path | str = DEFAULT_DB_PATH,
        jsonl_path: Path | str = DEFAULT_JSONL_PATH,
    ) -> None:
        self.db_path = Path(db_path)
        self.jsonl_path = Path(jsonl_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    trap_name TEXT NOT NULL,
                    attacker_ip TEXT NOT NULL,
                    attacker_src_port INTEGER NOT NULL,
                    target_port INTEGER NOT NULL,
                    bytes_received INTEGER NOT NULL,
                    payload TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    mitre_technique TEXT NOT NULL,
                    threat_score INTEGER NOT NULL DEFAULT 45,
                    details_json TEXT NOT NULL DEFAULT '{}',
                    status TEXT NOT NULL DEFAULT 'open',
                    analyst_note TEXT NOT NULL DEFAULT ''
                )
                """
            )
            # Eski v1 veritabani varsa yeni kolonlari guvenlice ekle (migration)
            existing_cols = {
                r["name"] for r in conn.execute("PRAGMA table_info(events)").fetchall()
            }
            if "status" not in existing_cols:
                conn.execute("ALTER TABLE events ADD COLUMN status TEXT NOT NULL DEFAULT 'open'")
            if "analyst_note" not in existing_cols:
                conn.execute("ALTER TABLE events ADD COLUMN analyst_note TEXT NOT NULL DEFAULT ''")

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS blocklist (
                    ip TEXT PRIMARY KEY,
                    reason TEXT NOT NULL DEFAULT 'SOC tarafindan engellendi',
                    created_at TEXT NOT NULL,
                    blocked_hits INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS threat_intel_cache (
                    indicator TEXT PRIMARY KEY,
                    indicator_type TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    data_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )

            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ip ON events(attacker_ip)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_sev ON events(severity)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_status ON events(status)")

    def insert_event(self, event: AttackEvent) -> int:
        """Olayi SQLite ve SIEM JSONL dosyasina kaydeder."""
        details_json = json.dumps(event.details, ensure_ascii=False)
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO events (
                    timestamp, trap_name, attacker_ip, attacker_src_port,
                    target_port, bytes_received, payload, severity,
                    mitre_technique, threat_score, details_json, status, analyst_note
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.timestamp,
                    event.trap_name,
                    event.attacker_ip,
                    event.attacker_src_port,
                    event.target_port,
                    event.bytes_received,
                    event.payload,
                    event.severity,
                    event.mitre_technique,
                    event.threat_score,
                    details_json,
                    event.status,
                    event.analyst_note,
                ),
            )
            event_id = int(cur.lastrowid)

        event.event_id = event_id
        with self.jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event.to_dict(), ensure_ascii=False) + "\n")
        return event_id

    def update_event_triage(
        self,
        event_id: int,
        status: str,
        analyst_note: str = "",
    ) -> bool:
        """SOC analistinin olay durumunu (triage) ve inceleme notunu gunceller."""
        clean_status = status.lower().strip()
        if clean_status not in VALID_STATUSES:
            clean_status = "open"
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE events SET status = ?, analyst_note = ? WHERE id = ?",
                (clean_status, analyst_note.strip(), event_id),
            )
            return cur.rowcount > 0

    # --- Active Response / IP Blocklist ---

    def block_ip(self, ip: str, reason: str = "SOC Analisti tarafindan kara listeye alindi") -> None:
        ip_clean = ip.strip()
        if not ip_clean:
            return
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO blocklist (ip, reason, created_at, blocked_hits)
                VALUES (?, ?, ?, 0)
                ON CONFLICT(ip) DO UPDATE SET reason = excluded.reason
                """,
                (ip_clean, reason.strip() or "SOC Engeli", utc_now_iso()),
            )

    def unblock_ip(self, ip: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM blocklist WHERE ip = ?", (ip.strip(),))
            return cur.rowcount > 0

    def is_ip_blocked(self, ip: str) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT 1 FROM blocklist WHERE ip = ?", (ip,)).fetchone()
            return row is not None

    def increment_blocked_hit(self, ip: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE blocklist SET blocked_hits = blocked_hits + 1 WHERE ip = ?",
                (ip,),
            )

    def get_blocklist(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT ip, reason, created_at, blocked_hits FROM blocklist ORDER BY created_at DESC"
            ).fetchall()
        return [
            {
                "ip": r["ip"],
                "reason": r["reason"],
                "created_at": r["created_at"],
                "blocked_hits": int(r["blocked_hits"]),
            }
            for r in rows
        ]

    # --- Threat Intelligence (CTI) SQLite Cache ---

    def save_cached_intel(self, indicator: str, indicator_type: str, data: dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO threat_intel_cache (indicator, indicator_type, verdict, summary, data_json, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(indicator) DO UPDATE SET
                    verdict = excluded.verdict,
                    summary = excluded.summary,
                    data_json = excluded.data_json,
                    updated_at = excluded.updated_at
                """,
                (
                    indicator.strip(),
                    indicator_type,
                    str(data.get("verdict", "unknown")),
                    str(data.get("summary", "")),
                    json.dumps(data, ensure_ascii=False),
                    utc_now_iso(),
                ),
            )

    def get_cached_intel(self, indicator: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT data_json FROM threat_intel_cache WHERE indicator = ?",
                (indicator.strip(),),
            ).fetchone()
        if not row:
            return None
        try:
            return json.loads(row["data_json"])
        except json.JSONDecodeError:
            return None

    def list_cached_intel(self, limit: int = 40) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT data_json FROM threat_intel_cache ORDER BY updated_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            try:
                out.append(json.loads(r["data_json"]))
            except json.JSONDecodeError:
                pass
        return out

    # --- Sorgulama & Analitik ---

    def get_ip_history(self, attacker_ip: str) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS hit_count,
                    COUNT(DISTINCT trap_name) AS distinct_traps,
                    MAX(threat_score) AS max_score
                FROM events
                WHERE attacker_ip = ?
                """,
                (attacker_ip,),
            ).fetchone()
            traps = [
                r["trap_name"]
                for r in conn.execute(
                    "SELECT DISTINCT trap_name FROM events WHERE attacker_ip = ?",
                    (attacker_ip,),
                ).fetchall()
            ]
        return {
            "hit_count": int(row["hit_count"] or 0),
            "distinct_traps": int(row["distinct_traps"] or 0),
            "max_score": int(row["max_score"] or 0),
            "traps": traps,
        }

    def _row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        try:
            details = json.loads(row["details_json"])
        except json.JSONDecodeError:
            details = {}
        return {
            "event_id": row["id"],
            "timestamp": row["timestamp"],
            "trap_name": row["trap_name"],
            "attacker_ip": row["attacker_ip"],
            "attacker_src_port": row["attacker_src_port"],
            "target_port": row["target_port"],
            "bytes_received": row["bytes_received"],
            "payload": row["payload"],
            "severity": row["severity"],
            "mitre_technique": row["mitre_technique"],
            "threat_score": row["threat_score"],
            "status": row["status"],
            "analyst_note": row["analyst_note"],
            "details": details,
        }

    def get_recent_events(
        self,
        limit: int = 100,
        severity: str | None = None,
        trap_name: str | None = None,
        status: str | None = None,
        query: str | None = None,
    ) -> list[dict[str, Any]]:
        """SIEM sorgu dili (key:value) ve standart filtrelerle olaylari getirir.

        Ornek sorgular:
          severity:critical trap:telnet_shell
          ip:127.0.0.1 mitre:T1110
          admin
        """
        clauses: list[str] = []
        params: list[Any] = []

        if severity and severity.lower() != "all":
            clauses.append("severity = ?")
            params.append(severity.lower())
        if trap_name and trap_name.lower() != "all":
            clauses.append("trap_name = ?")
            params.append(trap_name)
        if status and status.lower() != "all":
            clauses.append("status = ?")
            params.append(status.lower())

        # Splunk/Kibana benzeri KQL-lite sorgu ayristirma
        if query and query.strip():
            for token in query.strip().split():
                if ":" in token:
                    key, val = token.split(":", 1)
                    k = key.lower().strip()
                    v = val.strip()
                    if not v:
                        continue
                    if k in ("sev", "severity"):
                        clauses.append("severity = ?")
                        params.append(v.lower())
                    elif k in ("trap", "service"):
                        clauses.append("trap_name LIKE ?")
                        params.append(f"%{v}%")
                    elif k in ("ip", "src"):
                        clauses.append("attacker_ip LIKE ?")
                        params.append(f"%{v}%")
                    elif k == "port":
                        clauses.append("CAST(target_port AS TEXT) = ?")
                        params.append(v)
                    elif k == "mitre":
                        clauses.append("mitre_technique LIKE ?")
                        params.append(f"%{v}%")
                    elif k == "status":
                        clauses.append("status = ?")
                        params.append(v.lower())
                    elif k == "score":
                        if v.startswith(">="):
                            clauses.append("threat_score >= ?")
                            params.append(int(v[2:]) if v[2:].isdigit() else 0)
                        elif v.isdigit():
                            clauses.append("threat_score >= ?")
                            params.append(int(v))
                else:
                    like = f"%{token}%"
                    clauses.append(
                        "(payload LIKE ? OR attacker_ip LIKE ? OR mitre_technique LIKE ? "
                        "OR trap_name LIKE ? OR analyst_note LIKE ?)"
                    )
                    params.extend([like, like, like, like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(limit, 1000)))

        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM events {where_sql} ORDER BY id DESC LIMIT ?",
                params,
            ).fetchall()

        return [self._row_to_dict(r) for r in rows]

    def get_stats(self) -> dict[str, Any]:
        """SIEM Dashboard ve Raporlama icin tam istatistik seti."""
        with self._connect() as conn:
            total = int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
            unique_ips = int(
                conn.execute("SELECT COUNT(DISTINCT attacker_ip) FROM events").fetchone()[0]
            )
            avg_score = float(
                conn.execute("SELECT COALESCE(AVG(threat_score), 0) FROM events").fetchone()[0]
            )
            blocked_ips = {
                r["ip"] for r in conn.execute("SELECT ip FROM blocklist").fetchall()
            }
            total_blocked_hits = int(
                conn.execute("SELECT COALESCE(SUM(blocked_hits), 0) FROM blocklist").fetchone()[0]
            )

            by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            for r in conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM events GROUP BY severity"
            ).fetchall():
                by_severity[r["severity"]] = int(r["cnt"])

            by_status = {s: 0 for s in VALID_STATUSES}
            for r in conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM events GROUP BY status"
            ).fetchall():
                by_status[r["status"]] = int(r["cnt"])

            by_trap = [
                {"name": r["trap_name"], "count": int(r["cnt"])}
                for r in conn.execute(
                    "SELECT trap_name, COUNT(*) AS cnt FROM events "
                    "GROUP BY trap_name ORDER BY cnt DESC"
                ).fetchall()
            ]

            by_mitre = [
                {"technique": r["mitre_technique"], "count": int(r["cnt"])}
                for r in conn.execute(
                    "SELECT mitre_technique, COUNT(*) AS cnt FROM events "
                    "GROUP BY mitre_technique ORDER BY cnt DESC LIMIT 10"
                ).fetchall()
            ]

            # Dakika bazli son 14 zaman dilimi (Kibana/Splunk Timeline Histogram)
            timeline_rows = conn.execute(
                """
                SELECT
                    substr(timestamp, 12, 5) AS bucket,
                    COUNT(*) AS total,
                    SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END) AS critical,
                    SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END) AS high,
                    SUM(CASE WHEN severity IN ('medium', 'low') THEN 1 ELSE 0 END) AS other
                FROM events
                GROUP BY substr(timestamp, 1, 16)
                ORDER BY substr(timestamp, 1, 16) DESC
                LIMIT 14
                """
            ).fetchall()
            timeline = [
                {
                    "bucket": r["bucket"],
                    "total": int(r["total"]),
                    "critical": int(r["critical"] or 0),
                    "high": int(r["high"] or 0),
                    "other": int(r["other"] or 0),
                }
                for r in reversed(timeline_rows)
            ]

            top_attackers = [
                {
                    "ip": r["attacker_ip"],
                    "hits": int(r["hits"]),
                    "distinct_traps": int(r["distinct_traps"]),
                    "max_score": int(r["max_score"]),
                    "last_seen": r["last_seen"],
                    "is_blocked": r["attacker_ip"] in blocked_ips,
                }
                for r in conn.execute(
                    """
                    SELECT
                        attacker_ip,
                        COUNT(*) AS hits,
                        COUNT(DISTINCT trap_name) AS distinct_traps,
                        MAX(threat_score) AS max_score,
                        MAX(timestamp) AS last_seen
                    FROM events
                    GROUP BY attacker_ip
                    ORDER BY max_score DESC, hits DESC
                    LIMIT 15
                    """
                ).fetchall()
            ]

            recent_details = conn.execute(
                "SELECT timestamp, trap_name, attacker_ip, mitre_technique, details_json "
                "FROM events ORDER BY id DESC LIMIT 200"
            ).fetchall()

        captured_creds: list[dict[str, str]] = []
        captured_iocs: list[dict[str, str]] = []
        seen_creds: set[tuple[str, str, str]] = set()
        seen_iocs: set[str] = set()
        rule_hits: dict[str, int] = {r["id"]: 0 for r in DETECTION_RULES}

        for r in recent_details:
            mitre = str(r["mitre_technique"] or "")
            if "T1046" in mitre:
                rule_hits["KS-RULE-001"] += 1
            if "T1595.003" in mitre:
                rule_hits["KS-RULE-002"] += 1
            if "T1110" in mitre:
                rule_hits["KS-RULE-003"] += 1
            if "T1059.004" in mitre:
                rule_hits["KS-RULE-004"] += 1
            if "T1105" in mitre:
                rule_hits["KS-RULE-005"] += 1

            try:
                d = json.loads(r["details_json"])
            except json.JSONDecodeError:
                continue

            if any("Coklu-tuzak" in str(c) for c in d.get("correlation", [])):
                rule_hits["KS-RULE-006"] += 1

            user = str(d.get("username", "")).strip()
            pwd = str(d.get("password", "")).strip()
            if user or pwd:
                key = (r["trap_name"], user, pwd)
                if key not in seen_creds:
                    seen_creds.add(key)
                    captured_creds.append(
                        {
                            "timestamp": r["timestamp"],
                            "trap_name": r["trap_name"],
                            "attacker_ip": r["attacker_ip"],
                            "username": user,
                            "password": pwd,
                        }
                    )

            for ioc in d.get("iocs", []):
                ioc_str = str(ioc)
                if ioc_str not in seen_iocs:
                    seen_iocs.add(ioc_str)
                    captured_iocs.append(
                        {
                            "timestamp": r["timestamp"],
                            "trap_name": r["trap_name"],
                            "attacker_ip": r["attacker_ip"],
                            "indicator": ioc_str,
                        }
                    )

        rules_with_hits = [
            {**rule, "hits": rule_hits.get(rule["id"], 0), "enabled": True}
            for rule in DETECTION_RULES
        ]

        return {
            "total_events": total,
            "unique_attackers": unique_ips,
            "avg_threat_score": round(avg_score, 1),
            "by_severity": by_severity,
            "by_status": by_status,
            "by_trap": by_trap,
            "by_mitre": by_mitre,
            "timeline": timeline,
            "top_attackers": top_attackers,
            "captured_credentials": captured_creds[:25],
            "captured_iocs": captured_iocs[:25],
            "blocklist_count": len(blocked_ips),
            "total_blocked_hits": total_blocked_hits,
            "rules": rules_with_hits,
        }

    def clear_events(self) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM events")
        if self.jsonl_path.exists():
            self.jsonl_path.write_text("", encoding="utf-8")

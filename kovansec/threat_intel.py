"""KovanSec Tehdit Istihbarati (CTI) Zenginlestirme Motoru.

Ucretsiz katmanlarla calisan 3 harici CTI kaynagini tek catida birlestirir:
  1) GeoIP (ip-api.com)     -> Ucretsiz, API anahtari gerektirmez (Ulke, Sehir, ISP, ASN)
  2) AbuseIPDB API v2       -> Ucretsiz plan: gunde 1.000 IP itibar sorgusu
  3) VirusTotal API v3      -> Ucretsiz plan: dakikada 4 / gunde 500 IP & URL sorgusu

Muhendislik detaylari:
  - RFC 1918 / Loopback (127.0.0.1, 192.168.x.x, 10.x.x.x) IP'leri otomatik algilanir;
    bosuna dis API kotasi harcanmaz.
  - Tum sonuclar SQLite onbelleginde (24 saat TTL) saklanir -> ayni IP 100 kez saldirsa bile
    API'ye yalnizca 1 kez sorulur.
  - API anahtarlari proje kokundeki '.env' dosyasindan veya ortam degiskenlerinden okunur.
"""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from kovansec.models import utc_now_iso
from kovansec.storage import EventStorage

ENV_FILE_PATH = Path(".env")
HTTP_TIMEOUT = 5.0


def load_dotenv(path: Path = ENV_FILE_PATH) -> None:
    """Harici paket olmadan proje kokundeki .env dosyasini ortam degiskenlerine yukler."""
    if not path.exists():
        return
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        key = k.strip()
        val = v.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = val


def save_api_keys_to_dotenv(
    abuseipdb_key: str | None = None,
    virustotal_key: str | None = None,
    path: Path = ENV_FILE_PATH,
) -> None:
    """API anahtarlarini yerel .env dosyasina guvenle yazar (.gitignore ile korunur)."""
    existing: dict[str, str] = {}
    if path.exists():
        for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            existing[k.strip()] = v.strip()

    if abuseipdb_key is not None:
        clean = abuseipdb_key.strip()
        if clean:
            existing["KOVANSEC_ABUSEIPDB_KEY"] = clean
            os.environ["KOVANSEC_ABUSEIPDB_KEY"] = clean
        else:
            existing.pop("KOVANSEC_ABUSEIPDB_KEY", None)
            os.environ.pop("KOVANSEC_ABUSEIPDB_KEY", None)

    if virustotal_key is not None:
        clean = virustotal_key.strip()
        if clean:
            existing["KOVANSEC_VIRUSTOTAL_KEY"] = clean
            os.environ["KOVANSEC_VIRUSTOTAL_KEY"] = clean
        else:
            existing.pop("KOVANSEC_VIRUSTOTAL_KEY", None)
            os.environ.pop("KOVANSEC_VIRUSTOTAL_KEY", None)

    lines = [
        "# KovanSec Yerel API Anahtarlari (GitHub'a yuklenmez - .gitignore'da)",
        *[f"{k}={v}" for k, v in existing.items()],
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")


def _classify_ip(value: str) -> tuple[bool, str]:
    """IP adresinin gecerli olup olmadigini ve yerel (private/loopback) olup olmadigini doner."""
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return False, "not_ip"

    if addr.is_loopback:
        return True, "loopback"
    if addr.is_private:
        return True, "private"
    if addr.is_reserved or addr.is_multicast or addr.is_link_local:
        return True, "reserved"
    return True, "public"


def _http_get_json(url: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    req_headers = {"User-Agent": "KovanSec-SIEM/2.1", "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            return resp.status, data if isinstance(data, dict) else {}
    except urllib.error.HTTPError as exc:
        try:
            err_body = json.loads(exc.read().decode("utf-8", errors="replace"))
        except Exception:
            err_body = {"error": str(exc)}
        return exc.code, err_body
    except Exception as exc:
        return 0, {"error": str(exc)}


class ThreatIntelService:
    """GeoIP + AbuseIPDB + VirusTotal zenginlestirme ve SQLite onbellek servisi."""

    def __init__(self, storage: EventStorage) -> None:
        load_dotenv()
        self.storage = storage

    @property
    def abuseipdb_key(self) -> str:
        return os.getenv("KOVANSEC_ABUSEIPDB_KEY", "").strip()

    @property
    def virustotal_key(self) -> str:
        return os.getenv("KOVANSEC_VIRUSTOTAL_KEY", "").strip()

    def get_provider_status(self) -> dict[str, Any]:
        return {
            "geoip": {
                "enabled": True,
                "label": "Aktif (Ucretsiz - ip-api.com)",
                "requires_key": False,
            },
            "abuseipdb": {
                "enabled": bool(self.abuseipdb_key),
                "label": "Aktif (Key tanimli)" if self.abuseipdb_key else "API Key bekleniyor (1000/gun ucretsiz)",
                "requires_key": True,
                "key_preview": (self.abuseipdb_key[:6] + "...") if self.abuseipdb_key else "",
            },
            "virustotal": {
                "enabled": bool(self.virustotal_key),
                "label": "Aktif (Key tanimli)" if self.virustotal_key else "API Key bekleniyor (500/gun ucretsiz)",
                "requires_key": True,
                "key_preview": (self.virustotal_key[:6] + "...") if self.virustotal_key else "",
            },
        }

    def _query_geoip(self, ip: str) -> dict[str, Any]:
        url = (
            f"http://ip-api.com/json/{urllib.parse.quote(ip)}"
            "?fields=status,message,country,countryCode,regionName,city,isp,org,as,lat,lon,proxy,hosting"
        )
        code, data = _http_get_json(url)
        if code == 200 and data.get("status") == "success":
            return {
                "status": "ok",
                "country": data.get("country", ""),
                "country_code": data.get("countryCode", ""),
                "city": data.get("city", ""),
                "isp": data.get("isp", ""),
                "org": data.get("org", ""),
                "asn": data.get("as", ""),
                "lat": data.get("lat"),
                "lon": data.get("lon"),
                "is_proxy": bool(data.get("proxy", False)),
                "is_hosting": bool(data.get("hosting", False)),
            }
        return {"status": "error", "error": data.get("message") or data.get("error") or f"HTTP {code}"}

    def _query_abuseipdb(self, ip: str) -> dict[str, Any]:
        if not self.abuseipdb_key:
            return {"status": "no_key", "message": "KOVANSEC_ABUSEIPDB_KEY tanimli degil"}
        url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={urllib.parse.quote(ip)}&maxAgeInDays=90"
        code, data = _http_get_json(url, headers={"Key": self.abuseipdb_key})
        if code == 200 and "data" in data:
            d = data["data"]
            return {
                "status": "ok",
                "abuse_score": int(d.get("abuseConfidenceScore", 0)),
                "total_reports": int(d.get("totalReports", 0)),
                "usage_type": d.get("usageType", ""),
                "domain": d.get("domain", ""),
                "isp": d.get("isp", ""),
                "is_tor": bool(d.get("isTor", False)),
                "last_reported_at": d.get("lastReportedAt") or "",
            }
        return {"status": "error", "error": f"HTTP {code}", "raw": data}

    def _query_virustotal_ip(self, ip: str) -> dict[str, Any]:
        if not self.virustotal_key:
            return {"status": "no_key", "message": "KOVANSEC_VIRUSTOTAL_KEY tanimli degil"}
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{urllib.parse.quote(ip)}"
        code, data = _http_get_json(url, headers={"x-apikey": self.virustotal_key})
        if code == 200 and "data" in data:
            attrs = data["data"].get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            return {
                "status": "ok",
                "malicious": int(stats.get("malicious", 0)),
                "suspicious": int(stats.get("suspicious", 0)),
                "harmless": int(stats.get("harmless", 0)),
                "undetected": int(stats.get("undetected", 0)),
                "reputation": int(attrs.get("reputation", 0)),
                "as_owner": attrs.get("as_owner", ""),
            }
        return {"status": "error", "error": f"HTTP {code}"}

    def _query_virustotal_url(self, target_url: str) -> dict[str, Any]:
        if not self.virustotal_key:
            return {"status": "no_key", "message": "KOVANSEC_VIRUSTOTAL_KEY tanimli degil"}
        # VirusTotal v3 URL ID: URL'nin padding'siz base64url kodlamasi
        url_id = base64.urlsafe_b64encode(target_url.encode("utf-8")).decode("ascii").rstrip("=")
        api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        code, data = _http_get_json(api_url, headers={"x-apikey": self.virustotal_key})
        if code == 200 and "data" in data:
            attrs = data["data"].get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            return {
                "status": "ok",
                "malicious": int(stats.get("malicious", 0)),
                "suspicious": int(stats.get("suspicious", 0)),
                "harmless": int(stats.get("harmless", 0)),
                "undetected": int(stats.get("undetected", 0)),
            }
        if code == 404:
            return {"status": "not_found", "message": "Bu URL VirusTotal veritabaninda henuz kayitli degil"}
        return {"status": "error", "error": f"HTTP {code}"}

    def _compute_verdict(
        self,
        abuse: dict[str, Any],
        vt: dict[str, Any],
        ip_scope: str,
        geo: dict[str, Any] | None = None,
    ) -> str:
        if ip_scope != "public":
            return "internal"
        geo = geo or {}
        ab_score = int(abuse.get("abuse_score", 0)) if abuse.get("status") == "ok" else 0
        vt_mal = int(vt.get("malicious", 0)) if vt.get("status") == "ok" else 0
        vt_sus = int(vt.get("suspicious", 0)) if vt.get("status") == "ok" else 0
        if ab_score >= 50 or vt_mal >= 3 or abuse.get("is_tor") or geo.get("is_proxy"):
            return "malicious"
        if ab_score >= 15 or vt_mal >= 1 or vt_sus >= 2:
            return "suspicious"
        return "clean"

    def lookup_sync(self, indicator: str, force_refresh: bool = False) -> dict[str, Any]:
        """Bir IP veya URL icin onbellekli CTI zenginlestirmesi yapar."""
        ind = indicator.strip()
        if not ind:
            return {"error": "Bos gosterge"}

        if not force_refresh:
            cached = self.storage.get_cached_intel(ind)
            if cached is not None:
                cached["from_cache"] = True
                return cached

        is_ip, scope = _classify_ip(ind)

        if is_ip and scope != "public":
            label_map = {
                "loopback": "Yerel Makine (Loopback - 127.0.0.1)",
                "private": "Yerel Ag (LAN / RFC 1918 Private IP)",
                "reserved": "Ozel / Rezerve IP Blogu",
            }
            result: dict[str, Any] = {
                "indicator": ind,
                "indicator_type": "ip",
                "scope": scope,
                "checked_at": utc_now_iso(),
                "verdict": "internal",
                "summary": label_map.get(scope, "Yerel Ag IP"),
                "geoip": {"status": "local", "country": "LAN / Yerel Ag", "country_code": "LAN", "city": "-", "isp": label_map.get(scope, "Private")},
                "abuseipdb": {"status": "skipped", "message": "Yerel IP dis API'ye sorulmaz"},
                "virustotal": {"status": "skipped", "message": "Yerel IP dis API'ye sorulmaz"},
                "from_cache": False,
            }
            self.storage.save_cached_intel(ind, "ip", result)
            return result

        if is_ip:
            geo = self._query_geoip(ind)
            abuse = self._query_abuseipdb(ind)
            vt = self._query_virustotal_ip(ind)
            verdict = self._compute_verdict(abuse, vt, "public", geo=geo)
            loc = ", ".join(p for p in (geo.get("city", ""), geo.get("country", "")) if p) or "Bilinmiyor"
            flags = []
            if geo.get("is_proxy"):
                flags.append("Tor/Proxy")
            if geo.get("is_hosting"):
                flags.append("Datacenter")
            flag_str = f" [{', '.join(flags)}]" if flags else ""
            summary = f"{loc} | {geo.get('isp', '-')}{flag_str}"
            result = {
                "indicator": ind,
                "indicator_type": "ip",
                "scope": "public",
                "checked_at": utc_now_iso(),
                "verdict": verdict,
                "summary": summary,
                "geoip": geo,
                "abuseipdb": abuse,
                "virustotal": vt,
                "from_cache": False,
            }
            self.storage.save_cached_intel(ind, "ip", result)
            return result

        # URL sorgusu (VirusTotal URL v3)
        vt_url = self._query_virustotal_url(ind)
        verdict = self._compute_verdict({}, vt_url, "public")
        result = {
            "indicator": ind,
            "indicator_type": "url",
            "scope": "public",
            "checked_at": utc_now_iso(),
            "verdict": verdict,
            "summary": f"URL Analizi ({vt_url.get('status')})",
            "geoip": {"status": "na"},
            "abuseipdb": {"status": "na"},
            "virustotal": vt_url,
            "from_cache": False,
        }
        self.storage.save_cached_intel(ind, "url", result)
        return result

    async def lookup(self, indicator: str, force_refresh: bool = False) -> dict[str, Any]:
        """Event loop'u bloklamadan (thread havuzunda) CTI sorgusu yapar."""
        return await asyncio.to_thread(self.lookup_sync, indicator, force_refresh)
